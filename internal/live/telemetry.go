// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// Bounded OTEL instrumentation for live reads. Instruments resolve through
// the global providers the command bootstrap installs (BootstrapCollector),
// so library and test use without a bootstrap records through the OTEL
// no-op providers and changes no behavior. Every label value comes from a
// closed set (configured service, read outcome, bounded error class);
// account IDs, ARNs, secret values, and regions never reach a metric label.
// Region stays on spans and on the stderr read logs only: with 30 services
// and per-region series the combined series count would exceed the SDK
// telemetry cap (MaxTelemetrySeries) on multi-region claims.
const (
	telemetryScope   = "github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	spanServiceRead  = "aws_cloud.service_read"
	metricService    = "service"
	metricRegion     = "region"
	metricOutcome    = "outcome"
	metricErrorClass = "error_class"
	metricStream     = "stream"
)

type liveInstruments struct {
	apiCalls    metric.Int64Counter
	throttles   metric.Int64Counter
	sdkRetries  metric.Int64Counter
	pages       metric.Int64Counter
	readSeconds metric.Float64Histogram
}

// The instrument cache is keyed by the active global MeterProvider: a
// second BootstrapCollector in the same process installs a new provider,
// and instruments bound to the previous one would record into a dead
// reader that no CollectTelemetry call ever snapshots.
var (
	instrumentsMu       sync.Mutex
	instrumentsProvider metric.MeterProvider
	instrumentsCached   liveInstruments
	instrumentsOK       bool
	instrumentsSet      bool
)

// currentInstruments returns the live instruments bound to the meter
// provider that is global right now, rebuilding them whenever the
// provider identity changes.
func currentInstruments() (liveInstruments, bool) {
	provider := otel.GetMeterProvider()
	instrumentsMu.Lock()
	defer instrumentsMu.Unlock()
	if instrumentsSet && instrumentsProvider == provider {
		return instrumentsCached, instrumentsOK
	}
	built, ok := buildInstruments(provider.Meter(telemetryScope))
	instrumentsProvider, instrumentsCached, instrumentsOK, instrumentsSet = provider, built, ok, true
	return built, ok
}

func buildInstruments(meter metric.Meter) (liveInstruments, bool) {
	prefix := collector.MetricsPrefix
	apiCalls, err1 := meter.Int64Counter(prefix + "aws_api_calls_total")
	throttles, err2 := meter.Int64Counter(prefix + "aws_api_throttles_total")
	retries, err3 := meter.Int64Counter(prefix + "aws_sdk_retries_total")
	pages, err4 := meter.Int64Counter(prefix + "pages_total")
	duration, err5 := meter.Float64Histogram(prefix+"read_duration_seconds",
		metric.WithExplicitBucketBoundaries(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60))
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
		return liveInstruments{}, false
	}
	return liveInstruments{apiCalls, throttles, retries, pages, duration}, true
}

// discardLogger is the no-logger fallback: a JSON logger that writes
// nowhere. It replaces slog.Default, whose plain-text handler could leak
// non-JSON lines onto stderr and break host log scanners.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

// ContextWithLogger attaches the canonical collector logger so append and
// loader paths outside CollectReport emit through it instead of any
// process-default logger.
func ContextWithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	return contextWithLogger(ctx, logger)
}

// LoggerFromContext returns the logger attached by ContextWithLogger or
// CollectReport, or the discard logger when none was attached.
func LoggerFromContext(ctx context.Context) *slog.Logger {
	return loggerFromContext(ctx)
}

// startServiceReadSpan opens one bounded service-scan span for a read. The
// tracer resolves fresh from the global provider on every call so a
// re-bootstrap in the same process is always honored.
func startServiceReadSpan(ctx context.Context, service, region, pass string) (context.Context, trace.Span) {
	return otel.Tracer(telemetryScope).Start(ctx, spanServiceRead,
		trace.WithAttributes(
			attribute.String(metricService, service),
			attribute.String(metricRegion, region),
			attribute.String("pass", pass),
		))
}

// recordServiceReadTelemetry records one finished service read: the API
// call, a throttle when the outcome class says so, and its duration. It
// stamps the outcome on the span but does not end it: the caller ends the
// span after writing the correlated service read log line, so the log
// record is emitted while the span is still the active one. SDK retries
// are recorded claim-wide from the retry tally (recordSDKRetriesTelemetry),
// never here, because a recovered retry's error class is not the read's
// final outcome.
func recordServiceReadTelemetry(ctx context.Context, service, outcome string, elapsed time.Duration, span trace.Span) {
	if span != nil {
		span.SetAttributes(attribute.String(metricOutcome, outcome))
	}
	inst, ok := currentInstruments()
	if !ok {
		return
	}
	attrs := metric.WithAttributes(
		attribute.String(metricService, service),
		attribute.String(metricOutcome, outcome),
	)
	inst.apiCalls.Add(ctx, 1, attrs)
	inst.readSeconds.Record(ctx, elapsed.Seconds(), attrs)
	if outcome == "throttled" {
		inst.throttles.Add(ctx, 1, attrs)
	}
}

// recordSDKRetriesTelemetry records the claim-wide retried AWS SDK attempts
// from the retry tally: one addition per (service, error class) with the
// attempt's actual bounded class, including posture and STS retries the
// per-read path never sees. The tally's region is deliberately not a
// label (see the package telemetry note above).
func recordSDKRetriesTelemetry(ctx context.Context, entries []SDKRetryCount) {
	if len(entries) == 0 {
		return
	}
	inst, ok := currentInstruments()
	if !ok {
		return
	}
	for _, entry := range entries {
		if entry.Count <= 0 {
			continue
		}
		inst.sdkRetries.Add(ctx, int64(entry.Count), metric.WithAttributes(
			attribute.String(metricService, entry.Service),
			attribute.String(metricErrorClass, entry.ErrorClass),
		))
	}
}

// recordPostureTelemetry records one posture read's page counts and
// duration under the inspector2 service label.
func recordPostureTelemetry(ctx context.Context, outcome string, coveragePages, findingPages int, elapsed time.Duration) {
	inst, ok := currentInstruments()
	if !ok {
		return
	}
	for stream, pages := range map[string]int{postureStreamCoverage: coveragePages, postureStreamFindings: findingPages} {
		if pages > 0 {
			inst.pages.Add(ctx, int64(pages), metric.WithAttributes(
				attribute.String(metricService, "inspector2"),
				attribute.String(metricStream, stream),
			))
		}
	}
	inst.readSeconds.Record(ctx, elapsed.Seconds(), metric.WithAttributes(
		attribute.String(metricService, "inspector2"),
		attribute.String(metricOutcome, outcome),
	))
}
