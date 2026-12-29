// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// Canonical telemetry wiring for one stdio invocation. BootstrapCollector
// extracts W3C trace context from the request (TRACEPARENT/TRACESTATE env
// fallback inside the SDK), records metrics in-process for
// Result.Telemetry replay, exports bounded OTLP spans when configured,
// and writes canonical JSON logs to stderr so stdout stays the single
// pure-JSON collector.Result document.
const (
	telemetryServiceName = "eshu-collector-aws-cloud"
	spanCollect          = "aws_cloud.collect"
)

// claimTelemetry bundles the bootstrap runtime with the claim-level
// instruments recorded at the command layer. Service-read instruments are
// recorded in internal/live through the same global meter provider.
type claimTelemetry struct {
	runtime *sdkotel.CollectorRuntime
	logger  *slog.Logger
	tracer  trace.Tracer
	claims  metric.Int64Counter
	facts   metric.Int64Counter
	warns   metric.Int64Counter
	collect metric.Float64Histogram
}

// bootstrapClaimTelemetry starts the collector telemetry runtime for one
// parsed request. A bootstrap failure is fatal before collection: running
// without the canonical logger could leak plain-text records to stderr.
func bootstrapClaimTelemetry(ctx context.Context, plan stdioPlan, stderr io.Writer) (context.Context, *claimTelemetry, error) {
	req := sdk.Request{
		ProtocolVersion: plan.protocol,
		Claim:           plan.claim,
		TraceContext:    plan.traceContext,
	}
	traced, rt, err := sdkotel.BootstrapCollector(ctx, sdkotel.CollectorConfig{
		ServiceName: telemetryServiceName,
		Component:   collector.ComponentID,
		RuntimeRole: "collector",
		LogWriter:   &dualMessageWriter{inner: stderr},
	}, req)
	if err != nil {
		return ctx, nil, err
	}
	logger := rt.Logger
	tel := &claimTelemetry{runtime: rt, logger: logger, tracer: rt.Tracer("")}
	meter := rt.Meter("")
	prefix := collector.MetricsPrefix
	if tel.claims, err = meter.Int64Counter(prefix + "claims_total"); err != nil {
		shutdownRuntime(ctx, rt)
		return ctx, nil, err
	}
	if tel.facts, err = meter.Int64Counter(prefix + "facts_emitted_total"); err != nil {
		shutdownRuntime(ctx, rt)
		return ctx, nil, err
	}
	if tel.warns, err = meter.Int64Counter(prefix + "warnings_total"); err != nil {
		shutdownRuntime(ctx, rt)
		return ctx, nil, err
	}
	if tel.collect, err = meter.Float64Histogram(prefix+"collect_duration_seconds",
		metric.WithExplicitBucketBoundaries(0.1, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300)); err != nil {
		shutdownRuntime(ctx, rt)
		return ctx, nil, err
	}
	// Any stray default-logger call now emits canonical JSON to stderr
	// instead of plain text; production paths use the injected logger.
	slog.SetDefault(logger)
	return traced, tel, nil
}

// canonicalLogger builds the canonical stderr logger without the OTEL
// providers, for paths (tests, early flag handling) that have no claim
// telemetry runtime. It carries the same dual message keys as the
// bootstrap logger.
func canonicalLogger(stderr io.Writer) *slog.Logger {
	bootstrap := telemetrycontract.Bootstrap{
		ServiceName:      telemetryServiceName,
		ServiceNamespace: telemetrycontract.DefaultServiceNamespace,
	}
	return telemetrycontract.NewLoggerWithWriter(bootstrap, collector.ComponentID, "collector", &dualMessageWriter{inner: stderr})
}

// dualMessageWriter preserves the historical "msg" key beside the
// canonical "message" key on every JSON log line: host AWS timing
// scanners and the read-log tests parse "msg" to find "service read" and
// "posture read" lines, and both keys carry the same value so either
// schema keeps working. The canonical handler renames any slog "msg" key
// to "message", so the duplicate is added at the writer layer instead.
// Non-JSON bytes pass through untouched.
type dualMessageWriter struct {
	inner io.Writer
	mu    sync.Mutex
	buf   []byte
}

func (w *dualMessageWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(p), nil
		}
		line := w.buf[:i]
		w.buf = append([]byte(nil), w.buf[i+1:]...)
		if _, err := w.inner.Write(append(dualMessageLine(line), '\n')); err != nil {
			return len(p), err
		}
	}
}

func dualMessageLine(line []byte) []byte {
	var record map[string]json.RawMessage
	if err := json.Unmarshal(line, &record); err != nil {
		return line
	}
	message, ok := record["message"]
	if !ok {
		return line
	}
	if _, exists := record["msg"]; exists {
		return line
	}
	record["msg"] = message
	out, err := json.Marshal(record)
	if err != nil {
		return line
	}
	return out
}

// startCollectSpan opens the claim-level span under the extracted trace.
func (t *claimTelemetry) startCollectSpan(ctx context.Context, mode string) (context.Context, trace.Span) {
	return t.tracer.Start(ctx, spanCollect, trace.WithAttributes(attribute.String("mode", mode)))
}

// recordClaim stamps the claim-level deltas derived from the finished
// result: one claim by outcome and mode, facts emitted by kind, warning
// facts, and the collect duration. Labels are closed sets only.
func (t *claimTelemetry) recordClaim(ctx context.Context, plan stdioPlan, result sdk.Result, elapsed time.Duration) {
	mode := "file"
	if plan.liveMode {
		mode = "live"
	}
	outcome := string(result.State)
	base := metric.WithAttributes(attribute.String("mode", mode), attribute.String("outcome", outcome))
	t.claims.Add(ctx, 1, base)
	t.collect.Record(ctx, elapsed.Seconds(), base)
	byKind := map[string]int64{}
	var warnings int64
	for _, fact := range result.Facts {
		byKind[fact.Kind]++
		if fact.Kind == collector.AWSKindWarning || fact.Kind == collector.FactKindWarning {
			warnings++
		}
	}
	for kind, count := range byKind {
		t.facts.Add(ctx, count, metric.WithAttributes(attribute.String("kind", kind)))
	}
	if warnings > 0 {
		t.warns.Add(ctx, warnings, metric.WithAttributes(attribute.String("mode", mode)))
	}
}

// stampResultTelemetry snapshots the ManualReader into Result.Telemetry.
// A snapshot failure is logged and drops telemetry rather than failing a
// claim whose evidence already collected cleanly.
func (t *claimTelemetry) stampResultTelemetry(ctx context.Context, result sdk.Result) sdk.Result {
	tel, err := t.runtime.CollectTelemetry(ctx)
	if err != nil {
		t.logger.WarnContext(ctx, "collector telemetry snapshot failed; result carries no telemetry", slog.Any("error", err))
		return result
	}
	result.Telemetry = tel
	return result
}

// shutdown flushes bounded OTLP export; it never fails the invocation.
func (t *claimTelemetry) shutdown(ctx context.Context) {
	shutdownRuntime(ctx, t.runtime)
}

// shutdownRuntime flushes one bootstrap runtime. Shutdown is documented
// non-fatal and always returns nil, so its result is checked and dropped.
func shutdownRuntime(ctx context.Context, rt *sdkotel.CollectorRuntime) {
	if err := rt.Shutdown(ctx); err != nil {
		return
	}
}
