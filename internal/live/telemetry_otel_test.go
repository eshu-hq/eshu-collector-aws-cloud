// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// installMeterProvider swaps the global meter provider for a ManualReader
// one and restores the previous provider in cleanup. Callers must not run
// in parallel: the global provider is process state.
func installMeterProvider(t *testing.T) *sdkmetric.ManualReader {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(previous) })
	return reader
}

// counterSeries flattens one named counter's data points into
// "key=value,..." -> value for assertions.
func counterSeries(t *testing.T, reader *sdkmetric.ManualReader, name string) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("ManualReader.Collect error = %v", err)
	}
	out := map[string]int64{}
	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("metric %s data = %T, want Sum[int64]", name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				parts := []string{}
				for _, kv := range dp.Attributes.ToSlice() {
					parts = append(parts, string(kv.Key)+"="+kv.Value.AsString())
				}
				out[strings.Join(parts, ",")] = dp.Value
			}
		}
	}
	return out
}

// TestLiveInstrumentsRebindAcrossMeterProviders proves a second bootstrap
// in the same process records onto the new MeterProvider, not the cached
// instruments of the first one.
func TestLiveInstrumentsRebindAcrossMeterProviders(t *testing.T) {
	ctx := context.Background()
	first := installMeterProvider(t)
	recordServiceReadTelemetry(ctx, "ec2", readOutcomeOK, time.Millisecond, nil)
	second := installMeterProvider(t)
	recordServiceReadTelemetry(ctx, "iam", readOutcomeOK, time.Millisecond, nil)

	name := collector.MetricsPrefix + "aws_api_calls_total"
	if got := counterSeries(t, first, name); len(got) != 1 || got["outcome=ok,service=ec2"] != 1 && got["service=ec2,outcome=ok"] != 1 {
		t.Fatalf("first provider series = %v, want one ec2 ok call", got)
	}
	got := counterSeries(t, second, name)
	found := false
	for key, value := range got {
		if strings.Contains(key, "service=iam") && value == 1 {
			found = true
		}
		if strings.Contains(key, "region=") {
			t.Fatalf("series %q carries a region label", key)
		}
	}
	if !found {
		t.Fatalf("second provider series = %v, want one iam ok call on the new provider", got)
	}
}

// TestSDKRetriesTelemetryStampsAttemptErrorClass proves a throttled SDK
// attempt that the SDK retryer recovers lands in aws_sdk_retries_total
// with error_class="throttled" — not the read's final "ok" outcome — and
// with no region label.
func TestSDKRetriesTelemetryStampsAttemptErrorClass(t *testing.T) {
	reader := installMeterProvider(t)
	var hits atomic.Int32
	transport := stubRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := http.Header{"Content-Type": []string{"application/json"}}
		if hits.Add(1) == 1 {
			return &http.Response{
				StatusCode: http.StatusTooManyRequests, Header: header,
				Body: io.NopCloser(strings.NewReader(`{"message":"Rate exceeded"}`)), Request: req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK, Header: header,
			Body: io.NopCloser(strings.NewReader(`{"findings":[]}`)), Request: req,
		}, nil
	})
	var logs bytes.Buffer
	c := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			return retrySignalBaseConfig(region, transport), nil
		},
		VerifyIdentity: verifiedIdentity,
		Backoff:        zeroBackoff,
		Logger:         slog.New(slog.NewJSONHandler(&logs, nil)),
		Loaders: map[string]Loader{
			"inspector2": func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
				if _, err := awsinspector2.NewFromConfig(cfg).ListFindings(ctx, &awsinspector2.ListFindingsInput{}); err != nil {
					return nil, err
				}
				return []collector.Record{{ID: "insp-1", Name: "insp-1"}}, nil
			},
		},
	}
	outcome, err := c.CollectReport(context.Background(), Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: []string{"inspector2"}, Retry: RetryConfig{MaxAttempts: 5},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if got := outcome.SDKRetries(); len(got) != 1 || got[0].ErrorClass != retryErrorClassThrottled {
		t.Fatalf("outcome.SDKRetries() = %+v, want one throttled bucket", got)
	}
	series := counterSeries(t, reader, collector.MetricsPrefix+"aws_sdk_retries_total")
	found := false
	for key, value := range series {
		if strings.Contains(key, "region=") {
			t.Fatalf("series %q carries a region label", key)
		}
		if strings.Contains(key, "error_class=ok") {
			t.Fatalf("series %q mislabels the retry class with the final outcome", key)
		}
		if strings.Contains(key, "service=inspector2") && strings.Contains(key, "error_class=throttled") && value >= 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("aws_sdk_retries_total series = %v, want inspector2/throttled >= 1", series)
	}
}

// TestServiceAndPostureReadLogsCarryTraceContext proves the service read
// and posture read lines are emitted with the claim span active, so the
// canonical logger stamps the incoming traceparent's trace_id and a
// non-empty span_id beside the message.
func TestServiceAndPostureReadLogsCarryTraceContext(t *testing.T) {
	traceIDBytes, err := hex.DecodeString("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatalf("hex.DecodeString(trace id) error = %v", err)
	}
	spanIDBytes, err := hex.DecodeString("00f067aa0ba902b7")
	if err != nil {
		t.Fatalf("hex.DecodeString(span id) error = %v", err)
	}
	var tid trace.TraceID
	copy(tid[:], traceIDBytes)
	var sid trace.SpanID
	copy(sid[:], spanIDBytes)
	remote := trace.NewSpanContext(trace.SpanContextConfig{TraceID: tid, SpanID: sid, TraceFlags: trace.FlagsSampled, Remote: true})

	tp := sdktrace.NewTracerProvider()
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	claimCtx, claimSpan := tp.Tracer(telemetryScope).Start(trace.ContextWithRemoteSpanContext(context.Background(), remote), "aws_cloud.collect")
	defer claimSpan.End()

	var logs bytes.Buffer
	bootstrap := telemetrycontract.Bootstrap{ServiceName: "eshu-collector-aws-cloud", ServiceNamespace: telemetrycontract.DefaultServiceNamespace}
	logger := telemetrycontract.NewLoggerWithWriter(bootstrap, collector.ComponentID, "collector", &logs)

	stub := newTailStub(t, nil)
	config := Config{
		AccountID: "123456789012", Regions: []string{"us-east-1"},
		Services: []string{"iam", "inspector2"}, Limits: collector.DefaultResourceUse(),
		Retry: RetryConfig{MaxAttempts: 1},
	}
	reader := findingRetryCollector(stubAWSConfig(t, stub))
	fake := func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		return []collector.Record{{ID: "arn:iam", Name: "iam"}}, nil
	}
	reader.Loaders = configureInspector2Loader(map[string]Loader{"iam": fake}, config, cfgTimeFixed)
	reader.Logger = logger
	if _, err := reader.CollectReport(claimCtx, config); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}

	saw := map[string]int{}
	for _, line := range logLines(t, &logs) {
		message := logString(line, "message")
		if message != "service read" && message != "posture read" {
			continue
		}
		saw[message]++
		if got := logString(line, "trace_id"); got != tid.String() {
			t.Errorf("%s trace_id = %q, want incoming traceparent %q (line %v)", message, got, tid.String(), line)
		}
		if got := logString(line, "span_id"); got == "" || got == "0000000000000000" {
			t.Errorf("%s span_id = %q, want non-empty (line %v)", message, got, line)
		}
	}
	if saw["service read"] == 0 || saw["posture read"] == 0 {
		t.Fatalf("saw = %v, want service read and posture read lines; logs: %s", saw, logs.String())
	}
}
