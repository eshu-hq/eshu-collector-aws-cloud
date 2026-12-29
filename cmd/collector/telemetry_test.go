// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/trace"
)

const (
	testTraceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	testTraceID     = "4bf92f3577b34da6a3ce929d0e0e4736"
)

// TestBootstrapClaimTelemetryExtractsRequestTraceContext proves the W3C
// carrier on the request becomes the active trace and that canonical
// stderr logs correlate to it with both message keys present. It mutates
// process-global telemetry state, so it must not run in parallel.
func TestBootstrapClaimTelemetryExtractsRequestTraceContext(t *testing.T) {
	var stderr bytes.Buffer
	plan := stdioPlan{protocol: sdk.ProtocolVersionV1Alpha1, traceContext: &sdk.TraceContext{Traceparent: testTraceparent}}
	ctx, tel, err := bootstrapClaimTelemetry(context.Background(), plan, &stderr)
	if err != nil {
		t.Fatalf("bootstrapClaimTelemetry() error = %v", err)
	}
	defer tel.shutdown(context.Background())
	if got := trace.SpanContextFromContext(ctx).TraceID().String(); got != testTraceID {
		t.Fatalf("trace id = %q, want %q from req.TraceContext", got, testTraceID)
	}
	spanCtx, span := tel.startCollectSpan(ctx, "live")
	tel.logger.InfoContext(spanCtx, "service read", "service", "ec2", "duration_ms", 3)
	span.End()
	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &record); err != nil {
		t.Fatalf("stderr = %q, want one JSON record: %v", stderr.String(), err)
	}
	for key, want := range map[string]any{
		"message": "service read", "msg": "service read", "severity_text": "INFO",
		"service_name": telemetryServiceName, "service_namespace": "eshu",
		"component": collector.ComponentID, "runtime_role": "collector",
		"trace_id": testTraceID, "service": "ec2",
	} {
		if record[key] != want {
			t.Errorf("record[%q] = %v, want %v", key, record[key], want)
		}
	}
	if _, ok := record["timestamp"].(string); !ok {
		t.Errorf("record missing string timestamp: %v", record)
	}
	if _, ok := record["span_id"].(string); !ok {
		t.Errorf("record missing string span_id: %v", record)
	}
}

// TestBootstrapClaimTelemetryFallsBackToEnvTraceparent proves a request
// without a carrier still joins the host trace from the environment.
func TestBootstrapClaimTelemetryFallsBackToEnvTraceparent(t *testing.T) {
	t.Setenv("TRACEPARENT", testTraceparent)
	var stderr bytes.Buffer
	ctx, tel, err := bootstrapClaimTelemetry(context.Background(), stdioPlan{protocol: sdk.ProtocolVersionV1Alpha1}, &stderr)
	if err != nil {
		t.Fatalf("bootstrapClaimTelemetry() error = %v", err)
	}
	defer tel.shutdown(context.Background())
	if got := trace.SpanContextFromContext(ctx).TraceID().String(); got != testTraceID {
		t.Fatalf("trace id = %q, want %q from TRACEPARENT env", got, testTraceID)
	}
}

// TestClaimTelemetryStampsResultTelemetry proves claim recording surfaces
// bounded prefixed deltas on Result.Telemetry with no account labels.
func TestClaimTelemetryStampsResultTelemetry(t *testing.T) {
	var stderr bytes.Buffer
	plan := stdioPlan{liveMode: true, protocol: sdk.ProtocolVersionV1Alpha1}
	ctx, tel, err := bootstrapClaimTelemetry(context.Background(), plan, &stderr)
	if err != nil {
		t.Fatalf("bootstrapClaimTelemetry() error = %v", err)
	}
	defer tel.shutdown(context.Background())
	result := sdk.Result{State: sdk.ResultPartial, Facts: []sdk.Fact{
		{Kind: collector.AWSKindResource}, {Kind: collector.AWSKindResource}, {Kind: collector.AWSKindWarning},
	}}
	tel.recordClaim(ctx, plan, result, 1500*time.Millisecond)
	stamped := tel.stampResultTelemetry(ctx, result)
	if stamped.Telemetry == nil {
		t.Fatal("Telemetry = nil, want recorded deltas")
	}
	counters := map[string]sdk.CounterDelta{}
	for _, counter := range stamped.Telemetry.Counters {
		if !strings.HasPrefix(counter.Name, collector.MetricsPrefix) {
			t.Errorf("counter %q misses the manifest prefix", counter.Name)
		}
		for label := range counter.Labels {
			if label == "account_id" || label == "arn" {
				t.Errorf("counter %q carries forbidden label %q", counter.Name, label)
			}
		}
		counters[counter.Name+"|"+counter.Labels["kind"]] = counter
	}
	if got := counters[collector.MetricsPrefix+"claims_total|"]; got.Value != 1 || got.Labels["outcome"] != "partial" || got.Labels["mode"] != "live" {
		t.Errorf("claims_total = %+v, want one live partial claim", got)
	}
	if got := counters[collector.MetricsPrefix+"facts_emitted_total|"+collector.AWSKindResource]; got.Value != 2 {
		t.Errorf("facts_emitted_total[resource] = %+v, want 2", got)
	}
	if got := counters[collector.MetricsPrefix+"warnings_total|"]; got.Value != 1 {
		t.Errorf("warnings_total = %+v, want 1", got)
	}
	found := false
	for _, hist := range stamped.Telemetry.Histograms {
		if hist.Name == collector.MetricsPrefix+"collect_duration_seconds" && hist.Count == 1 {
			found = true
		}
	}
	if !found {
		t.Errorf("histograms = %+v, want one collect duration observation", stamped.Telemetry.Histograms)
	}
	if err := stamped.Telemetry.Validate(); err != nil {
		t.Fatalf("Telemetry.Validate() error = %v", err)
	}
}

// TestRunStdioEmitsTelemetryAndPureStdout proves one stdio invocation
// writes exactly one JSON result document (carrying Telemetry) to stdout
// while every log record stays on stderr.
func TestRunStdioEmitsTelemetryAndPureStdout(t *testing.T) {
	request := sdkRequest{
		ProtocolVersion: collector.ProtocolVersionV1Alpha3,
		Claim:           sdk.Claim{Scope: sdk.Scope{ID: "component:aws-cloud-primary", Kind: "component"}},
		TraceContext:    &sdk.TraceContext{Traceparent: testTraceparent},
		Config:          map[string]any{"source": map[string]any{"input": "../../testdata/complete.json"}},
	}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(request); err != nil {
		t.Fatalf("json.Encode(request) error = %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr); err != nil {
		t.Fatalf("run(--sdk-stdio) error = %v", err)
	}
	decoder := json.NewDecoder(&stdout)
	var result sdk.Result
	if err := decoder.Decode(&result); err != nil {
		t.Fatalf("stdout is not one JSON result: %v", err)
	}
	if decoder.More() {
		t.Fatal("stdout carries more than the single result document")
	}
	if result.Telemetry == nil || len(result.Telemetry.Counters) == 0 {
		t.Fatalf("result.Telemetry = %+v, want claim deltas", result.Telemetry)
	}
	if strings.Contains(stdout.String(), "service read") {
		t.Fatal("stdout leaked a log record")
	}
}

// TestDualMessageWriter proves the msg duplicate, partial-write buffering,
// and non-JSON passthrough of the stderr writer shim.
func TestDualMessageWriter(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	writer := &dualMessageWriter{inner: &out}
	if _, err := writer.Write([]byte(`{"message":"service read","service":"ec2"}`)); err != nil {
		t.Fatalf("Write(partial) error = %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("partial line flushed early: %q", out.String())
	}
	if _, err := writer.Write([]byte("\nplain line\n")); err != nil {
		t.Fatalf("Write(rest) error = %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	var record map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &record); err != nil {
		t.Fatalf("first line = %q, want JSON: %v", lines[0], err)
	}
	if record["msg"] != "service read" || record["message"] != "service read" {
		t.Fatalf("record = %v, want msg and message both set", record)
	}
	if lines[1] != "plain line" {
		t.Fatalf("second line = %q, want untouched passthrough", lines[1])
	}
	if got := string(dualMessageLine([]byte(`{"msg":"x"}`))); got != `{"msg":"x"}` {
		t.Fatalf("dualMessageLine(no message) = %q, want untouched", got)
	}
	failing := &dualMessageWriter{inner: errWriter{}}
	if _, err := failing.Write([]byte("x\n")); err == nil {
		t.Fatal("Write(failing inner) = nil, want the write error")
	}
}

// TestCanonicalLoggerCarriesDualKeys proves the no-bootstrap logger used
// by direct liveCollector calls emits the same dual-key canonical JSON.
func TestCanonicalLoggerCarriesDualKeys(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	canonicalLogger(&stderr).Info("posture read", "duration_ms", 5, "outcome", "ok")
	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(stderr.Bytes()), &record); err != nil {
		t.Fatalf("stderr = %q, want one JSON record: %v", stderr.String(), err)
	}
	if record["msg"] != "posture read" || record["message"] != "posture read" || record["outcome"] != "ok" {
		t.Fatalf("record = %v, want dual keys plus posture fields", record)
	}
}
