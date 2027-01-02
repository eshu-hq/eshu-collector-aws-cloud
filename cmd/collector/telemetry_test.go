// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// bootstrapForTest bootstraps claim telemetry and restores the previous
// process-default logger in cleanup, because bootstrap replaces it.
func bootstrapForTest(t *testing.T, plan stdioPlan, stderr io.Writer) (context.Context, *claimTelemetry) {
	t.Helper()
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	ctx, tel, err := bootstrapClaimTelemetry(context.Background(), plan, stderr)
	if err != nil {
		t.Fatalf("bootstrapClaimTelemetry() error = %v", err)
	}
	t.Cleanup(func() { tel.shutdown(context.Background()) })
	return ctx, tel
}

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
	ctx, tel := bootstrapForTest(t, plan, &stderr)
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
	ctx, _ := bootstrapForTest(t, stdioPlan{protocol: sdk.ProtocolVersionV1Alpha1}, &stderr)
	if got := trace.SpanContextFromContext(ctx).TraceID().String(); got != testTraceID {
		t.Fatalf("trace id = %q, want %q from TRACEPARENT env", got, testTraceID)
	}
}

// TestClaimTelemetryStampsResultTelemetry proves claim recording surfaces
// bounded prefixed deltas on Result.Telemetry with no account labels.
func TestClaimTelemetryStampsResultTelemetry(t *testing.T) {
	var stderr bytes.Buffer
	plan := stdioPlan{liveMode: true, protocol: sdk.ProtocolVersionV1Alpha1}
	ctx, tel := bootstrapForTest(t, plan, &stderr)
	result := sdk.Result{State: sdk.ResultPartial, Facts: []sdk.Fact{
		{Kind: collector.AWSKindResource}, {Kind: collector.AWSKindResource}, {Kind: collector.AWSKindWarning}, {Kind: collector.CloudKindWarning},
	}}
	tel.recordClaim(ctx, plan, result, 1500*time.Millisecond)
	stamped := tel.stampResultTelemetry(ctx, result, collector.DefaultMaxPageBytes)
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
	if got := counters[collector.MetricsPrefix+"warnings_total|"]; got.Value != 2 {
		t.Errorf("warnings_total = %+v, want 2", got)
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
	if n, err := failing.Write([]byte("x\n")); err == nil || n != 0 {
		t.Fatalf("Write(failing inner) = (%d, %v), want (0, the write error)", n, err)
	}
	if got := string(failing.buf); got != "x\n" {
		t.Fatalf("buffer after failed write = %q, want the unwritten line kept", got)
	}
	// A nil inner defaults to os.Stderr instead of panicking.
	if newDualMessageWriter(nil).inner != os.Stderr {
		t.Fatal("newDualMessageWriter(nil).inner != os.Stderr")
	}
	bare := &dualMessageWriter{}
	if _, err := bare.Write([]byte("partial")); err != nil || bare.inner != os.Stderr {
		t.Fatalf("bare dualMessageWriter Write = %v with inner %v, want stderr default without panic", err, bare.inner)
	}
	// A failure on the second of two lines reports only the flushed first
	// line's bytes and keeps the second line buffered for the next write.
	flaky := &flakyLineWriter{failOnCall: 2}
	multi := newDualMessageWriter(flaky)
	payload := []byte("{\"message\":\"one\"}\n{\"message\":\"two\"}\n")
	if n, err := multi.Write(payload); err == nil || n >= len(payload) {
		t.Fatalf("Write(two lines, second fails) = (%d, %v), want n < %d with the error", n, err, len(payload))
	}
	flaky.failOnCall = 0
	if _, err := multi.Write([]byte("{\"message\":\"three\"}\n")); err != nil {
		t.Fatalf("Write(after failure) error = %v", err)
	}
	if got := flaky.buf.String(); !strings.Contains(got, `"msg":"one"`) || !strings.Contains(got, `"msg":"two"`) || !strings.Contains(got, `"msg":"three"`) {
		t.Fatalf("flushed lines = %q, want one, two, and three with msg keys", got)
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

// TestStampResultTelemetryDropsOverBudget proves a stamped result larger
// than the page budget drops Telemetry with a WARN instead of shipping an
// over-budget page.
func TestStampResultTelemetryDropsOverBudget(t *testing.T) {
	var stderr bytes.Buffer
	plan := stdioPlan{liveMode: true, protocol: sdk.ProtocolVersionV1Alpha1}
	ctx, tel := bootstrapForTest(t, plan, &stderr)
	result := sdk.Result{State: sdk.ResultComplete, Facts: []sdk.Fact{{Kind: collector.AWSKindResource, StableKey: strings.Repeat("k", 70_000)}}}
	tel.recordClaim(ctx, plan, result, time.Millisecond)
	stamped := tel.stampResultTelemetry(ctx, result, 1)
	if stamped.Telemetry != nil {
		t.Fatalf("Telemetry = %+v, want dropped over budget", stamped.Telemetry)
	}
	if !strings.Contains(stderr.String(), "collector telemetry dropped") {
		t.Fatalf("stderr = %q, want the bounded drop WARN", stderr.String())
	}
	if kept := tel.stampResultTelemetry(ctx, result, collector.DefaultMaxPageBytes); kept.Telemetry == nil {
		t.Fatal("stamp under the default budget dropped telemetry")
	}
}

// telemetryCounterTotals sums counter deltas by metric name and rejects
// any region label.
func telemetryCounterTotals(t *testing.T, telemetry *sdk.Telemetry) map[string]float64 {
	t.Helper()
	if telemetry == nil {
		t.Fatal("Telemetry = nil, want recorded deltas")
	}
	totals := map[string]float64{}
	for _, counter := range telemetry.Counters {
		if _, ok := counter.Labels["region"]; ok {
			t.Fatalf("counter %q carries a region label: %v", counter.Name, counter.Labels)
		}
		totals[counter.Name] += counter.Value
	}
	for _, hist := range telemetry.Histograms {
		if _, ok := hist.Labels["region"]; ok {
			t.Fatalf("histogram %q carries a region label: %v", hist.Name, hist.Labels)
		}
	}
	return totals
}

// TestRunStdioMultiPageTelemetryCountsAllFacts proves page zero's
// Telemetry totals every collected fact and warning across all pages,
// while the snapshot-resumed page one carries no telemetry at all. It
// drives process-global telemetry, so it must not run in parallel.
func TestRunStdioMultiPageTelemetryCountsAllFacts(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	claim := sdk.Claim{Scope: sdk.Scope{ID: "component:aws-cloud-primary", Kind: "component"}}
	walkSnapshots := map[string]any{"snapshot": map[string]any{"dir": t.TempDir()}}
	single, _ := runStdio(t, sdkRequest{ProtocolVersion: collector.ProtocolVersionV1Alpha3, Claim: claim, Config: stdioFileConfig(t, walkSnapshots)})
	maxSingle, totalBytes := 0, 0
	var wantWarnings int64
	for _, fact := range single.Facts {
		size, err := collector.FactWireBytes(fact)
		if err != nil {
			t.Fatalf("FactWireBytes error = %v", err)
		}
		totalBytes += size
		maxSingle = max(maxSingle, size)
		if fact.Kind == collector.AWSKindWarning || fact.Kind == collector.CloudKindWarning || fact.Kind == collector.FactKindWarning {
			wantWarnings++
		}
	}
	bound := float64(maxSingle + (totalBytes-maxSingle)/2)
	paged := func(cursor string) stdioPagedResult {
		config := stdioFileConfig(t, map[string]any{"limits": map[string]any{"maxPageBytes": bound}, "snapshot": walkSnapshots["snapshot"]})
		request := sdkRequest{ProtocolVersion: collector.ProtocolVersionV1Alpha3, Claim: claim, Config: config}
		if cursor != "" {
			request.Continuation = &collector.PageContinuation{Cursor: cursor}
		}
		decoded, _ := runStdio(t, request)
		return decoded
	}
	page0 := paged("")
	if page0.Page == nil || !page0.Page.More || page0.Page.Cursor == "" {
		t.Fatalf("page0 = %+v, want a continuation page", page0.Page)
	}
	if len(page0.Facts) >= len(single.Facts) {
		t.Fatalf("page0 facts = %d, want a strict subset of %d", len(page0.Facts), len(single.Facts))
	}
	totals := telemetryCounterTotals(t, page0.Telemetry)
	if got := totals[collector.MetricsPrefix+"facts_emitted_total"]; got != float64(len(single.Facts)) {
		t.Fatalf("facts_emitted_total = %v, want all %d collected facts (page0 emits %d)", got, len(single.Facts), len(page0.Facts))
	}
	if got := totals[collector.MetricsPrefix+"warnings_total"]; got != float64(wantWarnings) {
		t.Fatalf("warnings_total = %v, want %d collected warning facts", got, wantWarnings)
	}
	page1 := paged(page0.Page.Cursor)
	if page1.Telemetry != nil {
		t.Fatalf("resumed page Telemetry = %+v, want nil (no page-zero replay)", page1.Telemetry)
	}
}

// liveTelemetryRegions is the ten-region set the cardinality and live-mode
// tests read across.
var liveTelemetryRegions = []string{"us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-west-2", "eu-central-1", "ap-south-1", "ap-northeast-1", "sa-east-1"}

// fakeLiveReader builds a live collector whose AWS surface is the given
// loaders, wired to the bootstrap logger.
func fakeLiveReader(logger *slog.Logger, loaders map[string]live.Loader) live.Collector {
	return live.Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			return aws.Config{Region: region, RetryMode: aws.RetryModeStandard}, nil
		},
		VerifyIdentity: func(context.Context, aws.Config) (live.VerifiedIdentity, error) {
			return live.VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, nil
		},
		Backoff: zeroBackoff,
		Loaders: loaders,
		Logger:  logger,
	}
}

// runLiveTelemetryClaim runs one fake-loader live claim under one
// bootstrap: collect span, service reads, claim recording, and stamp.
func runLiveTelemetryClaim(t *testing.T, services, regions []string, loaders map[string]live.Loader, extra func(context.Context, *claimTelemetry)) (sdk.Result, string, *tracetest.SpanRecorder) {
	t.Helper()
	var stderr bytes.Buffer
	plan := stdioPlan{liveMode: true, protocol: collector.ProtocolVersionV1Alpha3, traceContext: &sdk.TraceContext{Traceparent: testTraceparent}}
	ctx, tel := bootstrapForTest(t, plan, &stderr)
	recorder := tracetest.NewSpanRecorder()
	tel.runtime.TracerProvider.RegisterSpanProcessor(recorder)
	plan.logger, plan.telemetry = tel.logger, tel
	plan.live = live.Config{
		AccountID: "111122223333", Regions: regions, Services: services,
		RedactionKeyEnv: "ESHU_AWS_REDACTION_KEY", SourceURI: "https://example.invalid/source/aws-cloud",
		Limits: collector.DefaultResourceUse(), Retry: live.RetryConfig{MaxAttempts: 10},
	}
	plan.claim = demoClaim()
	reader := fakeLiveReader(tel.logger, loaders)
	spanCtx, span := tel.startCollectSpan(ctx, "live")
	result, _, err := collectLiveWith(spanCtx, plan, func(string) (string, bool) { return "test-redaction-material", true }, reader)
	span.End()
	if err != nil {
		t.Fatalf("collectLiveWith() error = %v", err)
	}
	if extra != nil {
		extra(spanCtx, tel)
	}
	collected := snapshotCollectedResult(result)
	tel.recordClaim(ctx, plan, claimTelemetryResult(collected, result), time.Second)
	return tel.stampResultTelemetry(ctx, result, collector.DefaultMaxPageBytes), stderr.String(), recorder
}

// TestLiveTelemetryCardinalityThirtyServicesTenRegions proves a worst-case
// mixed-outcome and multi-retry-class run across all 30 services and 10
// regions (plus posture reads) stays strictly below MaxTelemetrySeries with
// no region label anywhere and passes Telemetry.Validate().
func TestLiveTelemetryCardinalityThirtyServicesTenRegions(t *testing.T) {
	result, _, _ := runLiveTelemetryClaim(t, live.SupportedServices, liveTelemetryRegions, mixedOutcomeLoaders(),
		func(ctx context.Context, tel *claimTelemetry) { collectPostureForTest(t, ctx, tel.logger) })
	_ = telemetryCounterTotals(t, result.Telemetry)
	assertMixedOutcomeTelemetrySeries(t, result.Telemetry)
	series := len(result.Telemetry.Counters) + len(result.Telemetry.Histograms)
	if series >= sdk.MaxTelemetrySeries {
		t.Fatalf("telemetry series = %d, want strictly below MaxTelemetrySeries %d", series, sdk.MaxTelemetrySeries)
	}
	if err := result.Telemetry.Validate(); err != nil {
		t.Fatalf("Telemetry.Validate() error = %v (series=%d)", err, series)
	}
	t.Logf("30 services x 10 regions mixed-outcome worst-case: %d telemetry series", series)
}

// TestLiveModeTelemetryAcrossRebootstraps proves two consecutive
// bootstrapClaimTelemetry live claims in one process each record their
// service reads (ok, throttled, end-of-pass retried) and posture reads
// onto their own Result.Telemetry, with service_read spans parented
// under aws_cloud.collect and trace-correlated read logs.
func TestLiveModeTelemetryAcrossRebootstraps(t *testing.T) {
	for run := 1; run <= 2; run++ {
		var inspCalls atomic.Int32
		loaders := map[string]live.Loader{
			"iam": func(_ context.Context, cfg aws.Config, _ live.VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:aws:iam::111122223333:role/r", Name: "r"}}, nil
			},
			"inspector2": func(_ context.Context, cfg aws.Config, _ live.VerifiedIdentity) ([]collector.Record, error) {
				if inspCalls.Add(1) == 1 {
					return nil, &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}
				}
				return []collector.Record{{ID: "arn:aws:inspector2:r", Name: "i"}}, nil
			},
		}
		result, stderr, recorder := runLiveTelemetryClaim(t, []string{"iam", "inspector2"}, []string{"us-east-1"}, loaders,
			func(ctx context.Context, tel *claimTelemetry) { collectPostureForTest(t, ctx, tel.logger) })
		totals := telemetryCounterTotals(t, result.Telemetry)
		prefix := collector.MetricsPrefix
		for name, want := range map[string]float64{"claims_total": 1, "aws_api_throttles_total": 1} {
			if got := totals[prefix+name]; got != want {
				t.Fatalf("run %d %s = %v, want %v (all: %v)", run, name, got, want, totals)
			}
		}
		if got := totals[prefix+"aws_api_calls_total"]; got < 4 {
			t.Fatalf("run %d aws_api_calls_total = %v, want ok+throttled+retried+posture reads", run, got)
		}
		if got := totals[prefix+"pages_total"]; got < 2 {
			t.Fatalf("run %d pages_total = %v, want posture coverage+findings pages", run, got)
		}
		hists := map[string]bool{}
		for _, h := range result.Telemetry.Histograms {
			hists[h.Name] = true
		}
		if !hists[prefix+"read_duration_seconds"] || !hists[prefix+"collect_duration_seconds"] {
			t.Fatalf("run %d histograms = %v, want read and collect durations", run, hists)
		}
		if err := result.Telemetry.Validate(); err != nil {
			t.Fatalf("run %d Telemetry.Validate() error = %v", run, err)
		}
		assertSpanParentage(t, recorder)
		assertReadLogsTraced(t, stderr)
	}
}
