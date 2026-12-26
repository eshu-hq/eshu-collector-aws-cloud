// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	"github.com/eshu-hq/eshu-sdk/collector/health"
)

// errWriter fails every write so the health-line best-effort path is
// exercised without touching the process stderr.
type errWriter struct{}

func (errWriter) Write(p []byte) (int, error) {
	return 0, errors.New("write failed")
}

// TestCollectLivePlanRequiresRedactionKey proves the live entry point
// fails closed before any AWS call when the ECS service is selected
// without the fixed redaction-key reference.
func TestCollectLivePlanRequiresRedactionKey(t *testing.T) {
	t.Parallel()

	plan := stdioPlan{liveMode: true}
	plan.live.Services = []string{"ecs"}
	plan.live.RedactionKeyEnv = "WRONG_ENV_NAME"
	var stderr strings.Builder
	if _, _, err := collectLivePlan(context.Background(), plan, &stderr); err == nil {
		t.Fatal("collectLivePlan(ecs without key env) = nil, want redaction error")
	}
}

// TestCollectStdioPlanRejectsMissingInput proves the file-mode plan
// surfaces the open error instead of collecting an empty report.
func TestCollectStdioPlanRejectsMissingInput(t *testing.T) {
	t.Parallel()

	plan := stdioPlan{inputPath: filepath.Join(t.TempDir(), "does-not-exist.json")}
	var stderr strings.Builder
	if _, _, err := collectStdioPlan(context.Background(), plan, &stderr); err == nil {
		t.Fatal("collectStdioPlan(missing input) = nil, want open error")
	}
}

// TestCollectStdioPlanDispatchesLiveMode proves the live-mode plan reaches
// the live collector (and its redaction gate) instead of the file reader.
func TestCollectStdioPlanDispatchesLiveMode(t *testing.T) {
	t.Parallel()

	plan := stdioPlan{liveMode: true}
	plan.live.Services = []string{"ecs"}
	plan.live.RedactionKeyEnv = "WRONG_ENV_NAME"
	var stderr strings.Builder
	if _, _, err := collectStdioPlan(context.Background(), plan, &stderr); err == nil {
		t.Fatal("collectStdioPlan(live without key) = nil, want redaction error")
	}
}

// TestCollectStdioPlanRejectsMalformedInput proves the file-mode plan
// surfaces the report decode error instead of collecting garbage.
func TestCollectStdioPlanRejectsMalformedInput(t *testing.T) {
	t.Parallel()

	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{not a report"), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	var stderr strings.Builder
	if _, _, err := collectStdioPlan(context.Background(), stdioPlan{inputPath: bad}, &stderr); err == nil {
		t.Fatal("collectStdioPlan(malformed input) = nil, want decode error")
	}
}

// TestParseSDKStdioRejectsMalformedFileModeOptions proves every
// present-but-malformed file-mode option fails the request closed with a
// naming error instead of silently defaulting.
func TestParseSDKStdioRejectsMalformedFileModeOptions(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		config  string
		wantMsg string
	}{
		{"input not a string", `{"source":{"input":42}}`, `config "source.input" must be a string`},
		{"sourceURI not a string", `{"source":{"input":"x","sourceURI":42}}`, `config "source.sourceURI" must be a string`},
		{"previousDigest not a string", `{"source":{"input":"x"},"freshness":{"previousDigest":42}}`, `config "freshness.previousDigest" must be a string`},
		{"limits not a number", `{"source":{"input":"x"},"limits":{"maxRecordsPerClaim":"many"}}`, `config "limits.maxRecordsPerClaim" must be a number`},
	}
	for _, tc := range cases {
		input := `{"protocol_version":"collector-sdk/v1alpha1","config":` + tc.config + `}`
		_, err := parseSDKStdio(strings.NewReader(input))
		if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
			t.Errorf("%s: error = %v, want it to contain %q", tc.name, err, tc.wantMsg)
		}
	}
}

// TestCollectLocalFlagsRejectsBadInput proves the local-flags path fails
// closed on a missing file and on a file that is not a report, before
// any collection runs.
func TestCollectLocalFlagsRejectsBadInput(t *testing.T) {
	t.Parallel()

	if _, err := collectLocalFlags(filepath.Join(t.TempDir(), "does-not-exist.json"), "aws://x", "", collector.DefaultResourceUse()); err == nil {
		t.Error("collectLocalFlags(missing) = nil, want open error")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{not a report"), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}
	if _, err := collectLocalFlags(bad, "aws://x", "", collector.DefaultResourceUse()); err == nil {
		t.Error("collectLocalFlags(malformed) = nil, want decode error")
	}
}

// TestLogHealthToleratesWriteFailure proves the health line is best
// effort: a failing stderr neither panics nor reports success.
func TestLogHealthToleratesWriteFailure(t *testing.T) {
	t.Parallel()

	var ok strings.Builder
	logHealth(&ok, health.Health{}, collector.DefaultResourceUse())
	if !strings.Contains(ok.String(), "collector health:") {
		t.Fatalf("health line = %q, want the health prefix", ok.String())
	}
	// The failing writer must not panic; there is no error to return.
	logHealth(errWriter{}, health.Health{}, collector.DefaultResourceUse())
}

// TestNestedOptionalNumberRejectsMalformed proves the number gate
// distinguishes wrong types, non-integers, and non-positive values from
// a valid positive integer.
func TestNestedOptionalNumberRejectsMalformed(t *testing.T) {
	t.Parallel()

	config := func(v any) map[string]any {
		return map[string]any{"limits": map[string]any{"maxRecordsPerClaim": v}}
	}
	if _, _, err := nestedOptionalNumber(config("many"), "limits", "maxRecordsPerClaim"); err == nil {
		t.Error("nestedOptionalNumber(string) = nil, want type error")
	}
	if _, _, err := nestedOptionalNumber(config(1.5), "limits", "maxRecordsPerClaim"); err == nil {
		t.Error("nestedOptionalNumber(1.5) = nil, want integer error")
	}
	if _, _, err := nestedOptionalNumber(config(float64(0)), "limits", "maxRecordsPerClaim"); err == nil {
		t.Error("nestedOptionalNumber(0) = nil, want positive error")
	}
	got, present, err := nestedOptionalNumber(config(float64(7)), "limits", "maxRecordsPerClaim")
	if err != nil || !present || got != 7 {
		t.Fatalf("nestedOptionalNumber(7) = (%d, %v, %v), want (7, true, nil)", got, present, err)
	}
	if _, present, err := nestedOptionalNumber(map[string]any{}, "limits", "maxRecordsPerClaim"); err != nil || present {
		t.Fatalf("nestedOptionalNumber(missing) = (%v, %v), want (false, nil)", present, err)
	}
}

// TestParseSDKStdioDefaultsEmptyGeneration proves a request without a
// claim generation still yields the canonical first-generation plan
// instead of an empty generation id.
func TestParseSDKStdioDefaultsEmptyGeneration(t *testing.T) {
	t.Parallel()

	input := `{"protocol_version":"collector-sdk/v1alpha1","config":{"source":{"input":"../../testdata/complete.json"}}}`
	plan, err := parseSDKStdio(strings.NewReader(input))
	if err != nil {
		t.Fatalf("parseSDKStdio() error = %v", err)
	}
	if plan.claim.GenerationID != "generation-1" {
		t.Fatalf("generation = %q, want the canonical default", plan.claim.GenerationID)
	}
}

// TestResolveLiveRedactionKeySkipsWithoutECS proves a claim that selects
// no ECS service needs no redaction key and returns the zero key.
func TestResolveLiveRedactionKeySkipsWithoutECS(t *testing.T) {
	t.Parallel()

	config := live.Config{Services: []string{"ec2", "s3"}}
	key, err := resolveLiveRedactionKey(config, os.LookupEnv)
	if err != nil {
		t.Fatalf("resolveLiveRedactionKey(no ecs) error = %v", err)
	}
	if !key.IsZero() {
		t.Fatal("resolveLiveRedactionKey(no ecs) returned a non-zero key")
	}
	badRef := live.Config{Services: []string{"ecs"}, RedactionKeyEnv: "WRONG_ENV_NAME"}
	if _, err := resolveLiveRedactionKey(badRef, os.LookupEnv); err == nil {
		t.Fatal("resolveLiveRedactionKey(wrong env) = nil, want reference error")
	}
	unset := live.Config{Services: []string{"ecs"}, RedactionKeyEnv: "ESHU_AWS_REDACTION_KEY"}
	if _, err := resolveLiveRedactionKey(unset, func(string) (string, bool) { return "", false }); err == nil {
		t.Fatal("resolveLiveRedactionKey(unset env) = nil, want presence error")
	}
}
