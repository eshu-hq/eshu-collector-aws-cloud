// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// logLines decodes the JSON log lines a test collector wrote.
func logLines(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	for _, raw := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if raw == "" {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal([]byte(raw), &line); err != nil {
			t.Fatalf("log line %q is not JSON: %v", raw, err)
		}
		lines = append(lines, line)
	}
	return lines
}

// logString reads one string field of a decoded log line; absent or
// non-string fields read as empty.
func logString(line map[string]any, key string) string {
	if value, ok := line[key].(string); ok {
		return value
	}
	return ""
}

// TestCollectReportLogsOneLinePerServiceRegionRead proves each read leaves
// exactly one structured line carrying service, region, duration_ms, the
// outcome class, and the error code, so a 3 AM operator can tell which
// service slowed or failed the claim from logs alone.
func TestCollectReportLogsOneLinePerServiceRegionRead(t *testing.T) {
	t.Parallel()

	insp := &flakyLoader{failures: []error{errThrottled, errThrottled}}
	var logs bytes.Buffer
	_, err := retryPassCollector(map[string]Loader{
		"inspector2": insp.load,
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}, &logs).CollectReport(context.Background(), retryPassConfig("inspector2", "iam"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	type read struct{ outcome, code, pass string }
	got := map[string][]read{}
	for _, line := range logLines(t, &logs) {
		if line["msg"] != "service read" {
			continue
		}
		service := logString(line, "service")
		if line["region"] != "us-east-1" {
			t.Fatalf("service read line missing region: %v", line)
		}
		if _, ok := line["duration_ms"].(float64); !ok {
			t.Fatalf("service read line missing numeric duration_ms: %v", line)
		}
		outcome := logString(line, "outcome")
		code := logString(line, "error_code")
		pass := logString(line, "pass")
		got[service] = append(got[service], read{outcome, code, pass})
	}
	if want := []read{{"ok", "", "initial"}}; len(got["iam"]) != 1 || got["iam"][0] != want[0] {
		t.Fatalf("iam reads = %+v, want %+v", got["iam"], want)
	}
	want := []read{{"throttled", "ThrottlingException", "initial"}, {"throttled", "ThrottlingException", "end_of_pass_retry"}}
	if len(got["inspector2"]) != 2 || got["inspector2"][0] != want[0] || got["inspector2"][1] != want[1] {
		t.Fatalf("inspector2 reads = %+v, want %+v", got["inspector2"], want)
	}
}

// TestCollectReportBudgetExhaustedLogNamesServiceInFlight proves the log for
// a spent claim budget names the service whose read was running when the
// deadline hit and the services skipped afterwards.
func TestCollectReportBudgetExhaustedLogNamesServiceInFlight(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The budget expires from inside the read, so the in-flight service is
	// deterministic and no wall clock decides the outcome.
	slow := func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		cancel()
		return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
	}
	skipped := func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		t.Error("service read after the claim budget was spent")
		return nil, nil
	}
	_, err := retryPassCollector(map[string]Loader{"iam": slow, "sqs": skipped}, &logs).
		CollectReport(ctx, retryPassConfig("iam", "sqs"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	var inFlight, skippedLine map[string]any
	for _, line := range logLines(t, &logs) {
		switch line["msg"] {
		case "claim budget exhausted during service read":
			inFlight = line
		case "claim budget exhausted; service not read":
			skippedLine = line
		}
	}
	if inFlight == nil || inFlight["service"] != "iam" || inFlight["region"] != "us-east-1" {
		t.Fatalf("in-flight line = %v, want the iam read named", inFlight)
	}
	if skippedLine == nil || skippedLine["service"] != "sqs" || skippedLine["service_in_flight"] != "iam" {
		t.Fatalf("skip line = %v, want sqs skipped with iam named as in flight", skippedLine)
	}
}
