// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// linesWithMessage decodes the log lines whose msg is message.
func linesWithMessage(t *testing.T, sink *syncBuffer, message string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, raw := range sink.lines() {
		if len(raw) == 0 {
			continue
		}
		var line map[string]any
		if err := json.Unmarshal(raw, &line); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", raw, err)
		}
		if line["msg"] == message {
			out = append(out, line)
		}
	}
	return out
}

// requireLine asserts the fields of the one log line among lines.
func requireLine(t *testing.T, lines []map[string]any, want map[string]any) {
	t.Helper()
	if len(lines) != 1 {
		t.Fatalf("log lines = %v, want one", lines)
	}
	for key, value := range want {
		if got, ok := lines[0][key]; !ok || got != value {
			t.Errorf("log field %s = %#v, want %#v", key, got, value)
		}
	}
}

// TestInspector2PostureReadLogsOneLine proves each region's posture read leaves
// one `posture read` line with the fields docs/reference/configuration.md names,
// at warn level only when the read was truncated or canceled.
func TestInspector2PostureReadLogsOneLine(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		reply func(t *testing.T, cancel context.CancelFunc, w http.ResponseWriter, r *http.Request, call tailStubCall) bool
		want  map[string]any
	}{
		{
			name: "ok",
			want: map[string]any{
				"level": "INFO", "outcome": "ok", "coverage_pages": 1.0, "finding_pages": 1.0,
				"rows": 2.0, "stop_reason": "", "error_code": "",
			},
		},
		{
			name: "optional denial",
			reply: func(t *testing.T, _ context.CancelFunc, w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
				if call.kind != "posture" {
					return false
				}
				serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
				return true
			},
			want: map[string]any{
				"level": "INFO", "outcome": "optional_denial", "coverage_pages": 1.0, "finding_pages": 0.0,
				"rows": 1.0, "stop_reason": "", "error_code": "",
			},
		},
		{
			name: "truncated",
			reply: func(t *testing.T, _ context.CancelFunc, w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				if call.kind != "posture" {
					return false
				}
				if call.n == 1 {
					serveJSON(t, findingsPage("p2", postureFindingJSON(t, "folded", "HIGH", "i-0folded")))(w, r)
					return true
				}
				serveJSONError(t, w, http.StatusTooManyRequests, "ThrottlingException")
				return true
			},
			want: map[string]any{
				"level": "WARN", "outcome": "truncated", "coverage_pages": 1.0, "finding_pages": 1.0,
				"rows": 2.0, "stop_reason": "read_error", "error_code": "FINDINGS_READ_ERROR_TRUNCATED",
			},
		},
		{
			name: "canceled",
			reply: func(_ *testing.T, cancel context.CancelFunc, _ http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				if call.kind != "coverage" {
					return false
				}
				cancel()
				holdUntilClientGivesUp(r)
				return true
			},
			want: map[string]any{
				"level": "WARN", "outcome": "canceled", "coverage_pages": 0.0, "finding_pages": 0.0,
				"rows": 0.0, "stop_reason": "", "error_code": "",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				return tc.reply != nil && tc.reply(t, cancel, w, r, call)
			})
			logs := &syncBuffer{}
			_, err := tailClaim{logs: logs}.run(ctx, t, stub)
			if (err != nil) != (tc.want["outcome"] == "canceled") {
				t.Fatalf("CollectReport error = %v", err)
			}
			lines := linesWithMessage(t, logs, "posture read")
			requireLine(t, lines, tc.want)
			requireLine(t, lines, map[string]any{
				"account_id": "123456789012", "service": "inspector2", "region": "us-east-1",
			})
			if _, ok := lines[0]["duration_ms"].(float64); !ok {
				t.Errorf("duration_ms = %#v, want a number", lines[0]["duration_ms"])
			}
		})
	}
}

// TestInspector2PostureRecordBudgetCutIsLogged proves a record-budget cut logs
// how many rows it dropped and the budget that forced it, and a claim that fits
// logs nothing.
func TestInspector2PostureRecordBudgetCutIsLogged(t *testing.T) {
	t.Parallel()

	const message = "posture rows cut to the record budget"
	limits := collector.DefaultResourceUse()
	limits.MaxRecordsPerClaim = 8
	logs := &syncBuffer{}
	if _, err := (tailClaim{limits: limits, logs: logs}).run(context.Background(), t, coverageOfThree(t)); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	requireLine(t, linesWithMessage(t, logs, message), map[string]any{
		"level": "WARN", "account_id": "123456789012", "dropped_rows": 3.0, "max_records_per_claim": 8.0,
	})

	limits.MaxRecordsPerClaim = 9
	fits := &syncBuffer{}
	if _, err := (tailClaim{limits: limits, logs: fits}).run(context.Background(), t, coverageOfThree(t)); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if lines := linesWithMessage(t, fits, message); len(lines) != 0 {
		t.Errorf("log lines = %v, want none when every row fits", lines)
	}
}
