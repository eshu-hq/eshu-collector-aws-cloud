// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// TestInspector2PostureReadRunsAfterEveryServiceAndRetry pins the claim's
// request order: inspector2's bounded part keeps its alphabetical slot, a
// throttled region is retried at the end of its pass, and every region's
// posture comes after all of that.
func TestInspector2PostureReadRunsAfterEveryServiceAndRetry(t *testing.T) {
	t.Parallel()

	stub := newTailStub(t, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
		if call.region != "us-east-1" || call.kind != "emission:CRITICAL" || call.n != 1 {
			return false
		}
		serveJSONError(t, w, http.StatusTooManyRequests, "ThrottlingException")
		return true
	})
	outcome, err := tailClaim{regions: []string{"us-east-1", "us-west-2"}}.run(context.Background(), t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	want := []string{
		"us-east-1 iam",
		"us-east-1 status", "us-east-1 aggregation", "us-east-1 emission:CRITICAL",
		"us-east-1 lambda",
		"us-east-1 status", "us-east-1 aggregation", "us-east-1 emission:CRITICAL", "us-east-1 emission:HIGH",
		"us-west-2 status", "us-west-2 aggregation", "us-west-2 emission:CRITICAL", "us-west-2 emission:HIGH",
		"us-west-2 lambda",
		"us-east-1 coverage", "us-east-1 posture",
		"us-west-2 coverage", "us-west-2 posture",
	}
	if got := stub.events(); !slices.Equal(got, want) {
		t.Errorf("request order:\n got %q\nwant %q", got, want)
	}
	if len(outcome.WarningObservations) != 0 {
		t.Errorf("warnings = %+v, want none after the retry recovered", outcome.WarningObservations)
	}
}

// TestInspector2PostureStreamNeverEmitsFindings proves that without
// resource_types the findings come from one dedicated stream per severity
// label, with no resource-type criterion, and a finding only the posture
// stream sees reaches the rollups but not cloud_security_finding.
func TestInspector2PostureStreamNeverEmitsFindings(t *testing.T) {
	t.Parallel()

	stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind != "posture" {
			return false
		}
		serveJSON(t, findingsPage("", postureFindingJSON(t, "posture-only", "HIGH", "i-0postureonly")))(w, r)
		return true
	})
	outcome, err := tailClaim{}.run(context.Background(), t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	var findings []string
	for _, finding := range outcome.SecurityFindings {
		findings = append(findings, finding.FindingID)
	}
	if len(findings) != 1 || !strings.Contains(findings[0], "finding/emitted") {
		t.Errorf("findings = %v, want only the emission stream's finding", findings)
	}
	for _, kind := range []string{"emission:CRITICAL", "emission:HIGH", "posture"} {
		if got := stub.saw("us-east-1", kind); got != 1 {
			t.Errorf("%s requests = %d, want 1", kind, got)
		}
	}
	rows := postureRows(outcome)
	if !slices.ContainsFunc(rows, func(row string) bool { return strings.HasPrefix(row, "i-0postureonly ") }) {
		t.Errorf("postures = %v, want the posture-only finding folded", rows)
	}
}

// TestInspector2FailedBoundedPartStartsNoPostureRead proves the posture is read
// only for a region whose bounded part was recorded as read. A posture row for
// a failed region would stop core from carrying the region's prior facts.
func TestInspector2FailedBoundedPartStartsNoPostureRead(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name       string
		reply      func(t *testing.T, w http.ResponseWriter, r *http.Request, call tailStubCall) bool
		wantFailed bool
	}{
		{
			name: "emission validation error",
			reply: func(t *testing.T, w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
				if call.kind != "emission:HIGH" {
					return false
				}
				serveJSONError(t, w, http.StatusBadRequest, "ValidationException")
				return true
			},
			wantFailed: true,
		},
		{
			name: "throttled again on the end-of-pass retry",
			reply: func(t *testing.T, w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
				if call.kind != "emission:CRITICAL" {
					return false
				}
				serveJSONError(t, w, http.StatusTooManyRequests, "ThrottlingException")
				return true
			},
			wantFailed: true,
		},
		{
			name: "account disabled",
			reply: func(t *testing.T, w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				if call.kind != "status" {
					return false
				}
				serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"DISABLED"}}]}`)(w, r)
				return true
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				return tc.reply(t, w, r, call)
			})
			outcome, err := tailClaim{}.run(context.Background(), t, stub)
			if err != nil {
				t.Fatalf("CollectReport error = %v", err)
			}
			if n := stub.saw("us-east-1", "coverage") + stub.saw("us-east-1", "posture"); n != 0 {
				t.Errorf("posture requests = %d (%v), want none", n, stub.events())
			}
			warnings := inspector2Warnings(outcome)
			if tc.wantFailed {
				if len(warnings) != 1 || warnings[0].Attributes["effect"] != "loader-failed" {
					t.Errorf("warnings = %+v, want one loader-failed warning", warnings)
				}
			} else if len(warnings) != 0 {
				t.Errorf("warnings = %+v, want none", warnings)
			}
			if len(outcome.VulnerabilityPostures) != 0 {
				t.Errorf("postures = %v, want none", postureRows(outcome))
			}
		})
	}
}

// TestInspector2PostureReadWithNoBudgetLeftMakesNoCall proves a posture read
// that starts after the deadline issues no request and still reports the
// region as truncated, so core carries the prior posture.
func TestInspector2PostureReadWithNoBudgetLeftMakesNoCall(t *testing.T) {
	t.Parallel()

	ctx := newExpiringContext()
	defer ctx.expire()
	stub := newTailStub(t, nil)
	outcome, err := tailClaim{onLambda: func(string) { ctx.expire() }}.run(ctx, t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if n := stub.saw("us-east-1", "coverage") + stub.saw("us-east-1", "posture"); n != 0 {
		t.Errorf("posture requests = %d, want none with no budget left", n)
	}
	warnings := inspector2Warnings(outcome)
	if len(warnings) != 1 {
		t.Fatalf("inspector2 warnings = %+v, want one posture-truncated warning", warnings)
	}
	requireAttributes(t, warnings[0].Attributes, map[string]any{
		"effect": "posture-truncated", "stream": "coverage", "pages_read": 0, "page_limit": 1000,
		"stop_reason": "claim_deadline", "error_code": "COVERAGE_CLAIM_BUDGET_TRUNCATED",
		"operation": "ListCoverage",
	})
	if len(outcome.SecurityFindings) != 1 || len(outcome.VulnerabilityPostures) != 0 {
		t.Errorf("findings = %d postures = %v, want the emitted finding and no rows", len(outcome.SecurityFindings), postureRows(outcome))
	}
}

// requireAttributes asserts the warning attributes the cases care about.
func requireAttributes(t *testing.T, got, want map[string]any) {
	t.Helper()
	for key, value := range want {
		if got[key] != value {
			t.Errorf("warning attribute %s = %#v, want %#v", key, got[key], value)
		}
	}
}

// TestInspector2PostureDeadlineCutKeepsWhatWasFolded proves a deadline cut in
// either posture stream keeps the rows already folded, marks each truncated
// with the stream's own reason, and a coverage cut starts no findings fold.
func TestInspector2PostureDeadlineCutKeepsWhatWasFolded(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, cutKind, stream, operation, reason string
		firstPage                                func(t *testing.T) string
		wantRows                                 []string
	}{
		{
			name: "coverage", cutKind: "coverage", stream: "coverage", operation: "ListCoverage",
			reason:    "COVERAGE_CLAIM_BUDGET_TRUNCATED",
			firstPage: func(t *testing.T) string { return coveragePage(t, "123456789012", "p2", "i-0covered") },
			wantRows:  []string{"i-0covered TRUNCATED COVERAGE_CLAIM_BUDGET_TRUNCATED truncated"},
		},
		{
			name: "findings fold", cutKind: "posture", stream: "findings", operation: "ListFindings",
			reason: "FINDINGS_CLAIM_BUDGET_TRUNCATED",
			firstPage: func(t *testing.T) string {
				return findingsPage("p2", postureFindingJSON(t, "folded", "HIGH", "i-0folded"))
			},
			wantRows: []string{
				"i-0covered TRUNCATED FINDINGS_CLAIM_BUDGET_TRUNCATED truncated",
				"i-0folded TRUNCATED FINDINGS_CLAIM_BUDGET_TRUNCATED truncated",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := newExpiringContext()
			defer ctx.expire()
			stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				if call.kind != tc.cutKind {
					return false
				}
				if call.n == 1 {
					serveJSON(t, tc.firstPage(t))(w, r)
					return true
				}
				ctx.expire()
				holdUntilClientGivesUp(r)
				return true
			})
			outcome, err := tailClaim{}.run(ctx, t, stub)
			if err != nil {
				t.Fatalf("CollectReport error = %v", err)
			}
			if got := postureRows(outcome); !slices.Equal(got, tc.wantRows) {
				t.Errorf("rows = %q, want %q", got, tc.wantRows)
			}
			if tc.cutKind == "coverage" && stub.saw("us-east-1", "posture") != 0 {
				t.Errorf("posture findings requests = %d, want none after the coverage cut", stub.saw("us-east-1", "posture"))
			}
			warnings := inspector2Warnings(outcome)
			if len(warnings) != 1 {
				t.Fatalf("inspector2 warnings = %+v, want one", warnings)
			}
			if warnings[0].ErrorClass != "network_timeout" {
				t.Errorf("error_class = %s, want network_timeout", warnings[0].ErrorClass)
			}
			requireAttributes(t, warnings[0].Attributes, map[string]any{
				"effect": "posture-truncated", "stream": tc.stream, "pages_read": 1, "page_limit": 1000,
				"stop_reason": "claim_deadline", "error_code": tc.reason, "operation": tc.operation,
				"resource": "region:us-east-1",
			})
		})
	}
}

// TestInspector2PostureReadErrorTruncatesWithItsClass proves a tail error that
// is not the deadline ends the posture as truncated with the real error class
// and never turns the region into a failed one.
func TestInspector2PostureReadErrorTruncatesWithItsClass(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, kind, code, class, stream, reason string
		status, pagesRead, failAt               int
		wantRows                                []string
	}{
		{
			name: "throttled findings fold", kind: "posture", status: http.StatusTooManyRequests,
			code: "ThrottlingException", class: "throttled", stream: "findings",
			reason: "FINDINGS_READ_ERROR_TRUNCATED", pagesRead: 1, failAt: 2,
			wantRows: []string{
				"i-0covered TRUNCATED FINDINGS_READ_ERROR_TRUNCATED truncated",
				"i-0folded TRUNCATED FINDINGS_READ_ERROR_TRUNCATED truncated",
			},
		},
		{
			name: "rejected coverage", kind: "coverage", status: http.StatusBadRequest,
			code: "ValidationException", class: "loader_error", stream: "coverage",
			reason: "COVERAGE_READ_ERROR_TRUNCATED", pagesRead: 0, failAt: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				if call.kind != tc.kind {
					return false
				}
				if call.n < tc.failAt {
					serveJSON(t, findingsPage("p2", postureFindingJSON(t, "folded", "HIGH", "i-0folded")))(w, r)
					return true
				}
				serveJSONError(t, w, tc.status, tc.code)
				return true
			})
			outcome, err := tailClaim{}.run(context.Background(), t, stub)
			if err != nil {
				t.Fatalf("CollectReport error = %v", err)
			}
			warnings := inspector2Warnings(outcome)
			if len(warnings) != 1 {
				t.Fatalf("inspector2 warnings = %+v, want one", warnings)
			}
			if warnings[0].ErrorClass != tc.class || warnings[0].WarningKind != "loader_failed" {
				t.Errorf("warning = %s/%s, want loader_failed/%s", warnings[0].WarningKind, warnings[0].ErrorClass, tc.class)
			}
			requireAttributes(t, warnings[0].Attributes, map[string]any{
				"effect": "posture-truncated", "stream": tc.stream, "pages_read": tc.pagesRead,
				"stop_reason": "read_error", "error_code": tc.reason, "aws_error_code": tc.code,
			})
			if got := postureRows(outcome); !slices.Equal(got, tc.wantRows) {
				t.Errorf("rows = %q, want %q", got, tc.wantRows)
			}
			if tc.kind == "coverage" && stub.saw("us-east-1", "posture") != 0 {
				t.Errorf("posture findings requests = %d, want none", stub.saw("us-east-1", "posture"))
			}
			if len(outcome.SecurityFindings) != 1 {
				t.Errorf("findings = %d, want the emitted one kept", len(outcome.SecurityFindings))
			}
		})
	}
}

// TestInspector2PostureCancellationIsNotTruncation proves context.Canceled
// ends the claim with an error instead of a truncated posture.
func TestInspector2PostureCancellationIsNotTruncation(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ name, cancelOn string }{
		{name: "during coverage", cancelOn: "coverage"},
		{name: "during the findings fold", cancelOn: "posture"},
		{name: "before the posture starts", cancelOn: "lambda"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stub := newTailStub(t, func(_ http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				if call.kind != tc.cancelOn {
					return false
				}
				cancel()
				holdUntilClientGivesUp(r)
				return true
			})
			claim := tailClaim{}
			if tc.cancelOn == "lambda" {
				claim.onLambda = func(string) { cancel() }
			}
			outcome, err := claim.run(ctx, t, stub)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("CollectReport error = %v, want context.Canceled (rows %v)", err, postureRows(outcome))
			}
		})
	}
}

// TestInspector2PostureCutSpansRegions proves one deadline cut truncates every
// region still waiting for its posture, each with its own warning, while the
// bounded reads of every region and the later services are already done.
func TestInspector2PostureCutSpansRegions(t *testing.T) {
	t.Parallel()

	ctx := newExpiringContext()
	defer ctx.expire()
	stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.region != "us-east-1" || call.kind != "posture" {
			return false
		}
		if call.n == 1 {
			serveJSON(t, findingsPage("p2", postureFindingJSON(t, "folded", "HIGH", "i-0folded")))(w, r)
			return true
		}
		ctx.expire()
		holdUntilClientGivesUp(r)
		return true
	})
	outcome, err := tailClaim{regions: []string{"us-east-1", "us-west-2"}}.run(ctx, t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	warnings := inspector2Warnings(outcome)
	if len(warnings) != 2 {
		t.Fatalf("inspector2 warnings = %+v, want one per region", warnings)
	}
	streams := map[string]any{}
	for _, warning := range warnings {
		streams[warning.Boundary.Region] = warning.Attributes["stream"]
	}
	if streams["us-east-1"] != "findings" || streams["us-west-2"] != "coverage" {
		t.Errorf("streams by region = %v, want us-east-1 findings and us-west-2 coverage", streams)
	}
	if n := stub.saw("us-west-2", "coverage") + stub.saw("us-west-2", "posture"); n != 0 {
		t.Errorf("us-west-2 posture requests = %d, want none", n)
	}
	if len(outcome.Warnings) != 2 || len(outcome.SecurityFindings) != 2 {
		t.Errorf("warning lines = %v findings = %d, want both regions", outcome.Warnings, len(outcome.SecurityFindings))
	}
	if !slices.Contains(stub.events(), "us-west-2 lambda") {
		t.Errorf("events = %v, want the second region's later services read", stub.events())
	}
}
