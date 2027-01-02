// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// budgetClaim assembles the outcome the way cmd/collector does: Collect or
// CollectPartial over the report, then every typed appender under the same
// limits.
func budgetClaim(t *testing.T, outcome Outcome, limits collector.ResourceUse) sdk.Result {
	t.Helper()
	const accountID = "123456789012"
	sourceURI := "aws://" + accountID
	opts := collector.CollectOptions{ObservedAt: time.Now().UTC(), SourceURI: sourceURI, TypedOnly: true, Limits: limits}
	var result sdk.Result
	var err error
	if len(outcome.Warnings) == 0 {
		result, err = collector.Collect(testLiveClaim(accountID), outcome.Report, opts)
	} else {
		result, err = collector.CollectPartial(testLiveClaim(accountID), outcome.Report, opts, strings.Join(outcome.Warnings, "; "))
	}
	if err != nil {
		t.Fatalf("Collect error = %v", err)
	}
	result, _, err = AppendOutcomeFacts(result, outcome, sourceURI, limits)
	if err != nil {
		t.Fatalf("AppendOutcomeFacts error = %v", err)
	}
	return result
}

// factsOfKind counts the facts of one kind.
func factsOfKind(result sdk.Result, kind string) int {
	var n int
	for _, fact := range result.Facts {
		if fact.Kind == kind {
			n++
		}
	}
	return n
}

// coverageOfThree serves three covered instances for the record-budget cases.
func coverageOfThree(t *testing.T) *tailStub {
	return newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind != "coverage" {
			return false
		}
		serveJSON(t, coveragePage(t, "123456789012", "", "i-0a", "i-0b", "i-0c"))(w, r)
		return true
	})
}

// TestInspector2PostureNeverExceedsTheRecordBudget proves the posture rows are
// cut to what is left of maxRecordsPerClaim and marked truncated, so a large
// posture set cannot end the claim with record-budget-exceeded.
func TestInspector2PostureNeverExceedsTheRecordBudget(t *testing.T) {
	t.Parallel()

	// Facts without posture: dual-emitted account row (aws_resource +
	// cloud.resource) and the emitted finding (3 total). Cutting rows adds the
	// region's dual-emitted truncation warning pair (2 facts), so a budget of
	// six, one short of everything (7), leaves one of the four posture rows.
	limits := collector.DefaultResourceUse()
	limits.MaxRecordsPerClaim = 6
	outcome, err := tailClaim{limits: limits}.run(context.Background(), t, coverageOfThree(t))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	want := []string{"i-0a TRUNCATED RECORD_BUDGET_TRUNCATED truncated"}
	if got := postureRows(outcome); !slices.Equal(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
	warnings := inspector2Warnings(outcome)
	if len(warnings) != 1 || warnings[0].ErrorClass != "loader_error" {
		t.Fatalf("inspector2 warnings = %+v, want one loader_error", warnings)
	}
	requireAttributes(t, warnings[0].Attributes, map[string]any{
		"effect": "posture-truncated", "stream": "findings", "pages_read": 1, "page_limit": 1000,
		"stop_reason": "record_budget", "error_code": "RECORD_BUDGET_TRUNCATED",
	})
	result := budgetClaim(t, outcome, limits)
	if result.State != sdk.ResultPartial {
		t.Fatalf("result state = %s (%+v), want partial, never a terminal budget failure", result.State, result.Statuses)
	}
	// The three service attempts (iam, inspector2, lambda) get room
	// above the record budget like the posture signals.
	if len(result.Facts) != limits.MaxRecordsPerClaim+3 || factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture) != 1 {
		t.Errorf("facts = %d (postures %d), want %d with 1 posture",
			len(result.Facts), factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture), limits.MaxRecordsPerClaim+3)
	}
}

// TestInspector2PostureRowsThatFitAreNotCut proves the bound holds nothing
// back for warnings it does not raise: a budget the whole claim fits in
// exactly keeps every row and stays complete.
func TestInspector2PostureRowsThatFitAreNotCut(t *testing.T) {
	t.Parallel()

	limits := collector.DefaultResourceUse()
	limits.MaxRecordsPerClaim = 7
	outcome, err := tailClaim{limits: limits}.run(context.Background(), t, coverageOfThree(t))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	result := budgetClaim(t, outcome, limits)
	if result.State != sdk.ResultComplete || len(outcome.WarningObservations) != 0 {
		t.Fatalf("result state = %s warnings = %+v, want complete with none", result.State, outcome.WarningObservations)
	}
	if len(result.Facts) != 10 || factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture) != 4 ||
		factsOfKind(result, collector.AWSKindServiceAttempt) != 3 {
		t.Errorf("facts = %d (postures %d, attempts %d), want 10 (7 budgeted + 3 attempts) with 4 postures",
			len(result.Facts), factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture),
			factsOfKind(result, collector.AWSKindServiceAttempt))
	}
}

// TestInspector2PostureWarningNeverMakesAFullClaimTerminal proves a claim whose
// other facts fill the budget exactly stays committable: the posture is dropped
// and its signal gets room above the budget.
func TestInspector2PostureWarningNeverMakesAFullClaimTerminal(t *testing.T) {
	t.Parallel()

	// Dual-emitted account row (2) and the emitted finding (1).
	limits := collector.DefaultResourceUse()
	limits.MaxRecordsPerClaim = 3
	outcome, err := tailClaim{limits: limits}.run(context.Background(), t, coverageOfThree(t))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if rows := postureRows(outcome); len(rows) != 0 {
		t.Errorf("rows = %q, want none with no room left", rows)
	}
	result := budgetClaim(t, outcome, limits)
	if result.State != sdk.ResultPartial {
		t.Fatalf("result state = %s (%+v), want partial, never a terminal budget failure", result.State, result.Statuses)
	}
	// The dual-emitted posture warning (aws_warning + cloud.warning) and the
	// three service attempts are the facts above the budget.
	if len(result.Facts) != 8 || factsOfKind(result, collector.AWSKindWarning) != 1 || factsOfKind(result, collector.CloudKindWarning) != 1 {
		t.Errorf("facts = %d aws_warning = %d cloud.warning = %d, want 8 facts with one dual-emitted posture warning",
			len(result.Facts), factsOfKind(result, collector.AWSKindWarning), factsOfKind(result, collector.CloudKindWarning))
	}
}

// TestPostureSignalNeverMakesAFittingClaimTerminal proves the room for the
// truncation signal does not depend on how many observations the claim holds:
// duplicates emit one fact, so a claim that fits without posture stays
// committable, and one that does not still fails.
func TestPostureSignalNeverMakesAFittingClaimTerminal(t *testing.T) {
	t.Parallel()

	const accountID = "123456789012"
	resource := resourceObservation(accountID, &collector.LiveResource{
		Region: "us-east-1", ServiceKind: "inspector2",
		ResourceType: "aws_inspector2_account", ResourceID: "inspector2/us-east-1/" + accountID,
	})
	outcome := newEmptyOutcome()
	outcome.Resources = []collector.ResourceObservation{resource, resource}
	outcome.recordPostureWarning(accountID, "us-east-1", postureCut{
		stream: postureStreamFindings, stopReason: stopClaimDeadline,
		errorClass: awsv1.ErrorClassNetworkTimeout, reason: reasonFindingsClaimBudget, pageLimit: 1000,
	})

	// Without posture the claim is two facts: the snapshot and one resource.
	// The posture adds the transitional partial warning and its own warning.
	limits := collector.DefaultResourceUse()
	limits.MaxRecordsPerClaim = 2
	result := budgetClaim(t, outcome, limits)
	if result.State != sdk.ResultPartial || len(result.Facts) != 4 {
		t.Errorf("state = %s facts = %d (%+v), want partial with 4", result.State, len(result.Facts), result.Statuses)
	}
	limits.MaxRecordsPerClaim = 1
	if over := budgetClaim(t, outcome, limits); over.State != sdk.ResultTerminal {
		t.Errorf("state = %s, want terminal: the other facts alone pass the budget", over.State)
	}
}

// TestPostureReadDenialNeverMakesAFittingClaimTerminal proves the warnings the
// posture read raises for its own page limit, token cycle, or denied call, and
// the partial-result warning they cause, get room above the record budget: a
// claim whose other facts fit stays committable, and one whose other facts alone
// pass the budget still fails.
func TestPostureReadDenialNeverMakesAFittingClaimTerminal(t *testing.T) {
	t.Parallel()

	onePage := Inspector2FindingsConfig{MaxFindingPages: 1}
	for _, tc := range []struct {
		name     string
		findings Inspector2FindingsConfig
		// more and denied list the request kinds answered with a page naming
		// another page, or with AccessDenied.
		more, denied []string
		// others counts the facts the claim emits without the posture read;
		// facts counts what it emits when others fill the budget exactly,
		// including the three service attempts above the budget.
		others, facts int
	}{
		// The others: dual-emitted account row (2) and the emitted finding (1).
		{name: "findings page limit", findings: onePage, more: []string{"posture"}, others: 3, facts: 10},
		{name: "findings token cycle", more: []string{"posture"}, others: 3, facts: 10},
		{name: "findings denied", denied: []string{"posture"}, others: 3, facts: 10},
		{name: "coverage and findings denied", denied: []string{"coverage", "posture"}, others: 3, facts: 10},
		// A truncated emission stream adds its dual-emitted warning pair (2).
		{name: "beside an emission warning", findings: onePage, more: []string{"posture", "emission:HIGH"}, others: 5, facts: 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				switch {
				case slices.Contains(tc.denied, call.kind):
					serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
				case slices.Contains(tc.more, call.kind):
					id := "emitted"
					if call.kind == "posture" {
						id = "folded"
					}
					serveJSON(t, findingsPage("again", postureFindingJSON(t, id, "HIGH", "i-0"+id)))(w, r)
				default:
					return false
				}
				return true
			})
			limits := collector.DefaultResourceUse()
			limits.MaxRecordsPerClaim = tc.others
			outcome, err := tailClaim{limits: limits, findings: tc.findings}.run(context.Background(), t, stub)
			if err != nil {
				t.Fatalf("CollectReport error = %v", err)
			}
			result := budgetClaim(t, outcome, limits)
			if result.State != sdk.ResultPartial || len(result.Facts) != tc.facts {
				t.Fatalf("state = %s facts = %d (%+v), want partial with %d", result.State, len(result.Facts), result.Statuses, tc.facts)
			}
			if n := factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture); n != 0 {
				t.Errorf("posture facts = %d, want none with no room left", n)
			}
			limits.MaxRecordsPerClaim--
			if over := budgetClaim(t, outcome, limits); over.State != sdk.ResultTerminal {
				t.Errorf("state = %s, want terminal: the other facts alone pass the budget", over.State)
			}
		})
	}
}

// TestInspector2PostureDeadlineAndRecordBudgetInOneRegion proves a region cut by
// the claim deadline and then by the record budget keeps its one warning, marks
// each kept row with both reasons, and fills the budget exactly.
func TestInspector2PostureDeadlineAndRecordBudgetInOneRegion(t *testing.T) {
	t.Parallel()

	ctx := newExpiringContext()
	defer ctx.expire()
	stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		switch {
		case call.kind == "coverage":
			serveJSON(t, coveragePage(t, "123456789012", "", "i-0a", "i-0b", "i-0c"))(w, r)
		case call.kind == "posture" && call.n == 1:
			serveJSON(t, findingsPage("p2", postureFindingJSON(t, "folded", "HIGH", "i-0folded")))(w, r)
		case call.kind == "posture":
			ctx.expire()
			holdUntilClientGivesUp(r)
		default:
			return false
		}
		return true
	})
	// Three other facts, the dual-emitted posture warning (2), and two of the
	// four rows fill a budget of seven.
	limits := collector.DefaultResourceUse()
	limits.MaxRecordsPerClaim = 7
	outcome, err := tailClaim{limits: limits}.run(ctx, t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	want := []string{
		"i-0a TRUNCATED FINDINGS_CLAIM_BUDGET_TRUNCATED,RECORD_BUDGET_TRUNCATED truncated",
		"i-0b TRUNCATED FINDINGS_CLAIM_BUDGET_TRUNCATED,RECORD_BUDGET_TRUNCATED truncated",
	}
	if got := postureRows(outcome); !slices.Equal(got, want) {
		t.Errorf("rows = %q, want %q", got, want)
	}
	warnings := inspector2Warnings(outcome)
	if len(warnings) != 1 {
		t.Fatalf("inspector2 warnings = %+v, want the deadline warning only", warnings)
	}
	requireAttributes(t, warnings[0].Attributes, map[string]any{
		"effect": "posture-truncated", "stop_reason": "claim_deadline",
		"error_code": "FINDINGS_CLAIM_BUDGET_TRUNCATED",
	})
	result := budgetClaim(t, outcome, limits)
	if result.State != sdk.ResultPartial {
		t.Fatalf("result state = %s (%+v), want partial", result.State, result.Statuses)
	}
	if len(result.Facts) != limits.MaxRecordsPerClaim+3 || factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture) != 2 {
		t.Errorf("facts = %d (postures %d), want %d with 2 postures",
			len(result.Facts), factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture), limits.MaxRecordsPerClaim+3)
	}
}

// TestPostureBudgetCountsEveryObservationFamily guards the record-budget bound:
// a typed observation family that factsWithoutPosture does not count would let
// posture rows push a claim past maxRecordsPerClaim and end it.
func TestPostureBudgetCountsEveryObservationFamily(t *testing.T) {
	t.Parallel()

	base := Outcome{}.factsWithoutPosture()
	outcomeType := reflect.TypeFor[Outcome]()
	for i := range outcomeType.NumField() {
		field := outcomeType.Field(i)
		// Warnings are log lines, and the posture rows are what gets bounded.
		// ServiceAttempts get room above the record budget in
		// AppendOutcomeFacts like the posture signals, so they must not
		// reserve posture room here.
		if !field.IsExported() || field.Type.Kind() != reflect.Slice ||
			field.Name == "Warnings" || field.Name == "VulnerabilityPostures" ||
			field.Name == "ServiceAttempts" {
			continue
		}
		var outcome Outcome
		reflect.ValueOf(&outcome).Elem().Field(i).Set(reflect.MakeSlice(field.Type, 1, 1))
		want := 1
		switch field.Name {
		case "Resources", "Relationships", "DNSRecords", "WarningObservations":
			want = 2
		}
		if got := outcome.factsWithoutPosture() - base; got != want {
			t.Errorf("one %s observation counts %d facts, want %d", field.Name, got, want)
		}
	}
}

// TestInspector2PostureForeignAccountCountedOnce proves a foreign finding seen
// by both the emission streams and the posture fold counts once, and a foreign
// covered resource counts once as a skipped posture.
func TestInspector2PostureForeignAccountCountedOnce(t *testing.T) {
	t.Parallel()

	foreign := func(t *testing.T, id, instance string) string {
		return strings.ReplaceAll(postureFindingJSON(t, id, "HIGH", instance), "123456789012", "999999999999")
	}
	stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		switch call.kind {
		case "emission:HIGH":
			serveJSON(t, findingsPage("", postureFindingJSON(t, "emitted", "HIGH", "i-0emitted"), foreign(t, "x", "i-0x")))(w, r)
		case "posture":
			serveJSON(t, findingsPage("", postureFindingJSON(t, "folded", "HIGH", "i-0folded"), foreign(t, "x", "i-0x"), foreign(t, "y", "i-0y")))(w, r)
		case "coverage":
			serveJSON(t, coveragePage(t, "999999999999", "", "i-0foreign"))(w, r)
		default:
			return false
		}
		return true
	})
	logs := &syncBuffer{}
	outcome, err := tailClaim{logs: logs}.run(context.Background(), t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if outcome.SkippedForeignFindings != 2 || outcome.SkippedForeignPostures != 1 {
		t.Errorf("skipped findings=%d postures=%d, want 2 and 1", outcome.SkippedForeignFindings, outcome.SkippedForeignPostures)
	}
	var records []map[string]any
	for _, record := range foreignSkipRecords(t, logs) {
		if record["service"] == "inspector2" {
			records = append(records, record)
		}
	}
	if len(records) != 1 || records[0]["skipped_foreign_account"] != float64(2) ||
		records[0]["skipped_foreign_account_postures"] != float64(1) {
		t.Errorf("skip records = %v, want one with 2 findings and 1 posture", records)
	}
}
