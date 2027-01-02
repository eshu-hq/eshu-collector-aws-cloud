// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// Test600OversizedRowsOneBoundedWarning proves many drops in one region
// emit one warning, so they cannot evict the good row (#106).
func Test600OversizedRowsOneBoundedWarning(t *testing.T) {
	t.Parallel()
	good := payloadPosture("i-good")
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, good) + 512
	limits.MaxRecordsPerClaim = 100
	rows := []collector.VulnerabilityPostureObservation{good}
	tags := oversizedTags(30)
	for i := range 600 {
		rows = append(rows, payloadPosture(fmt.Sprintf("i-big-%03d", i), tags...))
	}
	result := budgetClaim(t, payloadOutcome(rows...), limits)
	if result.State != sdk.ResultPartial {
		t.Fatalf("state = %s (%+v), want partial", result.State, result.Statuses)
	}
	if n := factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture); n != 1 {
		t.Errorf("posture facts = %d, want the good row kept", n)
	}
	warnings := warningFacts(result)
	if len(warnings) != 1 {
		t.Fatalf("warning facts = %d, want one per region", len(warnings))
	}
	attrs := warningAttrs(t, warnings[0])
	if got := fmt.Sprint(attrs["dropped_count"]); got != "600" {
		t.Errorf("dropped_count = %s, want 600", got)
	}
	if attrs["reason"] != "payload_budget" || attrs["effect"] != "posture-truncated" {
		t.Errorf("attrs = %+v, want payload_budget posture-truncated", attrs)
	}
	sample, ok := attrs["dropped_resources"].([]any)
	if !ok || len(sample) != 5 {
		t.Errorf("dropped_resources = %#v, want a 5-entry sample", attrs["dropped_resources"])
	}
}

// TestHugeResourceIDWarningStaysBounded proves a huge identifier cannot
// make the warning itself exceed the payload limit.
func TestHugeResourceIDWarningStaysBounded(t *testing.T) {
	t.Parallel()
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = 4096
	outcome := payloadOutcome(payloadPosture(strings.Repeat("x", 5000)))
	if dropped := outcome.boundPosturePayloadRows(limits.MaxPayloadBytes, "aws-cloud-primary"); dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("warnings = %+v, want one bounded warning", outcome.WarningObservations)
	}
	size, err := collector.WarningPayloadBytes(outcome.WarningObservations[0], "aws-cloud-primary")
	if err != nil || size > limits.MaxPayloadBytes {
		t.Errorf("warning size = %d err = %v, want within %d", size, err, limits.MaxPayloadBytes)
	}
}

// TestTokenNamedResourceDoesNotWithholdReason proves the plain warning
// line carries no resource name, so CollectPartial keeps the reason.
func TestTokenNamedResourceDoesNotWithholdReason(t *testing.T) {
	t.Parallel()
	good := payloadPosture("i-good")
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, good) + 512
	outcome := payloadOutcome(good, payloadPosture("token-service", oversizedTags(50)...))
	if dropped := outcome.boundPosturePayloadRows(limits.MaxPayloadBytes, ""); dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
	outcome.Warnings = append(outcome.Warnings, "ec2/us-east-1: loader failed (read_error)")
	result, err := collector.CollectPartial(testLiveClaim(payloadTestAccountID), outcome.Report,
		collector.CollectOptions{ObservedAt: time.Now().UTC(), SourceURI: "aws://" + payloadTestAccountID, Limits: limits},
		strings.Join(outcome.Warnings, "; "))
	if err != nil {
		t.Fatalf("CollectPartial error = %v", err)
	}
	for _, fact := range result.Facts {
		if fact.Kind != collector.FactKindWarning {
			continue
		}
		reason, ok := fact.Payload["reason"].(string)
		if !ok || strings.Contains(reason, "withheld-unshareable-cause") {
			t.Fatalf("reason = %#v, want it kept, not withheld", fact.Payload["reason"])
		}
		if !strings.Contains(reason, "dropped 1 posture row(s)") {
			t.Errorf("reason = %q, want the drop line", reason)
		}
		return
	}
	t.Fatal("no transitional warning fact")
}

// TestPayloadLimitDefaultsWhenUnset proves a non-positive limit uses the
// default per-fact payload bound.
func TestPayloadLimitDefaultsWhenUnset(t *testing.T) {
	t.Parallel()
	outcome := payloadOutcome(payloadPosture("i-huge", oversizedTags(2500)...))
	if dropped := outcome.boundPosturePayloadRows(0, ""); dropped != 1 {
		t.Fatalf("dropped = %d, want 1 under the default limit", dropped)
	}
}

// TestInstanceIDTipsRowOverInAppendPass proves the second sizing pass,
// with the claim instance, drops a row the first pass kept.
func TestInstanceIDTipsRowOverInAppendPass(t *testing.T) {
	t.Parallel()
	row := payloadPosture("i-tip", oversizedTags(20)...)
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, row) - 1
	outcome := payloadOutcome(row)
	if dropped := outcome.boundPosturePayloadRows(limits.MaxPayloadBytes, ""); dropped != 0 {
		t.Fatalf("first pass dropped = %d, want 0 without the instance", dropped)
	}
	result := budgetClaim(t, outcome, limits)
	if result.State != sdk.ResultPartial || factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture) != 0 {
		t.Fatalf("state = %s postures = %d, want partial with none", result.State,
			factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture))
	}
	if n := len(warningFacts(result)); n != 1 {
		t.Errorf("warning facts = %d, want 1", n)
	}
}

// TestTurnedPartialHeadroom proves a claim turned partial at append time
// earns no phantom transitional-warning fact: other facts one over the
// budget still end terminal, and at the budget they stay partial.
func TestTurnedPartialHeadroom(t *testing.T) {
	t.Parallel()
	makeOutcome := func() Outcome {
		outcome := payloadOutcome(payloadPosture("i-big", oversizedTags(50)...))
		outcome.Resources = nil
		for i := range 3 {
			outcome.Resources = append(outcome.Resources, resourceObservation(payloadTestAccountID, &collector.LiveResource{
				Region: "us-east-1", ServiceKind: "ec2",
				ResourceType: "aws_ec2_vpc", ResourceID: fmt.Sprintf("vpc-%d", i),
			}))
		}
		return outcome
	}
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, payloadPosture("i-small")) + 512
	limits.MaxRecordsPerClaim = 5 // 3 dual-emitted resources = 6 facts = budget + 1
	if got := budgetClaim(t, makeOutcome(), limits); got.State != sdk.ResultTerminal {
		t.Errorf("state = %s, want terminal when other facts pass the budget", got.State)
	}
	limits.MaxRecordsPerClaim = 6
	if got := budgetClaim(t, makeOutcome(), limits); got.State != sdk.ResultPartial {
		t.Errorf("state = %s, want partial when other facts fit exactly", got.State)
	}
}

// TestPayloadMarkingCascade proves marking a kept row can push it over
// the limit, and the repeated pass drops it too, still one warning.
func TestPayloadMarkingCascade(t *testing.T) {
	t.Parallel()
	borderline := payloadPosture("i-borderline", oversizedTags(10)...)
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, borderline) + 8
	outcome := payloadOutcome(borderline, payloadPosture("i-huge", oversizedTags(200)...))
	result := budgetClaim(t, outcome, limits)
	if n := factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture); n != 0 {
		t.Errorf("posture facts = %d, want both rows dropped", n)
	}
	warnings := warningFacts(result)
	if len(warnings) != 1 {
		t.Fatalf("warning facts = %d, want 1", len(warnings))
	}
	if got := fmt.Sprint(warningAttrs(t, warnings[0])["dropped_count"]); got != "2" {
		t.Errorf("dropped_count = %s, want 2", got)
	}
}

// TestPayloadDropWithRecordBudgetCut proves both bounds in one claim:
// the record cut keeps one row carrying both truncation reasons.
func TestPayloadDropWithRecordBudgetCut(t *testing.T) {
	t.Parallel()
	rows := []collector.VulnerabilityPostureObservation{payloadPosture("i-huge", oversizedTags(200)...)}
	for i := range 5 {
		rows = append(rows, payloadPosture(fmt.Sprintf("i-%d", i)))
	}
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, rows[1]) + 512
	outcome := payloadOutcome(rows...)
	outcome.postureRegions = []postureRegion{{region: "us-east-1", start: 0, end: len(rows), findingPages: 1, findingPageLimit: 1000}}
	if dropped := outcome.boundPosturePayloadRows(limits.MaxPayloadBytes, ""); dropped != 1 {
		t.Fatalf("payload dropped = %d, want 1", dropped)
	}
	if dropped := outcome.boundPostureRows(payloadTestAccountID, 7); dropped == 0 {
		t.Fatal("record bound dropped nothing, want a cut")
	}
	_ = outcome.boundPosturePayloadRows(limits.MaxPayloadBytes, "")
	if len(outcome.VulnerabilityPostures) != 1 {
		t.Fatalf("kept rows = %d, want 1", len(outcome.VulnerabilityPostures))
	}
	reason := outcome.VulnerabilityPostures[0].ScanStatusReason
	if !strings.Contains(reason, "RECORD_BUDGET_TRUNCATED") || !strings.Contains(reason, "PAYLOAD_BUDGET_TRUNCATED") {
		t.Errorf("reason = %q, want both budgets named", reason)
	}
}

// TestOversizedRowAtRecordCapDropsNotTerminal proves the appender sizes a
// row before the record-budget check (#106 finding 5).
func TestOversizedRowAtRecordCapDropsNotTerminal(t *testing.T) {
	t.Parallel()
	claim := testLiveClaim(payloadTestAccountID)
	base := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1, State: sdk.ResultComplete,
		Claim: claim, Generation: sdk.Generation{ID: claim.GenerationID, ObservedAt: time.Now().UTC()},
		Statuses: []sdk.Status{{Class: sdk.StatusComplete}},
		Facts:    []sdk.Fact{{Kind: "x", StableKey: "y"}},
	}
	limits := collector.ResourceUse{MaxRecordsPerClaim: 1, MaxPayloadBytes: 10}
	got, err := collector.AppendLiveVulnerabilityPostures(base,
		[]collector.VulnerabilityPostureObservation{payloadPosture("i-big")}, "aws://"+payloadTestAccountID, limits)
	if err != nil {
		t.Fatal(err)
	}
	if got.State == sdk.ResultTerminal || len(got.Facts) != 1 {
		raw, err := json.Marshal(got.Statuses)
		if err != nil {
			t.Fatal(err)
		}
		t.Errorf("state = %s facts = %d statuses = %s, want the row dropped", got.State, len(got.Facts), raw)
	}
}

// TestGuardCompactsSingleDropWarningWithoutEmptyFields proves a Pass-2
// warning re-size (when collectorInstanceID pushes a single-drop level-0
// warning slightly over MaxPayloadBytes) preserves pages_read/page_limit and
// steps down to level 1 instead of emitting empty resource_type/resource_id.
func TestGuardCompactsSingleDropWarningWithoutEmptyFields(t *testing.T) {
	t.Parallel()
	row := payloadPosture("i-single", oversizedTags(120)...)
	outcome := payloadOutcome(row)
	outcome.postureRegions = []postureRegion{{region: "us-east-1", start: 0, end: 1, findingPages: 7, findingPageLimit: 1000}}
	// First pass builds level-0 single-drop warning with empty instanceID.
	if dropped := outcome.boundPosturePayloadRows(2000, ""); dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("warnings = %d, want 1", len(outcome.WarningObservations))
	}
	level0NoID, err := collector.WarningPayloadBytes(outcome.WarningObservations[0], "")
	if err != nil {
		t.Fatal(err)
	}
	// Verify mergeRegionDrop preserves single-drop identity and page counters
	// when re-sizing with an empty delta, so level-0 cannot shrink by dropping fields.
	preserved := mergeRegionDrop(outcome.WarningObservations[0], &regionDrop{})
	if preserved.pagesRead != 7 || preserved.pageLimit != 1000 || preserved.firstType != "aws_ec2_instance" || preserved.firstID != "i-single" {
		t.Fatalf("mergeRegionDrop lost fields: %+v", preserved)
	}
	// Pass-2 with a long instanceID pushes level-0 slightly over level0NoID+10,
	// forcing a clean step-down to level 1 (no empty resource_type/resource_id).
	snapshot := outcome
	longInstanceID := "collector-instance-" + strings.Repeat("a", 40)
	_ = outcome.boundPosturePayloadRows(level0NoID+10, longInstanceID)
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("after guard warnings = %d, want 1", len(outcome.WarningObservations))
	}
	attrs := outcome.WarningObservations[0].Attributes
	if _, hasPages := attrs["pages_read"]; hasPages {
		t.Errorf("expected compaction to level 1 (no pages_read), got attrs: %+v", attrs)
	}
	if _, hasRT := attrs["resource_type"]; hasRT {
		t.Errorf("expected compaction to level 1 (no empty resource_type), got attrs: %+v", attrs)
	}
	if res, ok := attrs["resource"].(string); !ok || res != "aws_ec2_instance:i-single" {
		t.Errorf("resource = %v, want aws_ec2_instance:i-single", attrs["resource"])
	}
	if cnt, ok := attrs["dropped_count"].(int); !ok || cnt != 1 {
		t.Errorf("dropped_count = %v, want 1", attrs["dropped_count"])
	}
	// Caller snapshot slices must not be aliased or mutated.
	if len(snapshot.WarningObservations) != 1 || snapshot.WarningObservations[0].Attributes["resource_id"] != "i-single" {
		t.Errorf("caller snapshot WarningObservations mutated: %+v", snapshot.WarningObservations)
	}
}

// TestSuppressedTypedWarningReservesTransitionalSignalFact proves that when
// MaxPayloadBytes suppresses the typed warning pair (postureWarnings==0,
// postureWarningLines==1), postureSignalFacts reserves 0 live signal facts
// because live claims run TypedOnly and emit no transitional partial warning.
func TestSuppressedTypedWarningReservesTransitionalSignalFact(t *testing.T) {
	t.Parallel()
	outcome := payloadOutcome(payloadPosture("i-big", oversizedTags(50)...))
	outcome.postureRegions = []postureRegion{{region: "us-east-1", start: 0, end: 1}}
	if dropped := outcome.boundPosturePayloadRows(10, ""); dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
	if outcome.postureWarnings != 0 || outcome.postureWarningLines != 1 {
		t.Fatalf("counters = (pw=%d pl=%d), want (0, 1)", outcome.postureWarnings, outcome.postureWarningLines)
	}
	if got := outcome.postureSignalFacts(); got != 0 {
		t.Fatalf("postureSignalFacts() = %d, want 0", got)
	}
	// Snapshot before a second pass drops another oversized row in the same
	// region: verify the plain line accumulates to 2 and the snapshot is not mutated.
	snapshot := outcome
	outcome.VulnerabilityPostures = []collector.VulnerabilityPostureObservation{payloadPosture("i-big-2", oversizedTags(50)...)}
	outcome.postureRegions = []postureRegion{{region: "us-east-1", start: 0, end: 1}}
	if dropped := outcome.boundPosturePayloadRows(10, ""); dropped != 1 {
		t.Fatalf("second pass dropped = %d, want 1", dropped)
	}
	if len(outcome.Warnings) != 1 || !strings.Contains(outcome.Warnings[0], "dropped 2 posture row(s)") {
		t.Fatalf("outcome.Warnings = %q, want single accumulated line with dropped 2", outcome.Warnings)
	}
	if len(snapshot.Warnings) != 1 || !strings.Contains(snapshot.Warnings[0], "dropped 1 posture row(s)") {
		t.Fatalf("snapshot.Warnings mutated = %q, want dropped 1", snapshot.Warnings)
	}
}
