// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const payloadTestAccountID = "123456789012"

func payloadPosture(resourceID string, tags ...string) collector.VulnerabilityPostureObservation {
	return collector.VulnerabilityPostureObservation{
		Boundary:      collector.Boundary{AccountID: payloadTestAccountID, Region: "us-east-1", ServiceKind: "inspector2"},
		Provider:      "aws",
		SourceService: "inspector2",
		ResourceType:  "aws_ec2_instance",
		ResourceID:    resourceID,
		ImageTags:     tags,
		ScanStatus:    securityfindingv1.ScanStatusActive,
	}
}

// posturePayloadSize measures one row exactly as AppendLiveVulnerabilityPostures
// encodes it under the test claim.
func posturePayloadSize(t *testing.T, row collector.VulnerabilityPostureObservation) int {
	t.Helper()
	claim := testLiveClaim(payloadTestAccountID)
	base := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1, State: sdk.ResultComplete,
		Claim: claim, Generation: sdk.Generation{ID: claim.GenerationID, ObservedAt: time.Now().UTC()},
		Statuses: []sdk.Status{{Class: sdk.StatusComplete}},
	}
	got, err := collector.AppendLiveVulnerabilityPostures(base,
		[]collector.VulnerabilityPostureObservation{row}, "aws://"+payloadTestAccountID, collector.DefaultResourceUse())
	if err != nil || len(got.Facts) != 1 {
		t.Fatalf("measure payload: facts=%d err=%v state=%s", len(got.Facts), err, got.State)
	}
	encoded, err := json.Marshal(got.Facts[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	return len(encoded)
}

func oversizedTags(n int) []string {
	tags := make([]string, n)
	for i := range tags {
		tags[i] = fmt.Sprintf("tag-%04d-%s", i, strings.Repeat("x", 32))
	}
	return tags
}

func payloadOutcome(rows ...collector.VulnerabilityPostureObservation) Outcome {
	outcome := newEmptyOutcome()
	outcome.Resources = []collector.ResourceObservation{resourceObservation(payloadTestAccountID, &collector.LiveResource{
		Region: "us-east-1", ServiceKind: "ec2",
		ResourceType: "aws_ec2_vpc", ResourceID: "vpc-payload-other",
	})}
	outcome.VulnerabilityPostures = rows
	return outcome
}

func warningFacts(result sdk.Result) []sdk.Fact {
	var out []sdk.Fact
	for _, fact := range result.Facts {
		if fact.Kind == collector.AWSKindWarning {
			out = append(out, fact)
		}
	}
	return out
}

func warningAttrs(t *testing.T, fact sdk.Fact) map[string]any {
	t.Helper()
	attrs, ok := fact.Payload["attributes"].(map[string]any)
	if !ok {
		t.Fatalf("warning attributes = %#v", fact.Payload["attributes"])
	}
	return attrs
}

// TestOversizedPostureRowDroppedWithWarning proves one posture row over the
// per-fact payload limit is dropped with a warning naming its resource, the
// claim ends partial, and the other rows and services still commit
// (#106). Before the fix the whole claim ended terminal
// payload-budget-exceeded.
func TestOversizedPostureRowDroppedWithWarning(t *testing.T) {
	t.Parallel()

	small := payloadPosture("i-small")
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, small) + 512
	outcome := payloadOutcome(small, payloadPosture("i-oversized", oversizedTags(200)...), payloadPosture("i-after"))

	result := budgetClaim(t, outcome, limits)
	if result.State != sdk.ResultPartial {
		t.Fatalf("state = %s (%+v), want partial, never terminal payload-budget-exceeded", result.State, result.Statuses)
	}
	if n := factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture); n != 2 {
		t.Errorf("posture facts = %d, want the 2 rows that fit", n)
	}
	if n := factsOfKind(result, collector.AWSKindResource); n != 1 {
		t.Errorf("resource facts = %d, want the other service's fact to commit", n)
	}
	warnings := warningFacts(result)
	if len(warnings) != 1 {
		t.Fatalf("warning facts = %d, want one naming the dropped resource", len(warnings))
	}
	attrs := warningAttrs(t, warnings[0])
	for key, want := range map[string]any{
		"effect": "posture-truncated", "stop_reason": "payload_budget",
		"error_code": "PAYLOAD_BUDGET_TRUNCATED", "resource_id": "i-oversized",
		"resource_type": "aws_ec2_instance",
		"resource":      "aws_ec2_instance:i-oversized",
	} {
		if got := attrs[key]; got != want {
			t.Errorf("warning %s = %#v, want %#v", key, got, want)
		}
	}
	if msg, _ := warnings[0].Payload["message"].(string); !strings.Contains(msg, "i-oversized") {
		t.Errorf("warning message = %q, want it to name i-oversized", msg)
	}
	for _, fact := range result.Facts {
		if fact.Kind != collector.CloudKindResourceVulnerabilityPosture {
			continue
		}
		if fact.Payload["scan_status"] != "TRUNCATED" {
			t.Errorf("kept posture scan_status = %#v, want TRUNCATED", fact.Payload["scan_status"])
		}
		if reason, _ := fact.Payload["scan_status_reason"].(string); !strings.Contains(reason, "PAYLOAD_BUDGET_TRUNCATED") {
			t.Errorf("kept posture reason = %q, want PAYLOAD_BUDGET_TRUNCATED", reason)
		}
		raw, err := json.Marshal(fact.Payload)
		if err != nil || len(raw) > limits.MaxPayloadBytes {
			t.Errorf("kept posture payload = %d bytes (err %v), want within %d", len(raw), err, limits.MaxPayloadBytes)
		}
	}
}

// TestPostureRowJustUnderPayloadLimitCommits proves a row whose payload is
// exactly the limit commits and the claim stays complete.
func TestPostureRowJustUnderPayloadLimitCommits(t *testing.T) {
	t.Parallel()

	row := payloadPosture("i-exact")
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, row)
	result := budgetClaim(t, payloadOutcome(row), limits)
	if result.State != sdk.ResultComplete {
		t.Fatalf("state = %s (%+v), want complete", result.State, result.Statuses)
	}
	if n := factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture); n != 1 {
		t.Errorf("posture facts = %d, want 1", n)
	}
	if n := len(warningFacts(result)); n != 0 {
		t.Errorf("warning facts = %d, want none", n)
	}
}

// TestPostureRowOneByteOverPayloadLimitDrops proves the boundary is the
// encoded size under the real claim: one byte over drops the row.
func TestPostureRowOneByteOverPayloadLimitDrops(t *testing.T) {
	t.Parallel()

	// A tagged row keeps the limit well above the warning and resource
	// payloads, so only the posture row is one byte over.
	row := payloadPosture("i-oneover", oversizedTags(50)...)
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, row) - 1
	result := budgetClaim(t, payloadOutcome(row), limits)
	if result.State != sdk.ResultPartial {
		t.Fatalf("state = %s (%+v), want partial", result.State, result.Statuses)
	}
	if n := factsOfKind(result, collector.CloudKindResourceVulnerabilityPosture); n != 0 {
		t.Errorf("posture facts = %d, want none", n)
	}
	if n := factsOfKind(result, collector.AWSKindResource); n != 1 {
		t.Errorf("resource facts = %d, want the other service to commit", n)
	}
	warnings := warningFacts(result)
	if len(warnings) != 1 || warningAttrs(t, warnings[0])["resource_id"] != "i-oneover" {
		t.Fatalf("warnings = %+v, want one naming i-oneover", warnings)
	}
}

// TestInspector2PosturePayloadCutInCollectReport proves the collection pass
// itself drops oversized rows, warns once per dropped resource, and logs the
// cut, while the claim's other reads stay in the outcome.
func TestInspector2PosturePayloadCutInCollectReport(t *testing.T) {
	t.Parallel()

	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = 1
	logs := &syncBuffer{}
	outcome, err := (tailClaim{limits: limits, logs: logs}).run(context.Background(), t, newTailStub(t, nil))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if rows := postureRows(outcome); len(rows) != 0 {
		t.Errorf("rows = %q, want every oversized row dropped", rows)
	}
	warnings := inspector2Warnings(outcome)
	if len(warnings) != 2 {
		t.Fatalf("warnings = %+v, want one per dropped row", warnings)
	}
	for _, warning := range warnings {
		requireAttributes(t, warning.Attributes, map[string]any{
			"effect": "posture-truncated", "stop_reason": "payload_budget",
			"error_code": "PAYLOAD_BUDGET_TRUNCATED", "max_payload_bytes": 1,
		})
		if warning.Attributes["resource_id"] == nil || warning.Attributes["resource"] == "region:us-east-1" {
			t.Errorf("warning attributes = %+v, want the dropped resource named", warning.Attributes)
		}
	}
	if len(outcome.SecurityFindings) == 0 {
		t.Errorf("findings = 0, want the emission read kept")
	}
	requireLine(t, linesWithMessage(t, logs, "posture rows dropped for the payload budget"), map[string]any{
		"level": "WARN", "account_id": "123456789012", "dropped_rows": 2.0, "max_payload_bytes": 1.0,
	})
}
