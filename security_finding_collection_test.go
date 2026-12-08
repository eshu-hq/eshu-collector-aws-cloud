// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func TestAppendLiveSecurityFindingsBindsClaimAndDeduplicates(t *testing.T) {
	t.Parallel()

	claim := testClaim()
	base := mustCollect(t, "complete.json", claim, testObservedAt(), "")
	obs := SecurityFindingObservation{
		Boundary:      Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "guardduty"},
		Provider:      "aws",
		SourceService: "guardduty",
		ProductName:   "GuardDuty",
		FindingID:     "gd-1",
		FindingARN:    "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-1",
		DetectorID:    "det-1",
		DedupKey:      "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-1",
		Category:      securityfindingv1.CategoryThreat,
		FindingType:   "Recon:EC2/PortProbeUnprotectedPort",
		SeverityLabel: securityfindingv1.SeverityLabelMedium,
		RecordState:   securityfindingv1.RecordStateActive,
	}

	result, err := AppendLiveSecurityFindings(base, []SecurityFindingObservation{obs, obs}, "aws://123456789012", ResourceUse{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Facts) != len(base.Facts)+1 {
		t.Fatalf("facts = %d, want %d", len(result.Facts), len(base.Facts)+1)
	}
	fact := result.Facts[len(result.Facts)-1]
	if fact.Kind != CloudKindSecurityFinding || fact.SourceRef.ScopeID != claim.Scope.ID || fact.SourceRef.GenerationID != claim.GenerationID {
		t.Fatalf("finding is not bound to claim: %#v", fact)
	}
	if result.Statuses[0].FactCount != len(result.Facts) {
		t.Fatalf("status FactCount = %d, want %d", result.Statuses[0].FactCount, len(result.Facts))
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("SDK rejected claim-bound finding result: %v", err)
	}
}

func TestAppendLiveSecurityFindingsRequiresFencingAndEnforcesBudgets(t *testing.T) {
	t.Parallel()

	claim := testClaim()
	claim.FencingToken = ""
	base := mustCollect(t, "complete.json", claim, testObservedAt(), "")
	obs := SecurityFindingObservation{
		Boundary:      Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "guardduty"},
		Provider:      "aws",
		SourceService: "guardduty",
		FindingID:     "gd-1",
		DedupKey:      "arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-1",
		FindingType:   "Recon:EC2/PortProbeUnprotectedPort",
		SeverityLabel: securityfindingv1.SeverityLabelMedium,
		RecordState:   securityfindingv1.RecordStateActive,
	}
	if _, err := AppendLiveSecurityFindings(base, []SecurityFindingObservation{obs}, "aws://123456789012", ResourceUse{}); err == nil {
		t.Fatal("append without fencing token succeeded, want fail-closed error")
	}

	fencedClaim := testClaim()
	fencedBase := mustCollect(t, "complete.json", fencedClaim, testObservedAt(), "")
	bounded, err := AppendLiveSecurityFindings(fencedBase, []SecurityFindingObservation{obs}, "aws://123456789012", ResourceUse{
		MaxRecordsPerClaim: len(fencedBase.Facts),
		MaxPayloadBytes:    65536,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bounded.State != sdk.ResultTerminal || bounded.Statuses[0].FailureClass != "record-budget-exceeded" {
		t.Fatalf("bounded = %+v, want terminal record-budget-exceeded", bounded)
	}

	tinyPayload, err := AppendLiveSecurityFindings(fencedBase, []SecurityFindingObservation{obs}, "aws://123456789012", ResourceUse{
		MaxRecordsPerClaim: 5000,
		MaxPayloadBytes:    16,
	})
	if err != nil {
		t.Fatal(err)
	}
	if tinyPayload.State != sdk.ResultTerminal || tinyPayload.Statuses[0].FailureClass != "payload-budget-exceeded" {
		t.Fatalf("tinyPayload = %+v, want terminal payload-budget-exceeded", tinyPayload)
	}
}
