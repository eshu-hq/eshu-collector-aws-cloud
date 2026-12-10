// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func TestAppendLiveTrustedAdvisorFactsDedupAndBudgets(t *testing.T) {
	t.Parallel()

	baseResult := func() sdk.Result {
		return sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultComplete,
			Claim:           testClaim(),
			Generation:      sdk.Generation{ID: testClaim().GenerationID, ObservedAt: testObservedAt()},
			Statuses:        []sdk.Status{{Class: sdk.StatusComplete, FactCount: 0}},
		}
	}

	checkObs := sampleTrustedAdvisorCheckObservation(t)
	resObs := sampleTrustedAdvisorResourceObservation(t)

	// Deduplicates identical check & resource observations and updates FactCount.
	res, err := AppendLiveTrustedAdvisorChecks(baseResult(), []TrustedAdvisorCheckObservation{checkObs, checkObs}, "aws://123456789012", DefaultResourceUse())
	if err != nil {
		t.Fatalf("AppendLiveTrustedAdvisorChecks() error = %v", err)
	}
	res, err = AppendLiveTrustedAdvisorResources(res, []TrustedAdvisorResourceObservation{resObs, resObs}, "aws://123456789012", DefaultResourceUse())
	if err != nil {
		t.Fatalf("AppendLiveTrustedAdvisorResources() error = %v", err)
	}
	if len(res.Facts) != 2 {
		t.Fatalf("len(Facts) = %d, want 2 (1 check + 1 resource)", len(res.Facts))
	}
	if res.Statuses[0].FactCount != 2 {
		t.Fatalf("Status.FactCount = %d, want 2", res.Statuses[0].FactCount)
	}

	// Missing fencing token fails closed.
	unfenced := baseResult()
	unfenced.Claim.FencingToken = ""
	if _, err := AppendLiveTrustedAdvisorChecks(unfenced, []TrustedAdvisorCheckObservation{checkObs}, "aws://123456789012", DefaultResourceUse()); err == nil {
		t.Fatal("expected error for unfenced check append")
	}
	if _, err := AppendLiveTrustedAdvisorResources(unfenced, []TrustedAdvisorResourceObservation{resObs}, "aws://123456789012", DefaultResourceUse()); err == nil {
		t.Fatal("expected error for unfenced resource append")
	}

	// Exceeding MaxRecordsPerClaim returns ResultTerminal.
	tight := DefaultResourceUse()
	tight.MaxRecordsPerClaim = 1
	bounded, err := AppendLiveTrustedAdvisorChecks(baseResult(), []TrustedAdvisorCheckObservation{checkObs}, "aws://123456789012", tight)
	if err != nil {
		t.Fatalf("AppendLiveTrustedAdvisorChecks(tight) error = %v", err)
	}
	bounded, err = AppendLiveTrustedAdvisorResources(bounded, []TrustedAdvisorResourceObservation{resObs}, "aws://123456789012", tight)
	if err != nil {
		t.Fatalf("AppendLiveTrustedAdvisorResources(tight) error = %v", err)
	}
	if bounded.State != sdk.ResultTerminal {
		t.Fatalf("bounded.State = %q, want %q", bounded.State, sdk.ResultTerminal)
	}
}
