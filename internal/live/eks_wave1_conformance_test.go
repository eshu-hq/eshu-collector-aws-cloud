// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

// TestWave1EKSLiveConformance is the Wave 1 EKS Q4(a) gate over real builder
// output: every fact the production listEKS path emits for the shared fixture
// (all four resource kinds, all nine relationship kinds) validates against
// its checked-in JSON Schema through the public fixture harness. The
// companion parity test proves the same facts carry in-tree-identical stable
// keys (Q4(b)).
func TestWave1EKSLiveConformance(t *testing.T) {
	t.Parallel()

	fixture := loadWave1EKSFixture(t)
	cfg := wave1EKSStubConfig(t, fixture)
	records, err := listEKS(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil {
		t.Fatal(err)
	}

	const accountID = "123456789012"
	observedAt := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim: sdk.Claim{
			ComponentID: collector.ComponentID, InstanceID: "aws-parity-wave1",
			CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
			Scope:        sdk.Scope{ID: "aws:123456789012:us-east-1", Kind: "component"},
			GenerationID: "aws:123456789012:us-east-1:wave1:1",
			FencingToken: "wave1-parity-token",
			SourceRunID:  "run-wave1", WorkItemID: "work-wave1",
			Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
		},
		Generation: sdk.Generation{ID: "aws:123456789012:us-east-1:wave1:1", ObservedAt: observedAt},
	}
	resourceTypes := map[string]bool{}
	relationshipTypes := map[string]bool{}
	for _, item := range records {
		if edge := item.Relationship; edge != nil {
			relationshipTypes[edge.RelationshipType] = true
			fact, err := collector.NewRelationshipFact(eksWave1Relationship(accountID, *edge))
			if err != nil {
				t.Fatal(err)
			}
			result.Facts = append(result.Facts, fact)
		}
		for _, edge := range item.Relationships {
			relationshipTypes[edge.RelationshipType] = true
			fact, err := collector.NewRelationshipFact(eksWave1Relationship(accountID, edge))
			if err != nil {
				t.Fatal(err)
			}
			result.Facts = append(result.Facts, fact)
		}
		if item.Resource == nil {
			continue
		}
		resourceTypes[item.Resource.ResourceType] = true
		fact, err := collector.NewResourceFact(eksWave1Resource(accountID, item.Resource))
		if err != nil {
			t.Fatal(err)
		}
		result.Facts = append(result.Facts, fact)
	}
	if len(result.Facts) != 24 {
		t.Fatalf("live facts = %d, want 24", len(result.Facts))
	}
	if len(resourceTypes) != 4 || len(relationshipTypes) != 9 {
		t.Fatalf("live types = %d resources %d relationships, want 4+9", len(resourceTypes), len(relationshipTypes))
	}
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(result); err != nil {
		t.Fatalf("SDK rejected live EKS result: %v", err)
	}
	report := conformance.Run(wave1LiveConformanceRequest(t, []sdk.Result{result}))
	if !report.OK() {
		t.Fatalf("live EKS conformance findings = %#v, want passed", report.Findings)
	}
}

// wave1LiveConformanceRequest delegates to wave1ConformanceRequest so all
// live-package conformance tests share one fixture-pack request builder.
func wave1LiveConformanceRequest(t *testing.T, results []sdk.Result) conformance.Request {
	t.Helper()
	return wave1ConformanceRequest(t, results)
}
