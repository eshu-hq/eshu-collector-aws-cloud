// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func cloudTrailTestObservation() CloudTrailActivitySummaryObservation {
	ua := "aws-cli/2.0"
	return CloudTrailActivitySummaryObservation{
		Boundary: Boundary{
			AccountID: "123456789012", Region: "us-east-1", ServiceKind: "cloudtrail",
			ScopeID: "component:aws-cloud-primary", GenerationID: "generation-1",
			CollectorInstanceID: "aws-cloud-primary", ClaimToken: "fence-1", ObservedAt: testObservedAt(),
		},
		AnchorFindingUID:       "gd-1",
		AnchorFindingUpdatedAt: "2026-01-01T01:00:00Z",
		AnchorKind:             awsv1.CloudTrailAnchorKindAccessKeyID,
		AnchorValue:            "AKIAEXAMPLE",
		WindowStart:            "2026-01-01T00:00:00Z",
		WindowEnd:              "2026-01-01T02:00:00Z",
		SourceService:          "guardduty",
		Events: []awsv1.CloudTrailActivityEvent{{
			EventID: "ev-1", EventTime: "2026-01-01T01:00:00Z", EventSource: "s3.amazonaws.com",
			EventName: "GetObject", AWSRegion: "us-east-1", UserAgent: &ua,
			ResourceARNs: []string{"arn:aws:s3:::bucket/key"},
		}},
	}
}

func TestCloudTrailActivitySummaryFactRoundTrip(t *testing.T) {
	t.Parallel()
	obs := cloudTrailTestObservation()
	obs.SourceURI = "aws://123456789012"
	fact, err := NewCloudTrailActivitySummaryFact(obs)
	if err != nil {
		t.Fatal(err)
	}
	if fact.Kind != AWSKindCloudTrailActivitySummary {
		t.Fatalf("kind = %q", fact.Kind)
	}
	decoded, err := factschema.DecodeAWSCloudTrailActivitySummary(factschema.Envelope{
		FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decoded.AnchorFindingUID != "gd-1" || len(decoded.Events) != 1 || decoded.Events[0].EventID != "ev-1" || decoded.AnchorValue != "AKIAEXAMPLE" {
		t.Fatalf("decoded = %+v", decoded)
	}
	encoded, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"requestParameters", "responseElements", "additionalEventData", "errorMessage"} {
		if strings.Contains(string(encoded), bad) {
			t.Fatalf("payload contains %s", bad)
		}
	}
	// Deterministic stable key.
	fact2, err := NewCloudTrailActivitySummaryFact(obs)
	if err != nil {
		t.Fatal(err)
	}
	if fact.StableKey != fact2.StableKey {
		t.Fatalf("stable keys differ")
	}
}

func TestAppendLiveCloudTrailActivitySummariesBindsClaim(t *testing.T) {
	t.Parallel()
	claim := testClaim()
	base := mustCollect(t, "complete.json", claim, testObservedAt(), "")
	obs := cloudTrailTestObservation()
	result, err := AppendLiveCloudTrailActivitySummaries(base, []CloudTrailActivitySummaryObservation{obs, obs}, "aws://123456789012", ResourceUse{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Facts) != len(base.Facts)+1 {
		t.Fatalf("facts = %d want %d", len(result.Facts), len(base.Facts)+1)
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("validator: %v", err)
	}
}
