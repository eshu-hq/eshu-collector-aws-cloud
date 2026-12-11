// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestAppendOutcomeFactsDigestCoversSSMHostInventory proves the two SSM host
// kinds are part of the typed evidence AppendOutcomeFacts appends and
// digests: an application row and a platform observation each move the
// digest, a newer capture of the same row is new evidence because the capture
// time is in its key, and an unchanged host leaves the digest alone even
// though its platform observation time moved (the observation time is not
// identity).
func TestAppendOutcomeFactsDigestCoversSSMHostInventory(t *testing.T) {
	t.Parallel()

	observedAt := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID: collector.ComponentID, InstanceID: "aws-ssm-host-digest",
		CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
		Scope:       sdk.Scope{ID: "aws:123456789012:us-east-1", Kind: "component"},
		SourceRunID: "digest-run", GenerationID: "aws:123456789012:us-east-1:ssm-host-digest:1",
		WorkItemID: "digest-work", FencingToken: "digest-token",
		Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
	}
	digestOf := func(outcome Outcome) (sdk.Result, string) {
		t.Helper()
		result, digest, err := AppendOutcomeFacts(sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultComplete,
			Claim:           claim,
			Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt},
		}, outcome, "aws:ssm:us-east-1:digest", collector.DefaultResourceUse())
		if err != nil {
			t.Fatal(err)
		}
		return result, digest
	}
	name := "example-agent"
	application := collector.SSMHostApplicationObservation{
		Boundary:  collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ssm"},
		Partition: "aws", AccountID: "123456789012", Region: "us-east-1",
		InstanceID: "i-0123456789abcdef0", ResourceType: collector.SSMHostEC2ResourceType,
		SourceType: collector.SSMHostInventoryTypeApplication, SchemaVersion: "1.1",
		CaptureTime: "2026-11-02T11:40:00Z", Name: &name,
	}
	platform := collector.SSMHostPlatformObservation{
		Boundary:  collector.Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ssm"},
		Partition: "aws", AccountID: "123456789012", Region: "us-east-1",
		InstanceID: "i-0123456789abcdef0", ResourceType: collector.SSMHostEC2ResourceType,
		SourceType:      collector.SSMHostPlatformSourceDescribeInstanceInformation,
		ObservationTime: "2026-11-02T12:00:00Z",
	}

	if _, empty := digestOf(Outcome{}); empty != "" {
		t.Fatalf("empty typed evidence digest = %q, want empty", empty)
	}
	onlyApplication := Outcome{SSMHostApplications: []collector.SSMHostApplicationObservation{application}}
	result, applicationDigest := digestOf(onlyApplication)
	if applicationDigest == "" {
		t.Fatal("an aws_ssm_host_application fact must contribute to the typed evidence digest")
	}
	if len(result.Facts) != 1 || result.Facts[0].Kind != collector.AWSKindSSMHostApplication {
		t.Fatalf("facts = %+v, want one aws_ssm_host_application", result.Facts)
	}

	host := Outcome{
		SSMHostApplications: []collector.SSMHostApplicationObservation{application},
		SSMHostPlatforms:    []collector.SSMHostPlatformObservation{platform},
	}
	result, hostDigest := digestOf(host)
	if hostDigest == applicationDigest {
		t.Fatal("digest unchanged after adding an aws_ssm_host_platform fact")
	}
	kinds := map[string]int{}
	for _, fact := range result.Facts {
		kinds[fact.Kind]++
	}
	if kinds[collector.AWSKindSSMHostApplication] != 1 || kinds[collector.AWSKindSSMHostPlatform] != 1 {
		t.Fatalf("fact kinds = %v, want one application and one platform", kinds)
	}

	newerCapture := application
	newerCapture.CaptureTime = "2026-11-02T12:10:00Z"
	if _, newerDigest := digestOf(Outcome{
		SSMHostApplications: []collector.SSMHostApplicationObservation{newerCapture},
		SSMHostPlatforms:    []collector.SSMHostPlatformObservation{platform},
	}); newerDigest == hostDigest {
		t.Fatal("digest unchanged after a newer SSM inventory capture")
	}

	laterObservation := platform
	laterObservation.ObservationTime = "2026-11-02T12:30:00Z"
	if _, repeatDigest := digestOf(Outcome{
		SSMHostApplications: []collector.SSMHostApplicationObservation{application},
		SSMHostPlatforms:    []collector.SSMHostPlatformObservation{laterObservation},
	}); repeatDigest != hostDigest {
		t.Fatal("digest moved for an unchanged host: the platform observation time must not be identity")
	}
}
