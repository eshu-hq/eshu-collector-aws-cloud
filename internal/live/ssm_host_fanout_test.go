// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestAppendRecordSSMHostObservationsRejectsForeignAccount proves the
// fan-out never re-attributes a host: an observation whose own account
// differs from the claim account is dropped and counted, while the claim
// account's observations pass through.
func TestAppendRecordSSMHostObservationsRejectsForeignAccount(t *testing.T) {
	t.Parallel()

	const claimAccount = "111111111111"
	application := func(account string) collector.SSMHostApplicationObservation {
		return collector.SSMHostApplicationObservation{
			Partition: "aws", AccountID: account, Region: "us-east-1", InstanceID: ssmHostA,
			ResourceType: collector.SSMHostEC2ResourceType, SourceType: collector.SSMHostInventoryTypeApplication,
			SchemaVersion: "1.1", CaptureTime: "2026-12-01T11:40:00Z",
		}
	}
	platform := func(account string) collector.SSMHostPlatformObservation {
		return collector.SSMHostPlatformObservation{
			Partition: "aws", AccountID: account, Region: "us-east-1", InstanceID: ssmHostA,
			ResourceType:    collector.SSMHostEC2ResourceType,
			SourceType:      collector.SSMHostPlatformSourceDescribeInstanceInformation,
			ObservationTime: "2026-12-01T12:00:00Z",
		}
	}
	outcome := newEmptyOutcome()
	outcome.appendRecordObservations(collector.Record{
		ID: "ssm_host_inventory/us-east-1/" + ssmHostA, TypedOnly: true,
		SSMHostApplications: []collector.SSMHostApplicationObservation{application(claimAccount), application("222222222222")},
		SSMHostPlatforms:    []collector.SSMHostPlatformObservation{platform(claimAccount), platform("222222222222")},
	}, claimAccount)

	if outcome.SkippedForeignAccount != 2 {
		t.Fatalf("SkippedForeignAccount = %d, want the foreign application and platform counted", outcome.SkippedForeignAccount)
	}
	if len(outcome.SSMHostApplications) != 1 || outcome.SSMHostApplications[0].AccountID != claimAccount ||
		outcome.SSMHostApplications[0].Boundary.AccountID != claimAccount {
		t.Fatalf("applications = %+v, want only the claim account's row", outcome.SSMHostApplications)
	}
	if len(outcome.SSMHostPlatforms) != 1 || outcome.SSMHostPlatforms[0].AccountID != claimAccount ||
		outcome.SSMHostPlatforms[0].Boundary.AccountID != claimAccount {
		t.Fatalf("platforms = %+v, want only the claim account's observation", outcome.SSMHostPlatforms)
	}
	if len(outcome.Report.Records) != 0 {
		t.Fatalf("typed-only host row leaked into the transitional report: %+v", outcome.Report.Records)
	}
}
