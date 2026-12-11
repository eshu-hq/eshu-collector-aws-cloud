// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// BenchmarkInspector2PostureAfterDeadline measures everything the claim does
// with 50,000 folded postures once the deadline has cut the posture read: roll
// the accumulator up, fold the rows into the outcome, build the facts, page the
// result, and encode the first page. All of it has to fit in the reserve the
// collection deadline keeps below the claim timeout (cmd/collector, 30s of a
// 300s claim).
func BenchmarkInspector2PostureAfterDeadline(b *testing.B) {
	const rows, accountID = 50_000, "123456789012"
	identity := VerifiedIdentity{AccountID: accountID, Partition: "aws"}
	acc := newInspector2PostureAccumulator("us-east-1", identity)
	for i := range rows {
		acc.observeCoverage(inspectortypes.CoveredResource{
			AccountId:    aws.String(accountID),
			ResourceId:   aws.String(fmt.Sprintf("i-%017d", i)),
			ResourceType: inspectortypes.CoverageResourceTypeAwsEc2Instance,
			ScanType:     inspectortypes.ScanTypePackage,
			ScanStatus:   &inspectortypes.ScanStatus{StatusCode: inspectortypes.ScanStatusCodeActive, Reason: inspectortypes.ScanStatusReasonSuccessful},
		})
	}
	acc.markFindingsTruncated(reasonFindingsClaimBudget)
	limits := collector.DefaultResourceUse()
	limits.MaxRecordsPerClaim = 2 * rows
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	opts := collector.CollectOptions{ObservedAt: now, SourceURI: "aws://" + accountID, Limits: limits}

	b.ReportAllocs()
	for b.Loop() {
		outcome := newEmptyOutcome()
		outcome.VulnerabilityPostures, _ = appendRecordVulnerabilityPostures(outcome.VulnerabilityPostures, acc.observations(now), accountID)
		outcome.boundPostureRows(accountID, limits.MaxRecordsPerClaim)
		claim := testLiveClaim(accountID)
		claim.Deadline = now.Add(time.Hour)
		result, err := collector.CollectPartial(claim, outcome.Report, opts, "posture truncated")
		if err != nil {
			b.Fatal(err)
		}
		result, _, err = AppendOutcomeFacts(result, outcome, opts.SourceURI, limits)
		if err != nil {
			b.Fatal(err)
		}
		if len(result.Facts) < rows {
			b.Fatalf("facts = %d, want at least %d", len(result.Facts), rows)
		}
		page, _, err := collector.PaginateResult(result, collector.ProtocolVersionV1Alpha3, nil, 4128768)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := json.Marshal(page); err != nil {
			b.Fatal(err)
		}
	}
}
