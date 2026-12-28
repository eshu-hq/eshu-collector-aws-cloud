// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"slices"
	"strings"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

// The claim ends with record-budget-exceeded, and commits nothing, when its
// facts pass maxRecordsPerClaim. Vulnerability posture is the one fact family
// whose size has no configured bound, so it is cut to what the other facts of
// the claim leave and marked truncated.

// postureRegion locates one region's posture rows in
// Outcome.VulnerabilityPostures, with what its warning would report.
type postureRegion struct {
	region                         string
	start, end                     int
	findingPages, findingPageLimit int
	// warned is set when the region already carries its truncation warning.
	warned bool
}

// factsWithoutPosture is an upper bound of the facts the claim emits besides
// its posture: every record, the snapshot, every other typed observation, every
// warning the posture read did not raise, and the transitional partial warning
// when something besides the posture is degraded. Service attempts are
// excluded: AppendOutcomeFacts gives them room above the record budget
// like the posture signals, so they never reserve posture room.
func (o Outcome) factsWithoutPosture() int {
	n := len(o.Report.Records) + 1 +
		len(o.Resources) + len(o.Relationships) + len(o.ImageReferences) +
		len(o.S3Postures) + len(o.S3Grants) + len(o.ResourcePolicyPermissions) +
		len(o.IAMPermissions) + len(o.IAMPrincipals) + len(o.IAMTrustPolicies) + len(o.SGPostures) + len(o.EC2Postures) + len(o.RDSPostures) +
		len(o.DNSRecords) + len(o.SecurityFindings) + len(o.CloudTrailActivitySummaries) +
		len(o.TrustedAdvisorChecks) + len(o.TrustedAdvisorResources) +
		len(o.SSMHostApplications) + len(o.SSMHostPlatforms) +
		len(o.WarningObservations) - o.postureWarnings
	if len(o.Warnings) > o.postureWarningLines {
		n++
	}
	return n
}

// postureSignalFacts counts the facts that exist only because of the posture
// read: its denial and truncation warnings and, when nothing else is degraded,
// the transitional partial warning.
func (o Outcome) postureSignalFacts() int {
	n := o.postureWarnings
	if o.postureWarningLines > 0 && len(o.Warnings) == o.postureWarningLines {
		n++
	}
	return n
}

// postureRowRoom is the number of posture rows that fit in limit facts
// beside the rest of the claim, holding back one warning fact per region
// that will warn (warnRegions) and, when the claim is not already partial
// for another reason, the transitional partial warning. The posture cycle
// slices to it before the tail reads, and boundPostureRows cuts to it as
// the safety net after. It can go negative when the other facts alone fill
// the budget.
func (o Outcome) postureRowRoom(limit, warnRegions int) int {
	if limit <= 0 {
		limit = collector.DefaultResourceUse().MaxRecordsPerClaim
	}
	room := limit - o.factsWithoutPosture() - o.postureWarnings - warnRegions
	if len(o.Warnings) == o.postureWarningLines {
		room--
	}
	return room
}

// boundPostureRows drops the posture rows that do not fit in limit facts beside
// the rest of the claim, marks every kept row of a region that lost rows as
// truncated, and raises the region's warning when it has none. It returns the
// number of rows dropped.
func (o *Outcome) boundPostureRows(accountID string, limit int) int {
	if limit <= 0 {
		limit = collector.DefaultResourceUse().MaxRecordsPerClaim
	}
	rows := len(o.VulnerabilityPostures)
	if o.factsWithoutPosture()+o.postureSignalFacts()+rows <= limit {
		return 0
	}
	// Cutting rows makes the claim partial and warns every region that loses
	// some, so room for both is held back before the rows are counted.
	warnRegions := 0
	for _, region := range o.postureRegions {
		if !region.warned && region.end > region.start {
			warnRegions++
		}
	}
	keep := max(0, o.postureRowRoom(limit, warnRegions))
	o.VulnerabilityPostures = slices.Clip(o.VulnerabilityPostures[:keep])
	for _, region := range o.postureRegions {
		if region.end <= max(region.start, keep) {
			continue
		}
		for i := region.start; i < min(region.end, keep); i++ {
			markPostureRecordBudget(&o.VulnerabilityPostures[i])
		}
		if !region.warned {
			o.recordPostureWarning(accountID, region.region, postureCut{
				stream: postureStreamFindings, stopReason: stopRecordBudget,
				errorClass: awsv1.ErrorClassLoaderError, reason: reasonRecordBudget,
				pagesRead: region.findingPages, pageLimit: region.findingPageLimit,
			})
		}
	}
	return rows - keep
}

// markPostureRecordBudget marks one kept row of a region that lost rows.
func markPostureRecordBudget(row *collector.VulnerabilityPostureObservation) {
	markPostureTruncated(row, reasonRecordBudget)
}

// markPostureTruncated marks one kept row of a region that lost rows to a
// claim budget. Marking with a reason the row already carries is a no-op,
// so re-measuring marked rows never grows the reason.
func markPostureTruncated(row *collector.VulnerabilityPostureObservation, reason string) {
	if row.Truncated != nil && *row.Truncated && row.ScanStatusReason != "" {
		for _, carried := range strings.Split(row.ScanStatusReason, ",") {
			if carried == reason {
				return
			}
		}
		reason = row.ScanStatusReason + "," + reason
	}
	truncated := true
	row.ScanStatus = securityfindingv1.ScanStatusTruncated
	row.ScanStatusReason = reason
	row.Truncated = &truncated
}
