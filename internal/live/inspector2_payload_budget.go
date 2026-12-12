// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"slices"
	"strings"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// The per-fact payload limit is separate from the claim record budget: one
// posture row (one resource's roll-up) whose encoded payload passes
// maxPayloadBytes would end the whole claim with payload-budget-exceeded.
// Such a row is dropped instead, named in a warning, and the rows and
// services that fit still commit (#106).

// droppedPostureRow is one row the payload bound cut: the row, its encoded
// size, and where its region sits in postureRegions (-1 when unknown).
type droppedPostureRow struct {
	row          collector.VulnerabilityPostureObservation
	payloadBytes int
	regionIndex  int
}

// boundPosturePayloadRows drops every posture row whose encoded payload
// passes maxPayloadBytes, marks the kept rows of each region that lost a
// row as truncated, and raises one warning per dropped row naming its
// resource. It returns the number of rows dropped. Marking a kept row can
// grow its payload past the limit, so the pass repeats until no kept row
// is oversized. collectorInstanceID, when known, makes the measured size
// the size the appender stamps; blank measures with the row's own value.
// A row whose payload does not encode is kept: sizing never adds a failure
// to collection, and the appender reports such a row exactly as before.
func (o *Outcome) boundPosturePayloadRows(maxPayloadBytes int, collectorInstanceID string) int {
	if maxPayloadBytes <= 0 {
		maxPayloadBytes = collector.DefaultResourceUse().MaxPayloadBytes
	}
	var total int
	for {
		kept := make([]collector.VulnerabilityPostureObservation, 0, len(o.VulnerabilityPostures))
		keptPerRegion := make([]int, len(o.postureRegions))
		var dropped []droppedPostureRow
		for index, row := range o.VulnerabilityPostures {
			regionIndex := o.postureRegionIndex(index)
			if size, err := collector.VulnerabilityPosturePayloadBytes(row, collectorInstanceID); err == nil && size > maxPayloadBytes {
				dropped = append(dropped, droppedPostureRow{row: row, payloadBytes: size, regionIndex: regionIndex})
				continue
			}
			if regionIndex >= 0 {
				keptPerRegion[regionIndex]++
			}
			kept = append(kept, row)
		}
		if len(dropped) == 0 {
			return total
		}
		total += len(dropped)
		o.VulnerabilityPostures = slices.Clip(kept)
		o.rebuildPostureRegions(keptPerRegion)
		o.markPayloadDroppedRegions(dropped)
		for _, cut := range dropped {
			pagesRead, pageLimit := 0, 0
			if cut.regionIndex >= 0 && cut.regionIndex < len(o.postureRegions) {
				region := o.postureRegions[cut.regionIndex]
				pagesRead, pageLimit = region.findingPages, region.findingPageLimit
			}
			o.recordPosturePayloadWarning(cut.row, cut.payloadBytes, maxPayloadBytes, pagesRead, pageLimit)
		}
	}
}

// postureRegionIndex locates the postureRegions entry covering row index,
// or -1 when the outcome carries no region map for it.
func (o Outcome) postureRegionIndex(index int) int {
	for i, region := range o.postureRegions {
		if index >= region.start && index < region.end {
			return i
		}
	}
	return -1
}

// rebuildPostureRegions restates each region's row range after a cut, in
// the order the regions were read.
func (o *Outcome) rebuildPostureRegions(keptPerRegion []int) {
	start := 0
	for i := range o.postureRegions {
		o.postureRegions[i].start = start
		o.postureRegions[i].end = start + keptPerRegion[i]
		start = o.postureRegions[i].end
	}
}

// markPayloadDroppedRegions marks every kept row of a region that lost a
// row to the payload bound.
func (o *Outcome) markPayloadDroppedRegions(dropped []droppedPostureRow) {
	affectedRegions := make(map[string]struct{}, len(dropped))
	affectedIndexes := make(map[int]struct{}, len(dropped))
	for _, cut := range dropped {
		affectedRegions[strings.TrimSpace(cut.row.Boundary.Region)] = struct{}{}
		if cut.regionIndex >= 0 {
			affectedIndexes[cut.regionIndex] = struct{}{}
		}
	}
	for i := range o.VulnerabilityPostures {
		_, byRegion := affectedRegions[strings.TrimSpace(o.VulnerabilityPostures[i].Boundary.Region)]
		_, byIndex := affectedIndexes[o.postureRegionIndex(i)]
		if byRegion || byIndex {
			markPostureTruncated(&o.VulnerabilityPostures[i], reasonPayloadBudget)
		}
	}
}

// recordPosturePayloadWarning adds the warning of one dropped row. It is
// counted as the posture's own, like the truncation warning, so it gets
// room above the record budget.
func (o *Outcome) recordPosturePayloadWarning(row collector.VulnerabilityPostureObservation, payloadBytes, maxPayloadBytes, pagesRead, pageLimit int) {
	region := strings.TrimSpace(row.Boundary.Region)
	resource := strings.TrimSpace(row.ResourceType) + ":" + strings.TrimSpace(row.ResourceID)
	o.Warnings = append(o.Warnings, fmt.Sprintf("%s/%s: vulnerability posture row dropped (%s) %s",
		catalog.ServiceInspector2, region, stopPayloadBudget, resource))
	o.WarningObservations = append(o.WarningObservations,
		posturePayloadBudgetWarning(row, payloadBytes, maxPayloadBytes, pagesRead, pageLimit))
	o.postureWarnings++
	o.postureWarningLines++
}

// posturePayloadBudgetWarning builds the warning of one dropped row. The
// effect stays posture-truncated, so core keeps the region's prior posture
// for the dropped resource; operation, resource, and effect are part of
// the fact's identity, so the resource names the dropped row and two
// drops in one region stay two warnings.
func posturePayloadBudgetWarning(row collector.VulnerabilityPostureObservation, payloadBytes, maxPayloadBytes, pagesRead, pageLimit int) collector.WarningObservation {
	region := strings.TrimSpace(row.Boundary.Region)
	resourceType := strings.TrimSpace(row.ResourceType)
	resourceID := strings.TrimSpace(row.ResourceID)
	resource := resourceType + ":" + resourceID
	attributes := map[string]any{
		"operation": "ListFindings", "resource": resource, "effect": effectPostureTruncated,
		"error_code": reasonPayloadBudget, "stream": postureStreamFindings,
		"pages_read": pagesRead, "page_limit": pageLimit, "stop_reason": stopPayloadBudget,
		"resource_type": resourceType, "resource_id": resourceID,
		"payload_bytes": payloadBytes, "max_payload_bytes": maxPayloadBytes,
	}
	if arn := strings.TrimSpace(row.ResourceARN); arn != "" {
		attributes["resource_arn"] = arn
	}
	return collector.WarningObservation{
		Boundary:    collector.Boundary{AccountID: row.Boundary.AccountID, Region: region, ServiceKind: catalog.ServiceInspector2},
		WarningKind: awsv1.WarningKindLoaderFailed, ErrorClass: awsv1.ErrorClassLoaderError,
		Message: fmt.Sprintf("inspector2/%s vulnerability posture row for %s dropped: payload %d bytes exceeds the %d byte limit",
			region, resource, payloadBytes, maxPayloadBytes),
		SourceRecordID: catalog.ServiceInspector2 + ":" + region + ":" + resource,
		Attributes:     attributes,
	}
}
