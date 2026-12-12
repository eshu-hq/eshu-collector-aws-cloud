// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// The per-fact payload limit is separate from the claim record budget: one
// posture row whose encoded payload passes maxPayloadBytes would end the
// whole claim. Such rows drop instead, one bounded warning per region names
// them, and rows and services that fit still commit (#106).

const (
	maxDroppedResourceSample = 5
	maxDroppedResourceChars  = 128
)

// droppedPostureRow is one row the payload bound cut.
type droppedPostureRow struct {
	row          collector.VulnerabilityPostureObservation
	payloadBytes int
	regionIndex  int
}

// regionDrop aggregates every payload drop of one region.
type regionDrop struct {
	region      string
	accountID   string
	count       int
	maxObserved int
	sample      []string
	firstType   string
	firstID     string
	firstARN    string
	pagesRead   int
	pageLimit   int
	// claimRegions rides into the built warning before its payload is
	// sized, so the bounded forms account for the attribute.
	claimRegions []string
}

// boundPosturePayloadRows drops rows over maxPayloadBytes, marks kept rows
// of each affected region, and emits at most one bounded warning per
// region. Marking can grow a kept row, so the pass repeats until stable.
// It returns rows dropped by this call.
func (o *Outcome) boundPosturePayloadRows(maxPayloadBytes int, collectorInstanceID string) int {
	if maxPayloadBytes <= 0 {
		maxPayloadBytes = collector.DefaultResourceUse().MaxPayloadBytes
	}
	o.ServiceAttempts = slices.Clone(o.ServiceAttempts)
	o.postureRegions = slices.Clone(o.postureRegions)
	o.WarningObservations = slices.Clone(o.WarningObservations)
	o.Warnings = slices.Clone(o.Warnings)
	o.guardPosturePayloadWarnings(maxPayloadBytes, collectorInstanceID)
	agg := map[string]*regionDrop{}
	var order []string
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
			break
		}
		total += len(dropped)
		o.VulnerabilityPostures = slices.Clip(kept)
		o.rebuildPostureRegions(keptPerRegion)
		o.markPayloadDroppedRegions(dropped)
		for _, cut := range dropped {
			region := strings.TrimSpace(cut.row.Boundary.Region)
			entry, ok := agg[region]
			if !ok {
				entry = &regionDrop{region: region, accountID: cut.row.Boundary.AccountID, claimRegions: o.claimRegions}
				if cut.regionIndex >= 0 && cut.regionIndex < len(o.postureRegions) {
					r := o.postureRegions[cut.regionIndex]
					entry.pagesRead, entry.pageLimit = r.findingPages, r.findingPageLimit
				}
				agg[region] = entry
				order = append(order, region)
			}
			entry.count++
			entry.maxObserved = max(entry.maxObserved, cut.payloadBytes)
			res := cappedResource(cut.row)
			if entry.count == 1 {
				entry.firstType = strings.TrimSpace(cut.row.ResourceType)
				entry.firstID = capChars(strings.TrimSpace(cut.row.ResourceID), maxDroppedResourceChars)
				entry.firstARN = capChars(strings.TrimSpace(cut.row.ResourceARN), maxDroppedResourceChars)
			}
			if len(entry.sample) < maxDroppedResourceSample {
				entry.sample = append(entry.sample, res)
			}
		}
	}
	for _, region := range order {
		// Payload-dropped posture rows are degraded coverage.
		o.degradeServiceAttempt(catalog.ServiceInspector2, region)
		o.recordRegionPayloadWarning(agg[region], maxPayloadBytes, collectorInstanceID)
	}
	return total
}

func cappedResource(row collector.VulnerabilityPostureObservation) string {
	return capChars(strings.TrimSpace(row.ResourceType)+":"+strings.TrimSpace(row.ResourceID), maxDroppedResourceChars)
}

func capChars(s string, limit int) string {
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	if limit <= 3 {
		return string(runes[:limit])
	}
	return string(runes[:limit-3]) + "..."
}

func (o Outcome) postureRegionIndex(index int) int {
	for i, region := range o.postureRegions {
		if index >= region.start && index < region.end {
			return i
		}
	}
	return -1
}

func (o *Outcome) rebuildPostureRegions(keptPerRegion []int) {
	start := 0
	for i := range o.postureRegions {
		o.postureRegions[i].start = start
		o.postureRegions[i].end = start + keptPerRegion[i]
		start = o.postureRegions[i].end
	}
}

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

// existingPayloadWarning finds this region's payload-budget warning, or -1.
func (o Outcome) existingPayloadWarning(region string) int {
	for i, w := range o.WarningObservations {
		if strings.TrimSpace(w.Boundary.Region) != region || w.Boundary.ServiceKind != catalog.ServiceInspector2 {
			continue
		}
		if stop, ok := w.Attributes["stop_reason"].(string); ok && stop == stopPayloadBudget {
			return i
		}
	}
	return -1
}

// recordRegionPayloadWarning merges into the region warning when one
// exists, else appends one warning and one plain line. The plain line
// carries only region and count, so a resource name can never withhold
// the joined partial reason (#106 finding 3).
func (o *Outcome) recordRegionPayloadWarning(d *regionDrop, maxPayloadBytes int, instanceID string) {
	if idx := o.existingPayloadWarning(d.region); idx >= 0 {
		merged := mergeRegionDrop(o.WarningObservations[idx], d)
		if obs, ok := boundedWarning(merged, maxPayloadBytes, instanceID); ok {
			o.WarningObservations[idx] = obs
		} else {
			o.WarningObservations = slices.Delete(o.WarningObservations, idx, idx+1)
			o.postureWarnings--
		}
		o.replacePayloadWarningLine(d.region, merged.count)
		return
	}
	o.upsertPayloadWarningLine(d.region, d.count)
	if obs, ok := boundedWarning(d, maxPayloadBytes, instanceID); ok {
		o.WarningObservations = append(o.WarningObservations, obs)
		o.postureWarnings++
	}
}

func payloadWarningLine(region string, count int) string {
	return fmt.Sprintf("%s/%s: dropped %d posture row(s) exceeding payload budget",
		catalog.ServiceInspector2, region, count)
}

func (o *Outcome) upsertPayloadWarningLine(region string, delta int) {
	prefix := catalog.ServiceInspector2 + "/" + region + ": dropped "
	for i, line := range o.Warnings {
		if strings.HasPrefix(line, prefix) {
			rest := strings.TrimPrefix(line, prefix)
			if fields := strings.Fields(rest); len(fields) > 0 {
				if prev, err := strconv.Atoi(fields[0]); err == nil && prev > 0 {
					o.Warnings[i] = payloadWarningLine(region, prev+delta)
					return
				}
			}
			o.Warnings[i] = payloadWarningLine(region, delta)
			return
		}
	}
	o.Warnings = append(o.Warnings, payloadWarningLine(region, delta))
	o.postureWarningLines++
}

func (o *Outcome) replacePayloadWarningLine(region string, count int) {
	prefix := catalog.ServiceInspector2 + "/" + region + ": dropped "
	for i, line := range o.Warnings {
		if strings.HasPrefix(line, prefix) {
			o.Warnings[i] = payloadWarningLine(region, count)
			return
		}
	}
	o.Warnings = append(o.Warnings, payloadWarningLine(region, count))
	o.postureWarningLines++
}

func mergeRegionDrop(existing collector.WarningObservation, d *regionDrop) *regionDrop {
	out := &regionDrop{
		region: d.region, accountID: existing.Boundary.AccountID,
		firstType: d.firstType, firstID: d.firstID, firstARN: d.firstARN,
		pagesRead: d.pagesRead, pageLimit: d.pageLimit, maxObserved: d.maxObserved,
		claimRegions: d.claimRegions,
	}
	if len(out.claimRegions) == 0 {
		out.claimRegions = claimRegionsFromAttributes(existing.Attributes)
	}
	if out.region == "" {
		out.region = strings.TrimSpace(existing.Boundary.Region)
	}
	if out.accountID == "" {
		out.accountID = d.accountID
	}
	if out.pagesRead == 0 {
		if pr, ok := existing.Attributes["pages_read"].(int); ok {
			out.pagesRead = pr
		}
	}
	if out.pageLimit == 0 {
		if pl, ok := existing.Attributes["page_limit"].(int); ok {
			out.pageLimit = pl
		}
	}
	if n, ok := existing.Attributes["dropped_count"].(int); ok {
		out.count = n
	}
	if m, ok := existing.Attributes["max_observed_payload_bytes"].(int); ok {
		out.maxObserved = max(out.maxObserved, m)
	}
	if sample, ok := existing.Attributes["dropped_resources"].([]string); ok {
		out.sample = append(out.sample, sample...)
	}
	if len(out.sample) == 0 {
		if res, ok := existing.Attributes["resource"].(string); ok && res != "" && !strings.HasPrefix(res, "region:") {
			out.sample = append(out.sample, capChars(res, maxDroppedResourceChars))
		}
	}
	out.count += d.count
	for _, s := range d.sample {
		if len(out.sample) < maxDroppedResourceSample {
			out.sample = append(out.sample, s)
		}
	}
	if out.count == 1 {
		if out.firstType == "" {
			if rt, ok := existing.Attributes["resource_type"].(string); ok {
				out.firstType = rt
			}
		}
		if out.firstID == "" {
			if rid, ok := existing.Attributes["resource_id"].(string); ok {
				out.firstID = rid
			}
		}
		if out.firstARN == "" {
			if rarn, ok := existing.Attributes["resource_arn"].(string); ok {
				out.firstARN = rarn
			}
		}
		if (out.firstType == "" || out.firstID == "") && len(out.sample) > 0 {
			if parts := strings.SplitN(out.sample[0], ":", 2); len(parts) == 2 {
				if out.firstType == "" {
					out.firstType = parts[0]
				}
				if out.firstID == "" {
					out.firstID = parts[1]
				}
			}
		}
	}
	return out
}

// boundedWarning builds the regional warning and strips optional fields
// until it fits maxPayloadBytes. False means even the compact form does
// not fit, so no typed warning is emitted rather than failing terminal.
func boundedWarning(d *regionDrop, maxPayloadBytes int, instanceID string) (collector.WarningObservation, bool) {
	for _, level := range []int{0, 1, 2} {
		obs := buildRegionWarning(d, maxPayloadBytes, level)
		if size, err := collector.WarningPayloadBytes(obs, instanceID); err == nil && size <= maxPayloadBytes {
			return obs, true
		}
	}
	return collector.WarningObservation{}, false
}

func buildRegionWarning(d *regionDrop, maxPayloadBytes, level int) collector.WarningObservation {
	// Distinct from the region truncation warning's identity, so both emit.
	resource := "region:" + d.region + ":payload_budget"
	if d.count == 1 && len(d.sample) > 0 {
		resource = d.sample[0]
	}
	attrs := map[string]any{
		"operation": "ListFindings", "resource": resource, "effect": effectPostureTruncated,
		"error_code": reasonPayloadBudget, "reason": stopPayloadBudget,
		"stream": postureStreamFindings, "stop_reason": stopPayloadBudget,
		"dropped_count": d.count, "max_payload_bytes": maxPayloadBytes,
		"max_observed_payload_bytes": d.maxObserved,
	}
	stampClaimRegions(attrs, d.claimRegions)
	msg := fmt.Sprintf("inspector2/%s dropped %d posture row(s) exceeding payload budget %d bytes", d.region, d.count, maxPayloadBytes)
	if level == 0 {
		attrs["pages_read"], attrs["page_limit"] = d.pagesRead, d.pageLimit
		if len(d.sample) > 0 {
			attrs["dropped_resources"] = append([]string(nil), d.sample...)
		}
		if d.count == 1 {
			attrs["resource_type"] = capChars(d.firstType, maxDroppedResourceChars)
			attrs["resource_id"] = d.firstID
			attrs["payload_bytes"] = d.maxObserved
			if d.firstARN != "" {
				attrs["resource_arn"] = d.firstARN
			}
			if len(d.sample) > 0 {
				msg = fmt.Sprintf("inspector2/%s vulnerability posture row for %s dropped: payload %d bytes exceeds the %d byte limit",
					d.region, d.sample[0], d.maxObserved, maxPayloadBytes)
			}
		}
	}
	if level == 2 {
		delete(attrs, "max_observed_payload_bytes")
		msg = "inspector2/" + d.region + " posture truncated: payload budget"
		attrs["resource"] = "region:" + d.region + ":payload_budget"
	}
	return collector.WarningObservation{
		Boundary:    collector.Boundary{AccountID: d.accountID, Region: d.region, ServiceKind: catalog.ServiceInspector2},
		WarningKind: awsv1.WarningKindLoaderFailed, ErrorClass: awsv1.ErrorClassLoaderError,
		Message:        msg,
		SourceRecordID: catalog.ServiceInspector2 + ":" + d.region + ":payload_budget",
		Attributes:     attrs,
	}
}

// guardPosturePayloadWarnings re-sizes warnings from an earlier pass with
// the claim instance, compacting or dropping any that no longer fit.
func (o *Outcome) guardPosturePayloadWarnings(maxPayloadBytes int, instanceID string) {
	if instanceID == "" {
		return
	}
	for i := 0; i < len(o.WarningObservations); i++ {
		w := o.WarningObservations[i]
		if stop, ok := w.Attributes["stop_reason"].(string); !ok || stop != stopPayloadBudget {
			continue
		}
		if size, err := collector.WarningPayloadBytes(w, instanceID); err == nil && size <= maxPayloadBytes {
			continue
		}
		empty := &regionDrop{}
		d := mergeRegionDrop(w, empty)
		d.region = strings.TrimSpace(w.Boundary.Region)
		d.accountID = w.Boundary.AccountID
		if obs, ok := boundedWarning(d, maxPayloadBytes, instanceID); ok {
			o.WarningObservations[i] = obs
		} else {
			o.WarningObservations = slices.Delete(o.WarningObservations, i, i+1)
			o.postureWarnings--
			i--
		}
	}
}
