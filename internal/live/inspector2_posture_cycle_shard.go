// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"sort"
	"strings"

	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// readPostureShard reads one shard: its coverage keys after the
// watermark, the first room-many as candidates, then that type's
// findings fold admitting only the candidates (finding-only resources
// spill and are admitted while room remains). It reports whether the
// shard was visited and whether it completed; a mid-stream cut keeps
// what was folded, records the real cut on the region, and completes
// nothing. A denied ListCoverage keeps the legacy full fold for the
// region on its own page allowance, and the cycle steps past its
// shards for this cycle.
func (c Collector) readPostureShard(
	ctx context.Context,
	config Config,
	reader regionReader,
	tally *foreignAccountTally,
	state *regionCycle,
	shard postureShard,
	index int,
	plan postureCyclePlan,
	freshRoom bool,
	room, pageBudget *int,
	run *shardRun,
) (visited, complete bool, err error) {
	cfg := config.Inspector2Findings
	ctx = contextWithReadRetryCounter(ctx, &state.retries)
	client := awsinspector2.NewFromConfig(reader.cfg)
	state.lastType = shard.awsType
	state.spill.entries = make(map[string]*inspector2PostureEntry)
	if state.fallback {
		*run = shardRun{
			visited: true, fallback: true, candidates: state.fallbackKeys,
			streamComplete: !state.fallbackIncomplete, complete: !state.fallbackIncomplete,
		}
		return true, true, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		cut, canceled := cutPosture(ctx, postureStreamCoverage, ctxErr)
		if canceled != nil {
			return false, false, fmt.Errorf("inspector2 posture read in %s: %w", shard.region, canceled)
		}
		cut.pagesRead, cut.pageLimit = state.acc.coveragePages, cfg.effectiveMaxCoveragePages()
		state.acc.markCoverageTruncated(cut.reason)
		state.cut = &cut
		*run = shardRun{visited: true, cut: true, ctxExpired: true, preserveStall: true}
		return true, false, nil
	}
	watermark, spillWatermark := "", ""
	if index == plan.startIndex {
		watermark = plan.startWatermark
		spillWatermark = plan.startSpillWatermark
	}
	denialsBefore := len(state.denials)
	chargedBefore := state.chargedDenials
	roomBefore := *room
	covDeniedBefore := state.acc.coverageDenied
	seed, seedErr := state.acc.seedFromCoverageShard(ctx, client, cfg, shard.awsType, watermark, tally)
	state.denials = append(state.denials, seed.denials...)
	state.chargeDenials(room)
	if seedErr != nil {
		cut, canceled := cutPosture(ctx, postureStreamCoverage, seedErr)
		if canceled != nil {
			return false, false, fmt.Errorf("inspector2 posture read in %s: %w", shard.region, canceled)
		}
		cut.pagesRead, cut.pageLimit = state.acc.coveragePages, cfg.effectiveMaxCoveragePages()
		state.acc.markCoverageTruncated(cut.reason)
		state.cut = &cut
		*run = shardRun{visited: true, cut: true, denied: shardCutIsPermanent(cut), ctxExpired: ctx.Err() != nil}
		return true, false, nil
	}
	if seed.denied {
		before := make(map[string]struct{}, len(state.acc.entries))
		for key := range state.acc.entries {
			before[key] = struct{}{}
		}
		truncBefore := state.acc.findingsTruncated
		truncReasonBefore := state.acc.findingsTruncReason
		// The fallback fold keeps the legacy per-region allowance: it
		// replaces the region's whole posture read, so it must not
		// draw from (or be starved by) the claim-wide shard budget.
		fallbackBudget := cfg.effectiveMaxFindingPages()
		denials, foldComplete, foldErr := inspector2FoldFindingsMode(ctx, client, reader.identity, cfg, state.acc, tally, "", &fallbackBudget)
		state.denials = append(state.denials, denials...)
		state.chargeDenials(room)
		var newKeys []string
		for key, entry := range state.acc.entries {
			if _, existed := before[key]; existed {
				continue
			}
			if findingAccountIsForeign(entry.accountID, state.acc.identity.AccountID) {
				delete(state.acc.entries, key)
				tally.skipPosture()
				continue
			}
			newKeys = append(newKeys, key)
		}
		sort.Strings(newKeys)
		trimmed := false
		if len(newKeys) > *room {
			if !freshRoom && foldErr == nil {
				for _, key := range newKeys {
					delete(state.acc.entries, key)
				}
				state.denials = state.denials[:denialsBefore]
				state.chargedDenials = chargedBefore
				*room = roomBefore
				state.acc.coverageDenied = covDeniedBefore
				state.acc.findingsTruncated = truncBefore
				state.acc.findingsTruncReason = truncReasonBefore
				*run = shardRun{visited: true, budgetStarved: true}
				return true, false, nil
			}
			for _, key := range newKeys[*room:] {
				delete(state.acc.entries, key)
			}
			newKeys = newKeys[:*room]
			trimmed = true
		}
		state.fallback = true
		*run = shardRun{visited: true, fallback: true}
		var ownKeys []string
		for _, key := range newKeys {
			if entry := state.acc.entries[key]; entry != nil && (entry.region == "" || entry.region == state.acc.region) {
				ownKeys = append(ownKeys, key)
			}
		}
		state.fallbackKeys = ownKeys
		state.fallbackIncomplete = !foldComplete || foldErr != nil || trimmed
		// Account only this shard's newly added rows before any
		// fold-error return, a cancellation included, so room and the
		// cycle row counts in the posture read line never leak them.
		state.sliceRows += len(newKeys)
		*room -= len(newKeys)
		if foldErr != nil {
			cut, canceled := cutPosture(ctx, postureStreamFindings, foldErr)
			if canceled != nil {
				return false, false, fmt.Errorf("inspector2 posture read in %s: %w", shard.region, canceled)
			}
			cut.pagesRead, cut.pageLimit = state.acc.findingPages, cfg.effectiveMaxFindingPages()
			state.acc.markFindingsTruncated(cut.reason)
			state.cut = &cut
			run.cut = true
			run.denied = shardCutIsPermanent(cut)
			run.ctxExpired = ctx.Err() != nil
		}
		if findingsDenied(denials) {
			run.denied = true
		}
		run.candidates = ownKeys
		run.streamComplete, run.complete = !state.fallbackIncomplete, !state.fallbackIncomplete
		return true, foldErr == nil, nil
	}

	take := min(len(seed.keys), *room)
	candidates := seed.keys[:take]
	candidateSet := make(map[string]struct{}, take)
	for _, key := range candidates {
		candidateSet[key] = struct{}{}
	}
	for _, covered := range seed.covered {
		id, ok := extractCoveragePostureIdentity(covered, shard.region, reader.identity)
		if ok {
			if _, admitted := candidateSet[postureIdentityKey(id)]; admitted {
				state.acc.observeCoverage(covered)
			}
		}
	}
	streamComplete := seed.complete
	findingsComplete := true
	denied := false
	if take > 0 || *room > 0 {
		if *pageBudget <= 0 {
			streamComplete = false
			findingsComplete = false
		} else {
			state.acc.admitKeys, state.acc.spill = candidateSet, state.spill
			denials, foldComplete, foldErr := inspector2FoldFindingsMode(ctx, client, reader.identity, cfg, state.acc, tally, shard.awsType, pageBudget)
			state.acc.admitKeys, state.acc.spill = nil, nil
			state.denials = append(state.denials, denials...)
			state.chargeDenials(room)
			denied = findingsDenied(denials)
			if foldErr != nil {
				state.spill.entries = make(map[string]*inspector2PostureEntry)
				// Account the candidates this shard folded before
				// any return, so room and the posture read row
				// counts include them.
				*room = max(0, *room-take)
				state.shardRows += take
				state.sliceRows += take
				cut, canceled := cutPosture(ctx, postureStreamFindings, foldErr)
				if canceled != nil {
					return false, false, fmt.Errorf("inspector2 posture read in %s: %w", shard.region, canceled)
				}
				cut.pagesRead, cut.pageLimit = state.acc.findingPages, cfg.effectiveMaxFindingPages()
				state.acc.markFindingsTruncated(cut.reason)
				state.cut = &cut
				*run = shardRun{
					visited: true, cut: true, candidates: candidates,
					candidatesExhausted: take == len(seed.keys),
					denied:              shardCutIsPermanent(cut),
					ctxExpired:          ctx.Err() != nil,
				}
				return true, false, nil
			}
			findingsComplete = foldComplete
			streamComplete = streamComplete && foldComplete
		}
	}
	spillKeys, spillLeftover := state.admitSpill(max(0, *room-take), spillWatermark, tally)
	admitted := len(spillKeys)
	*room = max(0, *room-take-admitted)
	state.shardRows += take
	state.sliceRows += take + admitted
	complete = streamComplete && take == len(seed.keys) && spillLeftover == 0
	*run = shardRun{
		visited: true, candidates: candidates,
		spillCandidates: spillKeys, spillLeftover: spillLeftover,
		candidatesExhausted: take == len(seed.keys),
		findingsComplete:    findingsComplete,
		streamComplete:      streamComplete, complete: complete, denied: denied,
	}
	return true, complete, nil
}

// chargeDenials subtracts newly-added unique denial warnings for this
// region from room, matching the dual-emitted warning pairs (aws_warning +
// cloud.warning) that recordPostureRead emits.
func (s *regionCycle) chargeDenials(room *int) {
	unique := len(dedupeDenials(s.denials))
	if delta := unique - s.chargedDenials; delta > 0 {
		s.chargedDenials = unique
		*room = max(0, *room-2*delta)
	}
}

// admitSpill moves up to room finding-only entries after the spill
// watermark from the spill accumulator into the region's rows, in key
// order, and counts the rest as leftover. Foreign-account entries are
// filtered and tallied, and cross-region entries are skipped, mirroring
// seedFromCoverageShard so they never wedge spillWatermark.
func (s *regionCycle) admitSpill(room int, spillWatermark string, tally *foreignAccountTally) ([]string, int) {
	if len(s.spill.entries) == 0 {
		return nil, 0
	}
	keys := make([]string, 0, len(s.spill.entries))
	for key, entry := range s.spill.entries {
		if findingAccountIsForeign(entry.accountID, s.acc.identity.AccountID) {
			tally.skipPosture()
			continue
		}
		if entry.region != "" && entry.region != s.acc.region {
			continue
		}
		if key <= spillWatermark {
			continue
		}
		if _, exists := s.acc.entries[key]; exists {
			continue
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var admitted []string
	for _, key := range keys {
		if len(admitted) >= room {
			break
		}
		s.acc.entries[key] = s.spill.entries[key]
		admitted = append(admitted, key)
	}
	leftover := len(keys) - len(admitted)
	s.leftoverSpill += leftover
	s.spill.entries = make(map[string]*inspector2PostureEntry)
	return admitted, leftover
}

// dedupeDenials drops per-shard denials of one region that carry the
// same warning identity (operation, resource, effect, and taxonomy),
// keeping the first of each, so the same denial or cap repeated by
// every shard is charged once against the region's warning room.
func dedupeDenials(denials []optionalDenial) []optionalDenial {
	seen := make(map[string]struct{}, len(denials))
	out := denials[:0:0]
	for _, denial := range denials {
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s", denial.operation, denial.resource, denial.effect, denial.warningKind, denial.errorClass)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, denial)
	}
	return out
}

// postureRegionDisabled reports whether the bounded read proved the
// region's Inspector v2 cleanly disabled.
func (o *Outcome) postureRegionDisabled(region string) bool {
	_, ok := o.disabledPostureRegions[region]
	return ok
}

// postureStall records a zero-progress cut at one exact cycle head
// (shard plus its covered and spill watermarks) and how many
// consecutive claims cut there. The zero value is no stall.
type postureStall struct {
	shard          postureShard
	watermark      string
	spillWatermark string
	count          int
}

// findingsDenied reports whether a fold's denials carry the permanent
// ListFindings access denial.
func findingsDenied(denials []optionalDenial) bool {
	for _, denial := range denials {
		if denial.effect == "inspector2-findings-unavailable" {
			return true
		}
	}
	return false
}

// shardCutIsPermanent reports whether a read-error cut names a
// permanent failure (an access denial or a validation error), as
// opposed to a deadline, throttle, or transient server error.
func shardCutIsPermanent(cut postureCut) bool {
	if isAccessDeniedCode(cut.awsCode) {
		return true
	}
	return strings.Contains(cut.awsCode, "Validation")
}

// postureRowKeySet indexes posture rows by region and resource key,
// with the ECR digest alias the coverage key may carry before a finding
// promoted the row to repo@digest.
func postureRowKeySet(rows []collector.VulnerabilityPostureObservation) map[string]struct{} {
	set := make(map[string]struct{}, len(rows)*2)
	for _, row := range rows {
		set[row.Boundary.Region+"\x00"+row.ResourceType+"\x00"+row.ResourceID] = struct{}{}
		if row.ResourceType == inspector2ResourceTypeECRImage && row.ImageDigest != "" {
			set[row.Boundary.Region+"\x00"+row.ResourceType+"\x00"+row.ImageDigest] = struct{}{}
		}
	}
	return set
}

// postureDroppedKeys returns the keys in before that a bounding pass
// removed, given the rows that remain.
func postureDroppedKeys(before map[string]struct{}, remaining []collector.VulnerabilityPostureObservation) map[string]struct{} {
	kept := postureRowKeySet(remaining)
	dropped := make(map[string]struct{})
	for key := range before {
		if _, ok := kept[key]; !ok {
			dropped[key] = struct{}{}
		}
	}
	return dropped
}
