// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"slices"
	"sort"
	"strings"
	"time"

	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// Complete posture for the largest accounts (#108): one claim's record
// budget may not hold an account's whole posture, and the record-budget
// cut alone would drop the same tail resources on every claim until
// core's carry-forward expires. The posture therefore reads as a cycle
// of shards — sorted region (outer) by coverage resource type — taking
// at most the claim's row room per claim in sorted resource-key order
// from a persistent watermark. Every claim of a multi-claim cycle warns
// posture-truncated with stop_reason posture_cycle for every tail
// region, so core carries the rows this claim did not refresh; the
// truncated slice rows replace their carried counterparts. The cursor
// reuses the #95 resume discipline: it records the writing work item
// and its start, so a same-work retry reuses the start instead of
// advancing, and it stores a deterministic resource watermark, never an
// AWS page marker or an offset, so coverage churn between claims (a
// deleted watermark resource, a new one sorting before it) skips
// nothing. Without a surviving cursor the start shard is hashed from
// the per-claim seed (zero seed: the canonical start); with no state
// directory at all the seed only rotates the starting shard and the
// watermark inside one oversized shard cannot advance. A shard stuck
// on a permanent denial or a deterministic cap, and a denied-coverage
// region's fallback shards, are stepped past for the rest of the cycle
// so healthy shards still advance. The cycle
// engages only when the claim carries rotation state (a state
// directory, seed, or work key, as the command boundary always wires);
// the zero rotation config keeps the legacy one-pass tail.

// postureCycleTypes are the coverage resource types of the posture
// shards, the four cases of extractCoveragePostureIdentity.
var postureCycleTypes = []string{
	string(inspectortypes.CoverageResourceTypeAwsEc2Instance),
	string(inspectortypes.CoverageResourceTypeAwsEcrContainerImage),
	string(inspectortypes.CoverageResourceTypeAwsLambdaFunction),
	string(inspectortypes.CoverageResourceTypeMachineImage),
}

// postureShard is one unit of the cycle: one coverage resource type in
// one region.
type postureShard struct {
	region  string
	awsType string
}

// canonicalPostureShards builds the fixed shard list: sorted unique
// regions outer, postureCycleTypes inner.
func canonicalPostureShards(regions []string) []postureShard {
	sorted := slices.Clone(regions)
	sort.Strings(sorted)
	sorted = slices.Compact(sorted)
	var shards []postureShard
	for _, region := range sorted {
		for _, awsType := range postureCycleTypes {
			shards = append(shards, postureShard{region: region, awsType: awsType})
		}
	}
	return shards
}

func postureShardIndex(shards []postureShard, want postureShard) int {
	for i, shard := range shards {
		if shard == want {
			return i
		}
	}
	return -1
}

// postureCycleEnabled reports whether this claim carries the rotation
// state the cycle keys on. The zero config is the legacy tail.
func postureCycleEnabled(config Config) bool {
	rotation := config.ClaimRotation
	return strings.TrimSpace(rotation.StateDir) != "" ||
		strings.TrimSpace(rotation.Seed) != "" ||
		strings.TrimSpace(rotation.WorkKey) != ""
}

// postureCycleCursor is the parsed on-disk cycle cursor. It persists
// the writing claim's start-of-claim state (start*, plus origin and the
// shards done before it) separately from the next-work state (next*),
// so a same-work retry restores the exact start even when that claim
// completed the cycle, while a new work item takes next*.
type postureCycleCursor struct {
	workHash            string
	start               postureShard
	startWatermark      string
	startCycleStartUnix int64
	startClaims         int
	startShardsDone     int
	next                postureShard
	nextWatermark       string
	nextCycleStartUnix  int64
	nextClaims          int
	nextShardsDone      int
	origin              postureShard
	prevCycleStartUnix  int64
}

// postureCyclePlan is one claim's resolved cycle start.
type postureCyclePlan struct {
	shards         []postureShard
	startIndex     int
	startWatermark string
	// originIndex is the first shard of the current cycle: order
	// walks modulo from startIndex until it would return to it.
	originIndex      int
	workHash         string
	sameWork         bool
	claimsBefore     int
	cycleStart       time.Time
	prevCycleStart   time.Time
	shardsDoneBefore int
	cursorReset      bool
}

// shardRun is what one shard's visit this claim produced.
type shardRun struct {
	candidates []string
	// visited: the shard's coverage was read (or its region fell back).
	visited bool
	// streamComplete: coverage and findings both ended on their own.
	streamComplete bool
	// complete: streamComplete and every key after the watermark taken.
	complete bool
	cut      bool
	fallback bool
	// denied: the findings fold met a permanent access denial (or the
	// shard's read error carries a permanent code), so no later claim
	// of this cycle would do better on it.
	denied bool
	// stuck: denied, or cut/stream-incomplete although the shard
	// started this claim with a fresh page budget and deadline, so
	// the cycle steps past it and retries it next cycle.
	stuck bool
}

// postureCycleRun carries one claim's cycle state from the tail driver
// to the cursor save after payload and record bounding.
type postureCycleRun struct {
	plan    postureCyclePlan
	claims  int
	runs    []shardRun
	regions []string
}

// planPostureCycle resolves the claim's start shard and watermark: the
// persisted cursor's next state (its start state for a same-work
// retry), else the seed-hashed shard, else the canonical start. The
// shard list spans the configured regions, not the transient tails
// subset, so a region with no tail this claim never moves the cursor
// file or gets advanced past.
func (c Collector) planPostureCycle(config Config, regions []string, now time.Time) postureCyclePlan {
	shardRegions := config.Regions
	if len(shardRegions) == 0 {
		shardRegions = regions
	}
	plan := postureCyclePlan{
		shards:     canonicalPostureShards(shardRegions),
		workHash:   rotationWorkHash(config.ClaimRotation),
		cycleStart: now,
	}
	if len(plan.shards) == 0 {
		return plan
	}
	if cursor, ok, discarded := c.loadPostureCycleCursor(config, regions); ok {
		want, watermark := cursor.next, cursor.nextWatermark
		claims, cycleStart := cursor.nextClaims, cursor.nextCycleStartUnix
		shardsDone := cursor.nextShardsDone
		if plan.workHash != "" && cursor.workHash == plan.workHash {
			want, watermark = cursor.start, cursor.startWatermark
			claims, cycleStart = cursor.startClaims, cursor.startCycleStartUnix
			shardsDone = cursor.startShardsDone
			plan.sameWork = true
		}
		if cursor.prevCycleStartUnix > 0 {
			plan.prevCycleStart = time.Unix(cursor.prevCycleStartUnix, 0).UTC()
		}
		if index := postureShardIndex(plan.shards, want); index >= 0 {
			plan.startIndex, plan.startWatermark = index, watermark
			plan.claimsBefore = claims
			plan.shardsDoneBefore = shardsDone
			if claims > 0 && cycleStart > 0 {
				plan.cycleStart = time.Unix(cycleStart, 0).UTC()
			}
			plan.originIndex = plan.startIndex
			if claims > 0 {
				if origin := postureShardIndex(plan.shards, cursor.origin); origin >= 0 {
					plan.originIndex = origin
				}
			}
			return plan
		}
		plan.cursorReset = true
	} else if discarded {
		plan.cursorReset = true
	}
	if seed := strings.TrimSpace(config.ClaimRotation.Seed); seed != "" {
		plan.startIndex = seedRotationOffset(rotationScopeKey(config)+"\x00posture-cycle", seed, len(plan.shards))
	}
	plan.originIndex = plan.startIndex
	return plan
}

// order is the shard indexes this claim may visit, in order: modulo
// the shard list from the start shard until the walk would return to
// the cycle origin (the whole list when start and origin agree). The
// shards already refreshed in this cycle — the ones reached by walking
// from the origin to the start — are never repeated, and the shards
// before a seed-chosen origin still arrive later in the same cycle.
func (p postureCyclePlan) order() []int {
	n := len(p.shards)
	if n == 0 {
		return nil
	}
	count := (p.originIndex - p.startIndex + n) % n
	if count == 0 {
		count = n
	}
	out := make([]int, 0, count)
	for step := range count {
		out = append(out, (p.startIndex+step)%n)
	}
	return out
}

// claimsInCycle is this claim's number in its cycle. A same-work retry
// restores the writing claim's claimsBefore, so it retakes that number.
func (p postureCyclePlan) claimsInCycle() int {
	return p.claimsBefore + 1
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

// finishPostureCycle saves the cycle cursor after payload and record
// bounding, on the success path only, advancing the watermark over
// surviving rows (and past payload-dropped oversized rows, which would
// otherwise wedge the cycle), and logs the claim's cycle outcome. A
// shard cut mid-stream does not advance, except a stuck or
// fallback shard, which the cycle steps past until the next cycle.
func (c Collector) finishPostureCycle(config Config, outcome *Outcome, payloadDropped map[string]struct{}) {
	run := outcome.postureCycle
	if run == nil || len(run.plan.shards) == 0 {
		return
	}
	plan := run.plan
	surviving := postureRowKeySet(outcome.VulnerabilityPostures)
	done := func(shard postureShard, key string) bool {
		rowKey := shard.region + "\x00" + key
		if _, ok := surviving[rowKey]; ok {
			return true
		}
		_, ok := payloadDropped[rowKey]
		return ok
	}
	next := plan.shards[plan.startIndex]
	nextWatermark := plan.startWatermark
	progress := false
	shardsDone := 0
	skippedStuck := false
	complete := true
	for _, index := range plan.order() {
		shard := plan.shards[index]
		shardRun := run.runs[index]
		prior := ""
		if index == plan.startIndex {
			prior = plan.startWatermark
		}
		if shardRun.visited && shardRun.fallback && !shardRun.cut {
			// The region's full fold stands in for its shards this
			// cycle; step past so healthy regions still advance.
			shardsDone++
			progress = true
			next = plan.shards[(index+1)%len(plan.shards)]
			nextWatermark = ""
			continue
		}
		if shardRun.visited && shardRun.stuck {
			// Retried next cycle; later healthy shards still advance.
			skippedStuck = true
			progress = true
			next = plan.shards[(index+1)%len(plan.shards)]
			nextWatermark = ""
			continue
		}
		if !shardRun.visited || shardRun.cut {
			next, nextWatermark, complete = shard, prior, false
			break
		}
		if !shardRun.streamComplete {
			next, nextWatermark, complete = shard, prior, false
			break
		}
		watermark := prior
		stopped := false
		for _, key := range shardRun.candidates {
			if !done(shard, key) {
				next, nextWatermark, complete, stopped = shard, watermark, false, true
				break
			}
			watermark = key
			progress = true
		}
		if stopped {
			break
		}
		if !shardRun.complete {
			next, nextWatermark, complete = shard, watermark, false
			break
		}
		shardsDone++
		next = plan.shards[(index+1)%len(plan.shards)]
		nextWatermark = ""
	}
	now := c.now()
	claims, cycleStart := run.claims, plan.cycleStart
	prevCycleStart := plan.prevCycleStart
	cumulativeShardsDone := plan.shardsDoneBefore + shardsDone
	nextShardsDone := cumulativeShardsDone
	outcomeKind := "advanced"
	switch {
	case complete && skippedStuck:
		outcomeKind = "stalled"
		next, nextWatermark = plan.shards[0], ""
		claims, cycleStart, nextShardsDone = 0, now, 0
		prevCycleStart = plan.cycleStart
	case complete:
		outcomeKind = "complete"
		next, nextWatermark = plan.shards[0], ""
		claims, cycleStart, nextShardsDone = 0, now, 0
		prevCycleStart = plan.cycleStart
	case plan.cursorReset:
		outcomeKind = "reset"
	case skippedStuck || !progress:
		outcomeKind = "stalled"
	}
	c.savePostureCycleCursor(config, run, next, nextWatermark, claims, cycleStart, prevCycleStart, nextShardsDone)
	age := max(int64(0), int64(now.Sub(plan.cycleStart).Seconds()))
	oldestAge := age
	if plan.claimsBefore == 0 && !plan.prevCycleStart.IsZero() {
		// Claim 1 of a new cycle: carried rows date from the prior
		// cycle's start, not from this claim.
		oldestAge = max(oldestAge, int64(now.Sub(plan.prevCycleStart).Seconds()))
	}
	c.logger().Info("posture cycle",
		"account_id", config.AccountID,
		"claims_in_cycle", run.claims,
		"cycle_age_seconds", age,
		"oldest_row_age_seconds", oldestAge,
		"shards_done", cumulativeShardsDone,
		"shards_total", len(plan.shards),
		"next_region", next.region,
		"next_type", next.awsType,
		"outcome", outcomeKind)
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
