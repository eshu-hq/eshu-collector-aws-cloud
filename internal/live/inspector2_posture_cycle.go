// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"slices"
	"sort"
	"strings"
	"time"

	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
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

func (s postureStall) matches(shard postureShard, watermark, spillWatermark string) bool {
	return s.count > 0 && s.shard == shard && s.watermark == watermark && s.spillWatermark == spillWatermark
}

func (s postureStall) preserve(shard postureShard, watermark, spillWatermark string) postureStall {
	if s.matches(shard, watermark, spillWatermark) {
		return s
	}
	return postureStall{}
}

func advanceWatermarkKeys(keys []string, prior string, done func(string) bool) (watermark string, moved, stopped bool) {
	watermark = prior
	for _, key := range keys {
		if !done(key) {
			return watermark, moved, true
		}
		watermark, moved = key, true
	}
	return watermark, moved, false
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
	startSpillWatermark string
	startCycleStartUnix int64
	startClaims         int
	startShardsDone     int
	startStall          postureStall
	startCycleSkipped   bool
	next                postureShard
	nextWatermark       string
	nextSpillWatermark  string
	nextCycleStartUnix  int64
	nextClaims          int
	nextShardsDone      int
	nextStall           postureStall
	nextCycleSkipped    bool
	origin              postureShard
	prevCycleStartUnix  int64
}

// postureCyclePlan is one claim's resolved cycle start.
type postureCyclePlan struct {
	shards              []postureShard
	startIndex          int
	startWatermark      string
	startSpillWatermark string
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
	// stall is the prior claim's zero-progress cut at this head, when
	// it recorded one; cycleSkippedBefore is whether an earlier claim
	// of this cycle already skipped a shard.
	stall              postureStall
	cycleSkippedBefore bool
}

// shardRun is what one shard's visit this claim produced.
type shardRun struct {
	candidates []string
	// spillCandidates are the finding-only keys admitted after the
	// covered candidates; spillLeftover counts those still waiting.
	spillCandidates []string
	spillLeftover   int
	// candidatesExhausted: every covered key after the watermark was
	// taken, whether or not its findings stream completed.
	candidatesExhausted bool
	// visited: the shard's coverage was read (or its region fell back).
	visited bool
	// findingsComplete: the findings fold ended on its own (or was not
	// needed); budgetStarved: findings truncated only because an
	// earlier shard spent part of the shared page budget.
	findingsComplete bool
	budgetStarved    bool
	// streamComplete: coverage and findings both ended on their own.
	streamComplete bool
	// complete: streamComplete and every key after the watermark taken.
	complete bool
	cut      bool
	// ctxExpired: the shard cut on an expired claim context;
	// preserveStall keeps prior stall unchanged (pre-expired or mid-walk).
	ctxExpired    bool
	preserveStall bool
	fallback      bool
	// disabled: Inspector v2 is cleanly disabled in the shard region,
	// so it counts done; skipped: the bounded read produced no tail
	// for another reason, so it never counts done.
	disabled bool
	skipped  bool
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
	plan       postureCyclePlan
	claims     int
	runs       []shardRun
	regions    []string
	ctxExpired bool
}

// planPostureCycle resolves the claim's start shard and watermark: the
// persisted cursor's next state (its start state for a same-work
// retry), else the seed-hashed shard, else the canonical start. The
// shard list spans the configured regions, not the transient tails
// subset, so a region with no tail this claim never switches cursor
// files; a cleanly disabled region steps past as done, while a failed
// region preserves its shard and watermark on its first failure and
// steps past as skipped after two consecutive failures at that head.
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
		plan.startSpillWatermark = cursor.nextSpillWatermark
		plan.stall = cursor.nextStall
		plan.cycleSkippedBefore = cursor.nextCycleSkipped
		if plan.workHash != "" && cursor.workHash == plan.workHash {
			want, watermark = cursor.start, cursor.startWatermark
			claims, cycleStart = cursor.startClaims, cursor.startCycleStartUnix
			shardsDone = cursor.startShardsDone
			plan.startSpillWatermark = cursor.startSpillWatermark
			plan.stall = cursor.startStall
			plan.cycleSkippedBefore = cursor.startCycleSkipped
			plan.sameWork = true
		}
		if index := postureShardIndex(plan.shards, want); index >= 0 {
			if cursor.prevCycleStartUnix > 0 {
				plan.prevCycleStart = time.Unix(cursor.prevCycleStartUnix, 0).UTC()
			}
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
		plan.startSpillWatermark, plan.stall, plan.cycleSkippedBefore = "", postureStall{}, false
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
	nextSpillWatermark := plan.startSpillWatermark
	var nextStall postureStall
	progress := false
	shardsDone := 0
	skippedStuck := plan.cycleSkippedBefore
	complete := true
	stepPast := func(index int) {
		progress = true
		next = plan.shards[(index+1)%len(plan.shards)]
		nextWatermark, nextSpillWatermark = "", ""
	}
	stuckFallbackRegion := ""
	for _, index := range plan.order() {
		shard := plan.shards[index]
		shardRun := run.runs[index]
		if shardRun.disabled {
			shardsDone++
			stepPast(index)
			continue
		}
		if shardRun.skipped || (stuckFallbackRegion != "" && shard.region == stuckFallbackRegion) {
			skippedStuck = true
			stepPast(index)
			continue
		}
		prior, priorSpill := "", ""
		if index == plan.startIndex {
			prior, priorSpill = plan.startWatermark, plan.startSpillWatermark
		}
		shardDone := func(key string) bool { return done(shard, key) }
		if shardRun.visited && shardRun.fallback && !shardRun.ctxExpired {
			// Incomplete, cut, or record-budget-dropped fallback folds
			// count as skipped, never done, and never wedge healthy regions.
			dropped := slices.ContainsFunc(shardRun.candidates, func(key string) bool { return !shardDone(key) })
			if shardRun.cut || !shardRun.complete || dropped {
				skippedStuck = true
			} else {
				shardsDone++
			}
			stepPast(index)
			continue
		}
		if shardRun.visited && shardRun.stuck {
			skippedStuck = true
			if shardRun.fallback {
				stuckFallbackRegion = shard.region
			}
			stepPast(index)
			continue
		}
		if !shardRun.visited {
			next, nextWatermark, nextSpillWatermark, complete = shard, prior, priorSpill, false
			if run.ctxExpired {
				nextStall = plan.stall.preserve(shard, prior, priorSpill)
			}
			break
		}
		if shardRun.cut {
			// A cut never advances; pre-expired or mid-walk deadline
			// preserves stall unchanged, else record stall for next claim.
			next, nextWatermark, nextSpillWatermark, complete = shard, prior, priorSpill, false
			if shardRun.preserveStall {
				nextStall = plan.stall.preserve(shard, prior, priorSpill)
			} else {
				nextStall = postureStall{shard: shard, watermark: prior, spillWatermark: priorSpill, count: 1}
				if plan.stall.matches(shard, prior, priorSpill) {
					nextStall.count = plan.stall.count + 1
				}
			}
			break
		}
		if shardRun.budgetStarved {
			next, nextWatermark, nextSpillWatermark, complete = shard, prior, priorSpill, false
			break
		}
		watermark, moved, stopped := advanceWatermarkKeys(shardRun.candidates, prior, shardDone)
		progress = progress || moved
		spillWatermark := priorSpill
		if !stopped {
			spillWatermark, moved, stopped = advanceWatermarkKeys(shardRun.spillCandidates, priorSpill, shardDone)
			progress = progress || moved
		}
		if stopped {
			if !progress {
				switch {
				case run.ctxExpired:
					nextStall = plan.stall.preserve(shard, watermark, spillWatermark)
				case plan.stall.matches(shard, watermark, spillWatermark):
					skippedStuck = true
					stepPast(index)
					continue
				default:
					nextStall = postureStall{shard: shard, watermark: watermark, spillWatermark: spillWatermark, count: 1}
				}
			}
			next, nextWatermark, nextSpillWatermark, complete = shard, watermark, spillWatermark, false
			break
		}
		if !shardRun.candidatesExhausted || shardRun.spillLeftover > 0 {
			next, nextWatermark, nextSpillWatermark, complete = shard, watermark, spillWatermark, false
			break
		}
		if !shardRun.streamComplete {
			if run.ctxExpired && !progress {
				nextStall = plan.stall.preserve(shard, watermark, spillWatermark)
				next, nextWatermark, nextSpillWatermark, complete = shard, watermark, spillWatermark, false
				break
			}
			skippedStuck = true
			stepPast(index)
			continue
		}
		shardsDone++
		stepPast(index)
	}
	now := c.now()
	claims, cycleStart := run.claims, plan.cycleStart
	prevCycleStart := plan.prevCycleStart
	cumulativeShardsDone := plan.shardsDoneBefore + shardsDone
	nextShardsDone := cumulativeShardsDone
	outcomeKind := "advanced"
	nextCycleSkipped := skippedStuck && !complete
	switch {
	case complete && skippedStuck:
		outcomeKind = "stalled"
		next, nextWatermark, nextSpillWatermark = plan.shards[0], "", ""
		claims, cycleStart, nextShardsDone = 0, now, 0
		// A stalled reset never refreshed its stuck rows, so the
		// oldest carried rows still date from the earlier start.
		if plan.prevCycleStart.IsZero() {
			prevCycleStart = plan.cycleStart
		}
	case complete:
		outcomeKind = "complete"
		next, nextWatermark, nextSpillWatermark = plan.shards[0], "", ""
		claims, cycleStart, nextShardsDone = 0, now, 0
		prevCycleStart = plan.cycleStart
	case plan.cursorReset:
		outcomeKind = "reset"
	case skippedStuck || !progress:
		outcomeKind = "stalled"
	}
	if complete {
		nextStall = postureStall{}
	}
	c.savePostureCycleCursor(config, run, next, nextWatermark, nextSpillWatermark, claims, cycleStart, prevCycleStart, nextShardsDone, nextStall, nextCycleSkipped)
	age := max(int64(0), int64(now.Sub(plan.cycleStart).Seconds()))
	oldestAge := age
	if !plan.prevCycleStart.IsZero() && (!complete || skippedStuck || plan.claimsBefore == 0) {
		// Rows this cycle has not refreshed (or, on its first claim,
		// any rows at all) date from the prior cycle's start.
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
