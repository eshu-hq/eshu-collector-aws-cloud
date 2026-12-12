// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// coverageFilterCriteria builds the ListCoverage filter: the account and,
// for one posture-cycle shard, one resource type, each a single EQUALS
// value. Nil means no criteria at all.
func coverageFilterCriteria(accountID, awsType string) *inspectortypes.CoverageFilterCriteria {
	var criteria *inspectortypes.CoverageFilterCriteria
	if acct := strings.TrimSpace(accountID); acct != "" {
		criteria = &inspectortypes.CoverageFilterCriteria{
			AccountId: []inspectortypes.CoverageStringFilter{{
				Comparison: inspectortypes.CoverageStringComparisonEquals,
				Value:      aws.String(acct),
			}},
		}
	}
	if awsType = strings.TrimSpace(awsType); awsType != "" {
		if criteria == nil {
			criteria = &inspectortypes.CoverageFilterCriteria{}
		}
		criteria.ResourceType = []inspectortypes.CoverageStringFilter{{
			Comparison: inspectortypes.CoverageStringComparisonEquals,
			Value:      aws.String(awsType),
		}}
	}
	return criteria
}

// coverageSeed is one shard's ListCoverage result before any entry is
// folded: the sorted resource keys strictly after the watermark and the
// covered resources behind them, so the cycle driver can slice first and
// fold only the candidates it took.
type coverageSeed struct {
	denials  []optionalDenial
	keys     []string
	covered  []inspectortypes.CoveredResource
	denied   bool
	complete bool
}

// seedFromCoverageShard reads ListCoverage for one resource type (empty
// for every type) and returns the sorted resource keys strictly after
// watermark; it folds nothing. Every own-account, own-region key it
// names lands in the accumulator's coveredKeys, whatever its slice
// position. Foreign-account entries are filtered and tallied here, so
// they never become candidates that wedge the watermark; cross-region
// entries belong to that region's own shard and are skipped, keeping
// the resolved region of every candidate equal to its shard region. A
// denied call reports denied like seedFromCoverage; a page limit or
// token cycle reports incomplete. Any other error is returned for the
// caller to classify as a cut.
func (a *inspector2PostureAccumulator) seedFromCoverageShard(
	ctx context.Context,
	client *awsinspector2.Client,
	cfg Inspector2FindingsConfig,
	awsType, watermark string,
	tally *foreignAccountTally,
) (coverageSeed, error) {
	var seed coverageSeed
	truncatedBefore := a.coverageTruncated
	var nextToken *string
	seenTokens := make(map[string]struct{})
	seenKeys := make(map[string]struct{})
	seenForeign := make(map[string]struct{})
	if a.coveredKeys == nil {
		a.coveredKeys = make(map[string]struct{})
	}
	regionResource := "region:" + a.region
	maxPages := cfg.effectiveMaxCoveragePages()
	filterCriteria := coverageFilterCriteria(a.identity.AccountID, awsType)

	seed.complete = true
	for pages := 0; ; pages++ {
		if pages >= maxPages {
			a.coverageTruncated = true
			a.coverageTruncReason = "COVERAGE_PAGINATION_TRUNCATED"
			seed.denials = append(seed.denials, newPaginationTruncatedDenial("ListCoverage", regionResource, maxPages))
			break
		}
		out, err := client.ListCoverage(ctx, &awsinspector2.ListCoverageInput{
			FilterCriteria: filterCriteria,
			MaxResults:     aws.Int32(inspector2ListCoveragePageSize),
			NextToken:      nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				a.coverageDenied = true
				seed.denied = true
				seed.complete = false
				seed.denials = append(seed.denials, newPermissionDenial("ListCoverage", regionResource, "inspector2-coverage-unavailable", code))
				return seed, nil
			}
			return seed, fmt.Errorf("inspector2 list coverage: %w", err)
		}
		a.coveragePages++

		for _, covered := range out.CoveredResources {
			id, ok := extractCoveragePostureIdentity(covered, a.region, a.identity)
			if !ok {
				continue
			}
			key := postureIdentityKey(id)
			if findingAccountIsForeign(id.accountID, a.identity.AccountID) {
				if _, done := seenForeign[key]; !done {
					seenForeign[key] = struct{}{}
					tally.skipPosture()
				}
				continue
			}
			if id.region != "" && id.region != a.region {
				continue
			}
			a.coveredKeys[key] = struct{}{}
			if id.resourceType == inspector2ResourceTypeECRImage && id.imageDigest != "" {
				a.coveredKeys[inspector2ResourceTypeECRImage+"\x00"+id.imageDigest] = struct{}{}
			}
			if key <= watermark {
				continue
			}
			if _, dup := seenKeys[key]; !dup {
				seenKeys[key] = struct{}{}
				seed.keys = append(seed.keys, key)
			}
			seed.covered = append(seed.covered, covered)
		}

		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			a.coverageTruncated = true
			a.coverageTruncReason = "COVERAGE_PAGINATION_TOKEN_CYCLE"
			seed.denials = append(seed.denials, newPaginationTokenCycleDenial("ListCoverage", regionResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	sort.Strings(seed.keys)
	if a.coverageTruncated && !truncatedBefore {
		seed.complete = false
	}
	return seed, nil
}

// regionCycle is one region's accumulation across its visited shards.
type regionCycle struct {
	acc, spill *inspector2PostureAccumulator
	retries    atomic.Int64
	denials    []optionalDenial
	cut        *postureCut
	fallback   bool
	// fallbackIncomplete: the fallback fold did not end on its own, so
	// the claim is partial even though a complete fallback fold (the
	// legacy denied-coverage posture) is not.
	fallbackIncomplete bool
	sliceRows          int
	shardRows          int
	leftoverSpill      int
	lastType           string
	started            time.Time
}

// readPostureTailsCycle drives the posture cycle across shards in the
// plan's cycle order, entering a new shard only while row room and the
// claim-wide findings page budget both remain. Shards after the first
// incomplete one stay unvisited, except fallback and stuck shards,
// which are stepped past so healthy shards still read. Only a canceled
// claim is an error, and it still leaves the region's canceled
// posture read line.
func (c Collector) readPostureTailsCycle(ctx context.Context, outcome *Outcome, config Config, tails []postureTail, readers map[string]regionReader) error {
	regions := make([]string, 0, len(tails))
	tailByRegion := make(map[string]postureTail, len(tails))
	for _, tail := range tails {
		regions = append(regions, tail.region)
		tailByRegion[tail.region] = tail
	}
	now := c.now()
	plan := c.planPostureCycle(config, regions, now)
	run := &postureCycleRun{
		plan: plan, claims: plan.claimsInCycle(),
		runs: make([]shardRun, len(plan.shards)), regions: regions,
	}
	outcome.postureCycle = run
	cfg := config.Inspector2Findings
	states := make(map[string]*regionCycle, len(regions))
	stateFor := func(region string) *regionCycle {
		state, ok := states[region]
		if !ok {
			identity := readers[region].identity
			state = &regionCycle{
				acc:     newInspector2PostureAccumulator(region, identity),
				spill:   newInspector2PostureAccumulator(region, identity),
				started: time.Now(),
			}
			states[region] = state
		}
		return state
	}

	room := outcome.postureRowRoom(config.Limits.MaxRecordsPerClaim, len(regions))
	pageBudget := cfg.effectiveMaxFindingPages()
	driverComplete := room > 0 && len(plan.shards) > 0
	halt := false
	if room > 0 {
		for _, index := range plan.order() {
			shard := plan.shards[index]
			if room <= 0 || pageBudget <= 0 {
				// Never enter a new shard on an exhausted budget:
				// seeding it would fold zero-finding coverage rows,
				// and skipping its findings would declare it done.
				driverComplete = false
				break
			}
			tail, hasTail := tailByRegion[shard.region]
			if !hasTail {
				// No posture read was queued for this configured
				// region; never advance past it.
				driverComplete = false
				break
			}
			state := stateFor(shard.region)
			freshBudget := pageBudget >= cfg.effectiveMaxFindingPages()
			visited, shardComplete, err := c.readPostureShard(ctx, config, readers[shard.region], tail.tally, state, shard, index, plan, &room, &pageBudget, &run.runs[index])
			if err != nil {
				read := postureRead{
					coveragePages: state.acc.coveragePages, findingPages: state.acc.findingPages,
					cycleType: state.lastType, cycleSliceRows: state.sliceRows,
					cycleShardRows: state.shardRows, cycleClaims: run.claims,
					cycleAgeSeconds: max(int64(0), int64(now.Sub(plan.cycleStart).Seconds())),
				}
				outcome.recordForeignAccountSkips(ctx, config.AccountID, catalog.ServiceInspector2, shard.region, tail.tally)
				c.logPostureRead(config.AccountID, shard.region, time.Since(state.started), read, int(state.retries.Load()), err)
				return err
			}
			shardRun := &run.runs[index]
			if shardRun.visited && !shardRun.complete && !shardRun.fallback {
				switch {
				case shardRun.denied:
					shardRun.stuck = true
				case shardRun.cut && index == plan.startIndex && plan.claimsBefore > 0:
					// A cut on the shard a resumed cycle already
					// started from: it failed at the head before.
					shardRun.stuck = true
				case freshBudget && !shardRun.cut && !shardRun.streamComplete:
					// A page cap hit with a fresh full budget is a
					// deterministic property of this shard alone.
					shardRun.stuck = true
				}
			}
			switch {
			case shardRun.fallback && shardComplete:
				if state.fallbackIncomplete {
					driverComplete = false
				}
			case shardRun.stuck && !shardRun.fallback:
				driverComplete = false
			case !visited || !shardComplete:
				driverComplete = false
				halt = true
			}
			if halt {
				break
			}
		}
	} else {
		driverComplete = false
	}
	for _, state := range states {
		if state.leftoverSpill > 0 || state.fallbackIncomplete || state.cut != nil {
			driverComplete = false
		}
	}
	for i := range run.runs {
		if run.runs[i].stuck {
			driverComplete = false
		}
	}
	// Any claim past the first slice of its cycle (or resuming mid-shard
	// from a watermark) is partial by construction, whatever this
	// claim's own shards did.
	partial := !driverComplete || run.claims > 1 || plan.claimsBefore > 0 || plan.startWatermark != ""

	for _, region := range regions {
		state := stateFor(region)
		tail := tailByRegion[region]
		read := postureRead{
			denials: state.denials, cut: state.cut,
			coveragePages: state.acc.coveragePages, findingPages: state.acc.findingPages,
			cycleType: state.lastType, cycleSliceRows: state.sliceRows,
			cycleShardRows: state.shardRows, cycleClaims: run.claims,
			cycleAgeSeconds: max(int64(0), int64(now.Sub(plan.cycleStart).Seconds())),
			cycleComplete:   driverComplete,
		}
		if read.cut == nil && partial {
			state.acc.markFindingsTruncated(reasonPostureCycle)
			read.cut = &postureCut{
				stream: postureStreamFindings, stopReason: stopPostureCycle,
				errorClass: awsv1.ErrorClassLoaderError, reason: reasonPostureCycle,
				pagesRead: state.acc.findingPages, pageLimit: cfg.effectiveMaxFindingPages(),
			}
		}
		read.postures = dropForeignAccountPostures(state.acc.observations(now), strings.TrimSpace(readers[region].identity.AccountID), tail.tally)
		outcome.recordForeignAccountSkips(ctx, config.AccountID, catalog.ServiceInspector2, region, tail.tally)
		c.logPostureRead(config.AccountID, region, time.Since(state.started), read, int(state.retries.Load()), nil)
		outcome.recordPostureRead(ctx, config, region, read)
	}
	return nil
}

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
	room, pageBudget *int,
	run *shardRun,
) (visited, complete bool, err error) {
	cfg := config.Inspector2Findings
	ctx = contextWithReadRetryCounter(ctx, &state.retries)
	client := awsinspector2.NewFromConfig(reader.cfg)
	state.lastType = shard.awsType
	if state.fallback {
		*run = shardRun{visited: true, fallback: true, streamComplete: !state.fallbackIncomplete, complete: !state.fallbackIncomplete}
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
		*run = shardRun{visited: true, cut: true}
		return true, false, nil
	}
	watermark := ""
	if index == plan.startIndex {
		watermark = plan.startWatermark
	}
	seed, seedErr := state.acc.seedFromCoverageShard(ctx, client, cfg, shard.awsType, watermark, tally)
	state.denials = append(state.denials, seed.denials...)
	if seedErr != nil {
		cut, canceled := cutPosture(ctx, postureStreamCoverage, seedErr)
		if canceled != nil {
			return false, false, fmt.Errorf("inspector2 posture read in %s: %w", shard.region, canceled)
		}
		cut.pagesRead, cut.pageLimit = state.acc.coveragePages, cfg.effectiveMaxCoveragePages()
		state.acc.markCoverageTruncated(cut.reason)
		state.cut = &cut
		*run = shardRun{visited: true, cut: true, denied: shardCutIsPermanent(cut)}
		return true, false, nil
	}
	if seed.denied {
		state.fallback = true
		*run = shardRun{visited: true, fallback: true}
		// The fallback fold keeps the legacy per-region allowance: it
		// replaces the region's whole posture read, so it must not
		// draw from (or be starved by) the claim-wide shard budget.
		fallbackBudget := cfg.effectiveMaxFindingPages()
		denials, foldComplete, foldErr := inspector2FoldFindingsMode(ctx, client, reader.identity, cfg, state.acc, tally, "", &fallbackBudget)
		state.denials = append(state.denials, denials...)
		state.fallbackIncomplete = !foldComplete || foldErr != nil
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
		}
		if findingsDenied(denials) {
			run.denied = true
		}
		run.streamComplete, run.complete = foldComplete, foldComplete
		state.sliceRows = len(state.acc.entries)
		*room = max(0, *room-len(state.acc.entries))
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
	denied := false
	if take > 0 || *room > 0 {
		if *pageBudget <= 0 {
			streamComplete = false
		} else {
			state.acc.admitKeys, state.acc.spill = candidateSet, state.spill
			denials, foldComplete, foldErr := inspector2FoldFindingsMode(ctx, client, reader.identity, cfg, state.acc, tally, shard.awsType, pageBudget)
			state.acc.admitKeys, state.acc.spill = nil, nil
			state.denials = append(state.denials, denials...)
			denied = findingsDenied(denials)
			if foldErr != nil {
				cut, canceled := cutPosture(ctx, postureStreamFindings, foldErr)
				if canceled != nil {
					return false, false, fmt.Errorf("inspector2 posture read in %s: %w", shard.region, canceled)
				}
				cut.pagesRead, cut.pageLimit = state.acc.findingPages, cfg.effectiveMaxFindingPages()
				state.acc.markFindingsTruncated(cut.reason)
				state.cut = &cut
				*run = shardRun{visited: true, cut: true, candidates: candidates, denied: shardCutIsPermanent(cut)}
				return true, false, nil
			}
			streamComplete = streamComplete && foldComplete
		}
	}
	admitted := state.admitSpill(*room - take)
	*room -= take + admitted
	state.shardRows += take
	state.sliceRows += take + admitted
	complete = streamComplete && take == len(seed.keys)
	*run = shardRun{
		visited: true, candidates: candidates,
		streamComplete: streamComplete, complete: complete, denied: denied,
	}
	return true, complete, nil
}

// admitSpill moves up to room finding-only entries from the spill
// accumulator into the region's rows, in key order, and counts the rest
// as leftover (they keep the claim partial but never block the
// coverage watermark).
func (s *regionCycle) admitSpill(room int) int {
	if len(s.spill.entries) == 0 {
		return 0
	}
	keys := make([]string, 0, len(s.spill.entries))
	for key := range s.spill.entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	admitted := 0
	for _, key := range keys {
		if admitted >= room {
			break
		}
		if _, exists := s.acc.entries[key]; exists {
			continue
		}
		s.acc.entries[key] = s.spill.entries[key]
		admitted++
	}
	s.leftoverSpill += len(keys) - admitted
	s.spill.entries = make(map[string]*inspector2PostureEntry)
	return admitted
}
