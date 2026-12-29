// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"slices"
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
			seed.complete = false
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
			seed.complete = false
			seed.denials = append(seed.denials, newPaginationTokenCycleDenial("ListCoverage", regionResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	sort.Strings(seed.keys)
	return seed, nil
}

// regionCycle is one region's accumulation across its visited shards.
type regionCycle struct {
	acc, spill     *inspector2PostureAccumulator
	retries        atomic.Int64
	denials        []optionalDenial
	chargedDenials int
	cut            *postureCut
	fallback       bool
	fallbackKeys   []string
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
	cfg.DelegatedAdmin = resolveDelegated(cfg.DelegatedAdmin, config.DelegatedAdminFindings)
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
	initialRoom := room
	pageBudget := cfg.effectiveMaxFindingPages()
	driverComplete := room > 0 && len(plan.shards) > 0 && !plan.cycleSkippedBefore
	halt := false
	// visitedRegions are the tail regions already read this claim, in
	// order, so a cancellation in a later region still flushes them.
	var visitedRegions []string
	markVisited := func(region string) {
		if !slices.Contains(visitedRegions, region) {
			visitedRegions = append(visitedRegions, region)
		}
	}
	flushRegion := func(region string, state *regionCycle, err error) {
		read := postureRead{
			denials: dedupeDenials(state.denials), cut: state.cut,
			coveragePages: state.acc.coveragePages, findingPages: state.acc.findingPages,
			cycleType: state.lastType, cycleSliceRows: state.sliceRows,
			cycleShardRows: state.shardRows, cycleClaims: run.claims,
			cycleAgeSeconds: max(int64(0), int64(now.Sub(plan.cycleStart).Seconds())),
		}
		outcome.recordForeignAccountSkips(ctx, config.AccountID, catalog.ServiceInspector2, region, tailByRegion[region].tally)
		c.logPostureRead(ctx, config.AccountID, region, time.Since(state.started), read, int(state.retries.Load()), err)
	}
	if room > 0 {
		skippedRegions := make(map[string]bool)
		for _, index := range plan.order() {
			shard := plan.shards[index]
			tail, hasTail := tailByRegion[shard.region]
			if !hasTail {
				if outcome.postureRegionDisabled(shard.region) {
					// Cleanly disabled: done, never wedging.
					run.runs[index] = shardRun{
						visited: true, disabled: true, streamComplete: true,
						complete: true, candidatesExhausted: true,
					}
					continue
				}
				if ctx.Err() != nil {
					run.runs[index] = shardRun{visited: true, cut: true, ctxExpired: true, preserveStall: true}
					driverComplete = false
					break
				}
				headWatermark, headSpill := "", ""
				if index == plan.startIndex {
					headWatermark, headSpill = plan.startWatermark, plan.startSpillWatermark
				}
				if skippedRegions[shard.region] || plan.stall.matches(shard, headWatermark, headSpill) {
					// Second consecutive failure at this head: step past
					// the failed region's shards without marking done, so
					// healthy regions still advance.
					skippedRegions[shard.region] = true
					run.runs[index] = shardRun{visited: true, skipped: true}
					driverComplete = false
					continue
				}
				// First transient failure: halt and preserve watermark.
				run.runs[index] = shardRun{visited: true, cut: true}
				driverComplete = false
				break
			}
			if state, ok := states[shard.region]; ok && state.fallback {
				// Already-fallback shards need no room or page
				// budget; step past them in this same claim even
				// when the fallback fold filled the room.
				state.lastType = shard.awsType
				run.runs[index] = shardRun{
					visited: true, fallback: true, candidates: state.fallbackKeys,
					streamComplete: !state.fallbackIncomplete, complete: !state.fallbackIncomplete,
				}
				if state.fallbackIncomplete {
					driverComplete = false
				}
				continue
			}
			if room <= 0 || pageBudget <= 0 {
				// Never enter a new shard on an exhausted budget:
				// seeding it would fold zero-finding coverage rows,
				// and skipping its findings would declare it done.
				driverComplete = false
				break
			}
			state := stateFor(shard.region)
			freshBudget := pageBudget >= cfg.effectiveMaxFindingPages()
			freshRoom := room >= initialRoom
			isStartShard := index == plan.startIndex
			visited, shardComplete, err := c.readPostureShard(ctx, config, readers[shard.region], tail.tally, state, shard, index, plan, freshRoom, &room, &pageBudget, &run.runs[index])
			if err != nil {
				// Flush every region already visited, then the
				// canceled one, before the claim fails.
				for _, region := range visitedRegions {
					if region != shard.region {
						flushRegion(region, states[region], nil)
					}
				}
				flushRegion(shard.region, state, err)
				return err
			}
			if visited {
				markVisited(shard.region)
			}
			shardRun := &run.runs[index]
			if shardRun.ctxExpired && !isStartShard {
				shardRun.preserveStall = true
			}
			progress := len(shardRun.candidates)+len(shardRun.spillCandidates) > 0
			headWatermark, headSpill := "", ""
			if index == plan.startIndex {
				headWatermark, headSpill = plan.startWatermark, plan.startSpillWatermark
			}
			if !shardRun.cut && !shardRun.fallback && !shardRun.denied && !shardRun.findingsComplete && !freshBudget {
				shardRun.budgetStarved = true
			}
			if !shardRun.preserveStall && shardRun.visited && !shardRun.complete && (!shardRun.fallback || shardRun.ctxExpired) {
				switch {
				case ctx.Err() == nil && shardRun.cut && shardRun.denied:
					// A permanent read error does no better on a
					// later claim of this cycle.
					shardRun.stuck = true
				case shardRun.cut && plan.stall.matches(shard, headWatermark, headSpill):
					// The second consecutive zero-progress cut at
					// this exact head (including a live-entered start
					// shard that outlasted the claim deadline): step
					// past for this cycle. A first cut never steps past.
					shardRun.stuck = true
				case ctx.Err() == nil && !shardRun.cut && !progress && !shardRun.streamComplete && !shardRun.budgetStarved:
					// Denied, coverage-capped, or fresh-budget
					// findings-capped with zero forward progress:
					// no later claim of this cycle can advance it.
					// With progress it advances instead (the finish
					// step moves the watermark over its rows).
					shardRun.stuck = true
				}
			}
			switch {
			case shardRun.fallback:
				// Complete, incomplete, and cut fallback folds all
				// step past the region's shards for this cycle, so
				// a denied-coverage fold error never wedges the
				// healthy regions behind it.
				if !shardComplete || state.fallbackIncomplete || shardRun.cut {
					driverComplete = false
				}
			case shardRun.stuck:
				driverComplete = false
			case shardRun.budgetStarved:
				driverComplete = false
				halt = true
			case shardRun.cut || !visited:
				driverComplete = false
				halt = true
			case !shardComplete && !shardRun.streamComplete && progress && shardRun.candidatesExhausted && shardRun.spillLeftover == 0:
				// Denied or capped (not shared-budget starved),
				// and every resource was taken: step past for
				// this cycle (stalled), read on.
				driverComplete = false
			case !shardComplete:
				driverComplete = false
				halt = true
			}
			if ctx.Err() != nil {
				// Never run another shard on an expired context.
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
	run.ctxExpired = ctx.Err() != nil
	for _, state := range states {
		if state.leftoverSpill > 0 || state.fallbackIncomplete || state.cut != nil {
			driverComplete = false
		}
	}
	for i := range run.runs {
		if run.runs[i].stuck || run.runs[i].skipped {
			driverComplete = false
		}
	}
	// Any claim past the first slice of its cycle (or resuming mid-shard
	// from a watermark) is partial by construction, whatever this
	// claim's own shards did.
	partial := !driverComplete || run.claims > 1 || plan.claimsBefore > 0 || plan.startWatermark != "" || plan.startSpillWatermark != ""

	for _, region := range regions {
		state := stateFor(region)
		tail := tailByRegion[region]
		read := postureRead{
			denials: dedupeDenials(state.denials), cut: state.cut,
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
		c.logPostureRead(ctx, config.AccountID, region, time.Since(state.started), read, int(state.retries.Load()), nil)
		outcome.recordPostureRead(ctx, config, region, read)
	}
	return nil
}
