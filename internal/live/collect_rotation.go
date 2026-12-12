// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Claim-budget fairness (#95): services run in one fixed order, so when the
// reads before them spend the whole claim budget the same late pairs are
// skipped as ClaimBudgetExhausted on every claim and their facts stay stale
// until core's bounded carry-forward expires. The read order therefore
// rotates. The strongest signal is a resume cursor: each claim records the
// first pair it never read for budget, and the next claim for the same
// scope starts there, so the pairs skipped on one claim are read first on
// the next. One collector process serves one claim, so the cursor lives in
// a satellite-local state directory (the snapshot directory the command
// boundary already keeps), keyed by scope, account, and allowlists. The
// cursor also records the work identity and the start pair of the claim
// that wrote it: a host retry of the same work item reuses that start
// instead of advancing past pairs whose result was never committed. A
// claim that reads nothing after the deadline cuts a region open or a
// read is the exception: it writes no work identity ("-"), so its
// retry advances past the pair that spent the whole budget instead of
// retrying it on every attempt — or, when the cut was the open of
// the region the claim started in, at the first pair of another
// region, because none of its pairs could be read. Where no cursor
// survives (first claim, ephemeral state), the start offset is
// derived deterministically from the per-claim seed the command boundary
// copies from the SDK claim (generation, source run, work item, attempt),
// which still varies the start claim to claim for the same scope. That
// seed fallback is only probabilistic anti-starvation: unlike a surviving
// cursor it can pick starts that skip the same pair on back-to-back
// claims. Deterministic no-consecutive-skip therefore needs the state
// directory to persist across consecutive claims of a scope (shared when
// more than one replica serves it). Rotation changes only the read order:
// the pair set, the per-region throttle retry, and every warning identity
// are unchanged, and an empty rotation config (direct library use,
// fixtures) keeps the canonical order.

// ClaimRotationConfig carries the claim-budget start-order rotation inputs
// the command boundary derives from one SDK claim. The zero value disables
// rotation: pairs read in canonical region-major, allowlist order.
type ClaimRotationConfig struct {
	// Scope keys the rotation to one activation (claim scope and collector
	// instance), so two scopes sharing an account rotate independently.
	// Empty falls back to the account and source URI.
	Scope string
	// Seed is the opaque per-claim identity (generation, source run, work
	// item, attempt). It is hashed, never logged, and only used when no
	// resume cursor is available for the scope.
	Seed string
	// WorkKey is the opaque identity of the work item itself (generation
	// and work item, without the attempt). It is hashed into the cursor
	// so a retry of the same work item is told apart from the next work
	// item. Empty falls back to the Seed.
	WorkKey string
	// StateDir is the satellite-local directory holding one resume cursor
	// file per scope. Empty disables the persisted cursor; seed rotation
	// still applies.
	StateDir string
}

// Rotation sources, recorded as the rotation_source log field.
const (
	rotationSourceCanonical = "canonical"
	rotationSourceClaimSeed = "claim_seed"
	rotationSourceCursor    = "resume_cursor"
)

// serviceRegionPair is one unit of collection work: one service in one
// region. The canonical pair list is region-major in allowlist order, with
// account-global services only in the first configured region.
type serviceRegionPair struct {
	service string
	region  string
}

// rotationPlan is one claim's resolved read order.
type rotationPlan struct {
	// order is the canonical pair list rotated to start at offset.
	order []serviceRegionPair
	// pairs is the canonical (unrotated) pair list.
	pairs  []serviceRegionPair
	offset int
	source string
	// workHash identifies this claim's work item in the cursor it writes,
	// empty when the claim carries no work identity or seed.
	workHash string
}

// rotationCursor is the parsed resume cursor: the work item that wrote it,
// the pair that claim started at, and the pair the next work item starts
// at. A legacy two-field cursor fills only next.
type rotationCursor struct {
	workHash string
	start    serviceRegionPair
	next     serviceRegionPair
	hasStart bool
}

// rotationWorkHash hashes the claim's work identity for the cursor file.
// The WorkKey wins; the Seed stands in when no WorkKey was wired, so older
// callers keep same-attempt idempotence. No identity hashes to empty.
func rotationWorkHash(rotation ClaimRotationConfig) string {
	key := strings.TrimSpace(rotation.WorkKey)
	if key == "" {
		key = strings.TrimSpace(rotation.Seed)
	}
	if key == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// canonicalPairs builds the fixed pair list a claim must cover.
func canonicalPairs(config Config) []serviceRegionPair {
	var pairs []serviceRegionPair
	for i, region := range config.Regions {
		for _, service := range config.Services {
			if i > 0 && globalServices[service] {
				continue
			}
			pairs = append(pairs, serviceRegionPair{service: service, region: region})
		}
	}
	return pairs
}

// planRotation resolves the claim's start offset: the persisted resume
// cursor for the scope when one names a pair in this claim, else the
// claim-seed hash, else the canonical start. A cursor written by this same
// work item means the previous attempt's result was never committed (the
// cursor is saved during collection, before the host commits), so the
// retry reuses that attempt's start pair instead of advancing to its next
// pair and skipping pairs no committed claim ever read.
func (c Collector) planRotation(config Config) rotationPlan {
	pairs := canonicalPairs(config)
	plan := rotationPlan{pairs: pairs, order: pairs, source: rotationSourceCanonical}
	if len(pairs) <= 1 {
		return plan
	}
	rotation := config.ClaimRotation
	plan.workHash = rotationWorkHash(rotation)
	if cursor, ok := c.loadRotationCursor(config); ok {
		want := cursor.next
		if cursor.hasStart && plan.workHash != "" && cursor.workHash == plan.workHash {
			want = cursor.start
		}
		if index := pairIndex(pairs, want); index >= 0 {
			plan.offset, plan.source = index, rotationSourceCursor
		}
	}
	if plan.source == rotationSourceCanonical && strings.TrimSpace(rotation.Seed) != "" {
		plan.offset = seedRotationOffset(rotationScopeKey(config), rotation.Seed, len(pairs))
		plan.source = rotationSourceClaimSeed
	}
	if plan.offset > 0 {
		plan.order = append(append([]serviceRegionPair{}, pairs[plan.offset:]...), pairs[:plan.offset]...)
	}
	return plan
}

// pairIndex locates one pair in the canonical list, or -1. A cursor naming
// a pair the allowlists no longer contain resolves to -1 so the seed (or
// canonical) start applies instead of a stale offset.
func pairIndex(pairs []serviceRegionPair, want serviceRegionPair) int {
	for i, pair := range pairs {
		if pair == want {
			return i
		}
	}
	return -1
}

// seedRotationOffset hashes the scope key and per-claim seed to a start
// offset. The same scope and seed always give the same offset, so a host
// retry of the identical claim attempt re-reads in the same order.
func seedRotationOffset(scopeKey, seed string, pairs int) int {
	if pairs <= 1 {
		return 0
	}
	sum := sha256.Sum256([]byte(scopeKey + "\x00" + strings.TrimSpace(seed)))
	return int(binary.BigEndian.Uint64(sum[:8]) % uint64(pairs)) // #nosec G115 -- the modulo bounds the result below pairs
}

// rotationScopeKey identifies one activation for rotation: the configured
// scope when present, else the account and source URI.
func rotationScopeKey(config Config) string {
	scope := strings.TrimSpace(config.ClaimRotation.Scope)
	if scope == "" {
		scope = config.SourceURI
	}
	return scope + "\x00" + config.AccountID
}

// rotationCursorPath names the scope's cursor file. The allowlists are in
// the key, so an activation change starts a fresh cursor instead of
// resuming into a different pair list.
func rotationCursorPath(config Config) (string, bool) {
	dir := strings.TrimSpace(config.ClaimRotation.StateDir)
	if dir == "" {
		return "", false
	}
	key := strings.Join([]string{
		rotationScopeKey(config),
		strings.Join(config.Regions, ","),
		strings.Join(config.Services, ","),
	}, "\x00")
	sum := sha256.Sum256([]byte(key))
	return filepath.Join(dir, "claim-rotation-"+hex.EncodeToString(sum[:])+".cursor"), true
}

// loadRotationCursor reads the scope's resume cursor. The current format
// is one line of five fields: the writing work item's hash ("-" for none),
// its start pair, and the next pair. A legacy two-field cursor (next pair
// only) still loads. A missing or malformed cursor is not an error; the
// caller falls back to the seed start, and a malformed file is logged so
// an operator can see the fairness signal degrade.
func (c Collector) loadRotationCursor(config Config) (rotationCursor, bool) {
	path, ok := rotationCursorPath(config)
	if !ok {
		return rotationCursor{}, false
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the state dir joined with a hash of config the operator supplied
	if err != nil {
		if !os.IsNotExist(err) {
			c.logger().Warn("claim rotation cursor unreadable; seed start applies",
				"account_id", config.AccountID)
		}
		return rotationCursor{}, false
	}
	fields := strings.Fields(string(raw))
	switch len(fields) {
	case 2:
		return rotationCursor{next: serviceRegionPair{service: fields[0], region: fields[1]}}, true
	case 5:
		cursor := rotationCursor{
			start:    serviceRegionPair{service: fields[1], region: fields[2]},
			next:     serviceRegionPair{service: fields[3], region: fields[4]},
			hasStart: true,
		}
		if fields[0] != "-" {
			cursor.workHash = fields[0]
		}
		return cursor, true
	default:
		c.logger().Warn("claim rotation cursor malformed; seed start applies",
			"account_id", config.AccountID)
		return rotationCursor{}, false
	}
}

// saveRotationCursor records where the next claim for this scope starts:
// this claim's work identity and start pair (so a same-work retry reuses
// the start), plus the first pair this claim never read for budget, or the
// canonical first pair when everything was read. When advancePastStart is
// set (the claim reads nothing after the deadline cuts a region open
// or a read and is about to fail as such) it writes no
// work identity and never re-selects the start pair as next, so a retry
// of the same work item advances to the pair after the one that spent the
// whole budget instead of failing on it again. When cutRegionOpen is
// also set the start region's open was the cut, so every pair in that
// region is unreadable and next advances to the first pair of another
// region (the pair after the start when all pairs share one region)
// instead of losing one claim per service in the hung region. The
// write is atomic (temp file plus rename) so a crashed claim never
// leaves a torn cursor.
// Persistence is best-effort fairness state, never evidence: a failure is
// logged and the claim still succeeds, with seed rotation covering the
// next claim. A failed write also removes the previous cursor, so a stale
// cursor cannot pin every later claim to the same start (a full disk
// heals this way once it frees space; a read-only directory defeats the
// removal too and keeps the stale cursor). Single-pair scopes never write
// one: there is no order to rotate.
func (c Collector) saveRotationCursor(config Config, plan rotationPlan, firstSkipped serviceRegionPair, skipped bool, advancePastStart bool, cutRegionOpen bool) {
	path, ok := rotationCursorPath(config)
	if !ok || len(plan.pairs) <= 1 || len(plan.order) == 0 {
		return
	}
	next := plan.pairs[0]
	if skipped {
		next = firstSkipped
	}
	start := plan.order[0]
	work := plan.workHash
	if advancePastStart {
		// No work identity: a same-work retry must take next, not the
		// pinned start. And next must not be the start pair itself (the
		// pair just cut at order[0], or the canonical reset when that
		// pair is first): advance one pair past it. When the cut was
		// the start region's open, no pair in that region can be read,
		// so advance to the first pair of another region instead (the
		// order[1] fallback stands when every pair shares one region).
		work = ""
		if cutRegionOpen {
			next = plan.order[1]
			for _, pair := range plan.order[1:] {
				if pair.region != start.region {
					next = pair
					break
				}
			}
		} else if !skipped || next == start {
			next = plan.order[1]
		}
	}
	if work == "" {
		work = "-"
	}
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, 0o700)
	var temp *os.File
	if err == nil {
		temp, err = os.CreateTemp(dir, ".claim-rotation-*")
	}
	if err == nil {
		_, err = fmt.Fprintf(temp, "%s %s %s %s %s\n", work, start.service, start.region, next.service, next.region)
		if closeErr := temp.Close(); err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(temp.Name(), path)
		}
		if err != nil {
			if removeErr := os.Remove(temp.Name()); removeErr != nil && !os.IsNotExist(removeErr) {
				err = removeErr
			}
		}
	}
	if err != nil {
		// Drop the stale cursor so it cannot pin the scope; best-effort,
		// like the write itself.
		if removeErr := os.Remove(path); removeErr != nil && !os.IsNotExist(removeErr) {
			c.logger().Warn("claim rotation stale cursor not removed", "account_id", config.AccountID)
		}
		c.logger().Warn("claim rotation cursor not persisted", "account_id", config.AccountID,
			"next_service", next.service, "next_region", next.region)
	}
}

// logRotation leaves one structured line naming the claim's rotated start,
// so an operator can see which pair got the budget first and why.
func (c Collector) logRotation(config Config, plan rotationPlan) {
	if plan.offset == 0 || len(plan.order) == 0 {
		return
	}
	start := plan.order[0]
	c.logger().Info("claim service order rotated",
		"account_id", config.AccountID,
		"rotation_offset", plan.offset,
		"rotation_pairs", len(plan.pairs),
		"rotation_source", plan.source,
		"start_service", start.service,
		"start_region", start.region)
}

// collectRotatedPairs reads every pair in the plan's order. Contiguous
// same-region runs keep the historical shape: the region opens once and
// its pairs read; its throttled pairs retry at the end of the region's
// LAST run, so a wrapped multi-region order (one region in two runs) does
// not retry an early partial run with no cool-down in between. With no
// rotation the runs are exactly the canonical regions. It reports the
// region readers (the posture tail reuses them), whether any pair failed
// ordinarily, and the first pair never read because the claim budget was
// spent — including a pair whose own read the deadline cut off mid-flight.
// cutInFlight reports whether the claim deadline cut a region open or
// a pair mid-read, in the initial pass or the throttle retry, so the
// caller can tell a first pair that spent the whole budget apart from
// pairs that failed fast (or a context expired before any loader ran).
// cutRegionOpen reports the narrower case that the cut was the start
// region's open, so no pair in that region could be read at all.
func (c Collector) collectRotatedPairs(
	ctx context.Context,
	outcome *Outcome,
	config Config,
	registry map[string]Loader,
	plan rotationPlan,
) (readers map[string]regionReader, ordinaryFailure bool, firstSkipped serviceRegionPair, skipped bool, cutInFlight bool, cutRegionOpen bool, err error) {
	readers = make(map[string]regionReader, len(config.Regions))
	// inFlight names the first service whose region open or read the
	// claim deadline cut off, so later skip lines say where it died.
	inFlight := ""
	order := plan.order
	// deferredByRegion holds throttled pairs until their region's last run.
	deferredByRegion := make(map[string][]deferredService)
	for start := 0; start < len(order); {
		region := order[start].region
		end := start
		for end < len(order) && order[end].region == region {
			end++
		}
		reader, found := readers[region]
		if !found {
			if ctx.Err() == nil {
				var openErr error
				if reader, openErr = c.openRegion(ctx, config, region); openErr != nil && ctx.Err() == nil {
					return readers, ordinaryFailure, firstSkipped, skipped, inFlight != "", cutRegionOpen, openErr
				}
				if ctx.Err() != nil {
					inFlight = order[start].service // deadline cut the region open
					if start == 0 {
						cutRegionOpen = true // the start region's open, so none of its pairs can be read
					}
				}
			}
			readers[region] = reader
		}
		for _, pair := range order[start:end] {
			load, ok := registry[pair.service]
			if !ok {
				return readers, ordinaryFailure, firstSkipped, skipped, inFlight != "", cutRegionOpen, fmt.Errorf("live service %q has no loader", pair.service)
			}
			if ctx.Err() != nil {
				c.logger().Warn("claim budget exhausted; service not read", "account_id", config.AccountID, "service", pair.service, "region", region, "service_in_flight", inFlight)
				outcome.recordBudgetExhausted(config.AccountID, pair.service, region)
				ordinaryFailure = true
				if !skipped {
					firstSkipped, skipped = pair, true
				}
				continue
			}
			listed, tally, deadlineHit, readErr := c.readService(ctx, config.AccountID, reader, pair.service, region, readRoundInitial, load)
			if deadlineHit && inFlight == "" {
				inFlight = pair.service
			}
			if readErr != nil && isThrottledFailure(readErr) {
				deferredByRegion[region] = append(deferredByRegion[region], deferredService{service: pair.service, load: load, err: readErr, tally: tally})
				continue
			}
			if outcome.recordServiceResult(ctx, config.AccountID, pair.service, region, listed, tally, readErr) {
				ordinaryFailure = true
				// A read the deadline cut off mid-flight never produced
				// facts, so it is a resume candidate like a never-started
				// pair. Except at order[0]: recording an oversized first
				// pair would restart every claim on it, while skipping it
				// lets the never-started order[1] become the cursor.
				if deadlineHit && !skipped && pair != order[0] {
					firstSkipped, skipped = pair, true
				}
			}
		}
		if !regionAppearsAfter(order, end, region) {
			retryFailed, retryInFlight := c.retryThrottled(ctx, outcome, config.AccountID, region, reader, deferredByRegion[region])
			delete(deferredByRegion, region)
			if retryFailed {
				ordinaryFailure = true
			}
			if inFlight == "" {
				inFlight = retryInFlight
			}
		}
		start = end
	}
	return readers, ordinaryFailure, firstSkipped, skipped, inFlight != "", cutRegionOpen, nil
}

// regionAppearsAfter reports whether the region has another run later in
// the rotated order (the wrap-around split), so its throttle retries wait
// for that last run.
func regionAppearsAfter(order []serviceRegionPair, from int, region string) bool {
	for _, pair := range order[from:] {
		if pair.region == region {
			return true
		}
	}
	return false
}
