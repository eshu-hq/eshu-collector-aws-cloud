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
// boundary already keeps), keyed by scope, account, and allowlists. Where
// no cursor survives (first claim, ephemeral state), the start offset is
// derived deterministically from the per-claim seed the command boundary
// copies from the SDK claim (generation, source run, work item, attempt),
// which still varies the start claim to claim for the same scope. Rotation
// changes only the read order: the pair set, the per-region throttle retry,
// and every warning identity are unchanged, and an empty rotation config
// (direct library use, fixtures) keeps the canonical order.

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
// claim-seed hash, else the canonical start.
func (c Collector) planRotation(config Config) rotationPlan {
	pairs := canonicalPairs(config)
	plan := rotationPlan{pairs: pairs, order: pairs, source: rotationSourceCanonical}
	if len(pairs) <= 1 {
		return plan
	}
	rotation := config.ClaimRotation
	if cursor, ok := c.loadRotationCursor(config); ok {
		if index := pairIndex(pairs, cursor); index >= 0 {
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

// loadRotationCursor reads the scope's resume cursor: the first pair the
// previous claim never read for budget. A missing or malformed cursor is
// not an error; the caller falls back to the seed start, and a malformed
// file is logged so an operator can see the fairness signal degrade.
func (c Collector) loadRotationCursor(config Config) (serviceRegionPair, bool) {
	path, ok := rotationCursorPath(config)
	if !ok {
		return serviceRegionPair{}, false
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the state dir joined with a hash of config the operator supplied
	if err != nil {
		if !os.IsNotExist(err) {
			c.logger().Warn("claim rotation cursor unreadable; seed start applies",
				"account_id", config.AccountID)
		}
		return serviceRegionPair{}, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 2 {
		c.logger().Warn("claim rotation cursor malformed; seed start applies",
			"account_id", config.AccountID)
		return serviceRegionPair{}, false
	}
	return serviceRegionPair{service: fields[0], region: fields[1]}, true
}

// saveRotationCursor records where the next claim for this scope starts:
// the first pair this claim never read for budget, or the canonical first
// pair when everything was read. The write is atomic (temp file plus
// rename) so a crashed claim never leaves a torn cursor. Persistence is
// best-effort fairness state, never evidence: a failure is logged and the
// claim still succeeds, with seed rotation covering the next claim.
func (c Collector) saveRotationCursor(config Config, plan rotationPlan, firstSkipped serviceRegionPair, skipped bool) {
	path, ok := rotationCursorPath(config)
	if !ok || len(plan.pairs) == 0 {
		return
	}
	next := plan.pairs[0]
	if skipped {
		next = firstSkipped
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		c.logger().Warn("claim rotation cursor not persisted", "account_id", config.AccountID,
			"next_service", next.service, "next_region", next.region)
		return
	}
	temp, err := os.CreateTemp(dir, ".claim-rotation-*")
	if err == nil {
		_, err = fmt.Fprintf(temp, "%s %s\n", next.service, next.region)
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
// same-region runs keep the historical shape: the region opens once, its
// pairs read, and its throttled pairs retry at the end of the run before
// the next region starts. With no rotation the runs are exactly the
// canonical regions. It reports the region readers (the posture tail
// reuses them), whether any pair failed ordinarily, and the first pair
// never read because the claim budget was spent.
func (c Collector) collectRotatedPairs(
	ctx context.Context,
	outcome *Outcome,
	config Config,
	registry map[string]Loader,
	plan rotationPlan,
) (readers map[string]regionReader, ordinaryFailure bool, firstSkipped serviceRegionPair, skipped bool, err error) {
	readers = make(map[string]regionReader, len(config.Regions))
	// inFlight names the first service whose read the claim deadline cut
	// off, so every later skip line says where the budget died.
	inFlight := ""
	order := plan.order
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
					return readers, ordinaryFailure, firstSkipped, skipped, openErr
				}
			}
			readers[region] = reader
		}
		var deferred []deferredService
		for _, pair := range order[start:end] {
			load, ok := registry[pair.service]
			if !ok {
				return readers, ordinaryFailure, firstSkipped, skipped, fmt.Errorf("live service %q has no loader", pair.service)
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
				deferred = append(deferred, deferredService{service: pair.service, load: load, err: readErr, tally: tally})
				continue
			}
			if outcome.recordServiceResult(ctx, config.AccountID, pair.service, region, listed, tally, readErr) {
				ordinaryFailure = true
			}
		}
		retryFailed, retryInFlight := c.retryThrottled(ctx, outcome, config.AccountID, region, reader, deferred)
		if retryFailed {
			ordinaryFailure = true
		}
		if inFlight == "" {
			inFlight = retryInFlight
		}
		start = end
	}
	return readers, ordinaryFailure, firstSkipped, skipped, nil
}
