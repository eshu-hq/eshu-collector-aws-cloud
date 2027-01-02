// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"net/http"
	"slices"
	"testing"
)

// TestPostureCycleR4DeniedFallbackTrimmedByLeftoverRoomGetsFullRoomNextClaim
// proves a denied-coverage region trimmed only because an earlier shard on
// the same claim consumed room halts cleanly without emitting partial rows
// or stepping past, so the next claim starts at that region with full room
// and emits all of its fallback rows.
func TestPostureCycleR4DeniedFallbackTrimmedByLeftoverRoomGetsFullRoomNextClaim(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e01", "i-e02")
	for i := 1; i <= 3; i++ {
		id := fmt.Sprintf("i-w%02d", i)
		fleet.findings["us-west-2"] = append(fleet.findings["us-west-2"], cycleFinding{
			awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "w-"+id, "HIGH", id),
		})
	}
	regions := []string{"us-east-1", "us-west-2"}
	limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 5)
	dir := t.TempDir()

	// Claim 1: east emits 2 covered rows (leaving room=3 out of 5); west has
	// denied coverage (1 dual-emitted denial = 2 facts) + 3 finding-only rows
	// (> remaining room 1), so west must halt cleanly without partial rows or
	// stepping past.
	logs1 := &syncBuffer{}
	first := runWithStub(t, tailClaim{
		regions: regions, limits: limits, logs: logs1,
		rotation: cycleRotation(dir, "work-1"),
	}, deniedCoverageStub(t, fleet, "us-west-2"))
	if got := postureIDs(first); !slices.Equal(got, []string{"i-e01", "i-e02"}) {
		t.Fatalf("claim 1 rows = %v, want only [i-e01 i-e02] (no partial west fallback)", got)
	}
	requireLine(t, linesWithMessage(t, logs1, "posture cycle"), map[string]any{
		"outcome": "advanced", "shards_done": 4.0, "next_region": "us-west-2", "next_type": "AWS_EC2_INSTANCE",
	})

	// Claim 2: starts at west with full room=4 (minus 1 coverage denial = 3),
	// emitting all 3 west fallback rows and completing the cycle.
	logs2 := &syncBuffer{}
	second := runWithStub(t, tailClaim{
		regions: regions, limits: limits, logs: logs2,
		rotation: cycleRotation(dir, "work-2"),
	}, deniedCoverageStub(t, fleet, "us-west-2"))
	if got := postureIDs(second); !slices.Equal(got, []string{"i-w01", "i-w02", "i-w03"}) {
		t.Fatalf("claim 2 rows = %v, want all 3 west fallback rows [i-w01 i-w02 i-w03]", got)
	}
	requireLine(t, linesWithMessage(t, logs2, "posture cycle"), map[string]any{
		"outcome": "complete", "shards_done": 8.0,
	})
}

// TestPostureCycleR3FallbackRoomAndTightDenialRoom proves wrapped
// fallback folds trimmed by non-fresh room halt cleanly (never evicting
// earlier healthy rows), stay bounded/stalled when fresh room still
// cannot hold them, and tight room=1 with denial advances stall instead
// of wedging forever.
func TestPostureCycleR3FallbackRoomAndTightDenialRoom(t *testing.T) {
	t.Parallel()
	t.Run("wrapped fallback bounded by remaining room", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w01", "i-w02")
		for i := 1; i <= 5; i++ {
			id := fmt.Sprintf("i-e%02d", i)
			fleet.findings["us-east-1"] = append(fleet.findings["us-east-1"], cycleFinding{
				awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "e-"+id, "HIGH", id),
			})
		}
		regions := []string{"us-east-1", "us-west-2"}
		limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 4)
		dir := t.TempDir()
		rot1 := cycleRotation(dir, "work-1")
		rot1.Seed = seedForShardOffset(t, 4, 8) // start at us-west-2 EC2, wrap to us-east-1
		logs1 := &syncBuffer{}
		first := runWithStub(t, tailClaim{regions: regions, limits: limits, logs: logs1, rotation: rot1}, deniedCoverageStub(t, fleet, "us-east-1"))
		if got := postureIDs(first); !slices.Equal(got, []string{"i-w01", "i-w02"}) {
			t.Fatalf("claim 1 rows = %v, want healthy west rows [i-w01 i-w02] preserved without partial east fallback", got)
		}
		requireLine(t, linesWithMessage(t, logs1, "posture cycle"), map[string]any{
			"outcome": "advanced", "shards_done": 4.0, "next_region": "us-east-1", "next_type": "AWS_EC2_INSTANCE",
		})

		// Claim 2: east starts with fresh room=3 (minus 1 denial = 2), still
		// smaller than 5 fallback rows -> emits bounded rows and steps past.
		logs2 := &syncBuffer{}
		second := runWithStub(t, tailClaim{regions: regions, limits: limits, logs: logs2, rotation: cycleRotation(dir, "work-2")}, deniedCoverageStub(t, fleet, "us-east-1"))
		if got := postureIDs(second); !slices.Equal(got, []string{"i-e01", "i-e02"}) {
			t.Fatalf("claim 2 rows = %v, want fresh-room bounded east fallback [i-e01 i-e02]", got)
		}
		requireLine(t, linesWithMessage(t, logs2, "posture cycle"), map[string]any{"outcome": "stalled", "shards_done": 4.0})
	})

	t.Run("tight room=1 with denial does not wedge", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1", "i-e2")
		fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
		regions := []string{"us-east-1", "us-west-2"}
		limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 1)
		stub := func() *tailStub {
			return layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
				if call.kind == "posture" && call.region == "us-east-1" {
					serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
					return true
				}
				return false
			})
		}
		dir := t.TempDir()
		reachedWest := false
		for claim := 1; claim <= 8; claim++ {
			out := runWithStub(t, tailClaim{regions: regions, limits: limits, rotation: cycleRotation(dir, fmt.Sprintf("work-%d", claim))}, stub())
			if slices.Contains(postureIDs(out), "i-w1") {
				reachedWest = true
				break
			}
		}
		if !reachedWest {
			t.Fatalf("tight room=1 with denial wedged before reaching healthy us-west-2")
		}
	})
}

// TestPostureCycleR5StuckExpiredFallbackSkipsWholeRegion proves that when a
// denied-coverage region's whole-region fallback fold expires mid-read on two
// consecutive claims, the stuck step-past skips all remaining shards of that
// region so healthy later regions refresh on claim 3 instead of repeating the
// same whole-region fold four times.
func TestPostureCycleR5StuckExpiredFallbackSkipsWholeRegion(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
	regions := []string{"us-east-1", "us-west-2"}
	limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 10)
	dir := t.TempDir()

	for claim := 1; claim <= 2; claim++ {
		expCtx := newExpiringContext()
		stub := layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
			if call.region == "us-east-1" && call.kind == "coverage" {
				serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
				return true
			}
			if call.region == "us-east-1" && call.kind == "posture" {
				expCtx.expire()
				serveJSONError(t, w, http.StatusServiceUnavailable, "ServiceUnavailableException")
				return true
			}
			return false
		})
		logs := &syncBuffer{}
		if _, err := (tailClaim{
			regions: regions, limits: limits, logs: logs,
			rotation: cycleRotation(dir, fmt.Sprintf("work-%d", claim)),
		}).run(expCtx, t, stub); err != nil {
			t.Fatalf("claim %d CollectReport error = %v", claim, err)
		}
		expCtx.expire()
		wantNextRegion := "us-east-1"
		if claim == 2 {
			wantNextRegion = "us-west-2"
		}
		requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{
			"next_region": wantNextRegion, "next_type": "AWS_EC2_INSTANCE",
		})
	}

	third := runWithStub(t, tailClaim{
		regions: regions, limits: limits,
		rotation: cycleRotation(dir, "work-3"),
	}, deniedCoverageStub(t, fleet, "us-east-1"))
	if got := postureIDs(third); !slices.Equal(got, []string{"i-w1"}) {
		t.Fatalf("claim 3 rows = %v, want healthy us-west-2 [i-w1]", got)
	}
}
