// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// layeredCycleStub serves overlay first and the fleet second, on one stub.
func layeredCycleStub(t *testing.T, fleet *cycleFleet, overlay func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool) *tailStub {
	t.Helper()
	fleetReply := fleet.replyFunc(t)
	return newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if overlay(w, r, call) {
			return true
		}
		return fleetReply(w, r, call)
	})
}

func disabledStatusStub(t *testing.T, fleet *cycleFleet, disabled string) *tailStub {
	t.Helper()
	return layeredCycleStub(t, fleet, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind == "status" && call.region == disabled {
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"DISABLED"},"resourceState":{"ec2":{"status":"DISABLED"}}}]}`)(w, r)
			return true
		}
		return false
	})
}

// TestPostureCycleDisabledRegionStepsPastCleanly proves a cleanly
// disabled Inspector v2 region never wedges the cycle, in either
// region order, and the enabled region completes cleanly.
func TestPostureCycleDisabledRegionStepsPastCleanly(t *testing.T) {
	t.Parallel()
	regions := []string{"us-east-1", "us-west-2"}
	for _, disabled := range regions {
		t.Run(disabled+" disabled", func(t *testing.T) {
			t.Parallel()
			fleet := newCycleFleet()
			fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1")
			fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
			enabled := "i-w1"
			if disabled == "us-west-2" {
				enabled = "i-e1"
			}
			logs := &syncBuffer{}
			outcome := runWithStub(t, tailClaim{
				regions: regions, logs: logs,
				rotation: cycleRotation(t.TempDir(), "work-1"),
			}, disabledStatusStub(t, fleet, disabled))
			if got := postureIDs(outcome); !slices.Equal(got, []string{enabled}) {
				t.Fatalf("rows = %v, want only enabled region row %s past disabled %s", got, enabled, disabled)
			}
			if got := postureTruncatedRegions(outcome); len(got) != 0 {
				t.Errorf("posture-truncated regions = %v, want none for a clean disabled step-past", got)
			}
			requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{
				"outcome": "complete", "shards_done": 8.0, "shards_total": 8.0,
			})
		})
	}
}

// TestPostureCycleFailedBoundedRegionSkipsWithoutDone proves a region
// whose bounded inspector2 read fails (no tail, not disabled) halts on
// its first transient failure and steps past without being marked done
// on the second consecutive failure, so the healthy region reads.
func TestPostureCycleFailedBoundedRegionSkipsWithoutDone(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
	regions := []string{"us-east-1", "us-west-2"}
	failStub := func() *tailStub {
		return layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
			if call.kind == "status" && call.region == "us-east-1" {
				serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
				return true
			}
			return false
		})
	}
	dir := t.TempDir()
	first := runWithStub(t, tailClaim{regions: regions, rotation: cycleRotation(dir, "work-1")}, failStub())
	if slices.Contains(postureIDs(first), "i-w1") {
		t.Fatalf("claim 1 rows = %v, want halt on 1st failed region", postureIDs(first))
	}
	logs := &syncBuffer{}
	second := runWithStub(t, tailClaim{regions: regions, logs: logs, rotation: cycleRotation(dir, "work-2")}, failStub())
	if got := postureIDs(second); !slices.Contains(got, "i-w1") {
		t.Fatalf("claim 2 rows = %v, want west read past persistently failed east", got)
	}
	requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{"outcome": "stalled"})
}

// TestPostureCycleDeniedOrCappedFindingsAdvanceWatermark proves a
// ListFindings denial or page cap advances over emitted truncated rows.
func TestPostureCycleDeniedOrCappedFindingsAdvanceWatermark(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"denied", "capped"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			fleet := newCycleFleet()
			fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
			limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
			findings := defaultInspector2FindingsConfig()
			if mode == "capped" {
				findings.MaxFindingPages = 1
			}
			stub := func() *tailStub {
				return layeredCycleStub(t, fleet, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
					if call.kind != "posture" {
						return false
					}
					if mode == "denied" {
						serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
					} else {
						serveJSON(t, findingsPage("p2", postureFindingJSON(t, "cap", "HIGH", "i-01")))(w, r)
					}
					return true
				})
			}
			dir := t.TempDir()
			var union []string
			// The denial warning beside the cycle warning spends one
			// record of each claim's room, so two rows survive per
			// claim; five claims still cover all nine exactly once.
			for claim := 1; claim <= 5; claim++ {
				outcome := runWithStub(t, tailClaim{
					limits: limits, findings: findings,
					rotation: cycleRotation(dir, fmt.Sprintf("work-%d", claim)),
				}, stub())
				union = append(union, postureIDs(outcome)...)
			}
			slices.Sort(union)
			if !slices.Equal(union, ec2IDs("i-", 9)) {
				t.Fatalf("union across claims = %v, want all 9 %s rows advancing", union, mode)
			}
		})
	}
}

// TestPostureCycleSingleTransientCutOnResumedShardResumes proves one
// transient cut at a resumed head does not step past the shard.
func TestPostureCycleSingleTransientCutOnResumedShardResumes(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()
	first, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")})
	if got := postureIDs(first); !slices.Equal(got, []string{"i-01", "i-02", "i-03"}) {
		t.Fatalf("claim 1 rows = %v", got)
	}
	logs := &syncBuffer{}
	cutStub := layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
		if call.kind == "posture" && call.resourceType == "AWS_EC2_INSTANCE" {
			serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
			return true
		}
		return false
	})
	runWithStub(t, tailClaim{limits: limits, logs: logs, rotation: cycleRotation(dir, "work-2")}, cutStub)
	// The fold-error return must still account its coverage rows.
	requireLine(t, linesWithMessage(t, logs, "posture read"), map[string]any{
		"cycle_type": "AWS_EC2_INSTANCE", "cycle_slice_rows": 3.0, "cycle_shard_rows": 3.0,
	})
	third, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-3")})
	if got := postureIDs(third); !slices.Equal(got, []string{"i-04", "i-05", "i-06"}) {
		t.Fatalf("claim 3 rows = %v, want resumed slice after one transient cut", got)
	}
}

// TestPostureCycleFallbackFindingsErrorDoesNotWedgeHealthy proves a
// denied-coverage region whose fallback fold errors steps past.
func TestPostureCycleFallbackFindingsErrorDoesNotWedgeHealthy(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
	regions := []string{"us-east-1", "us-west-2"}
	stub := layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
		switch {
		case call.kind == "coverage" && call.region == "us-east-1":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
			return true
		case call.kind == "posture" && call.region == "us-east-1":
			serveJSONError(t, w, http.StatusBadRequest, "ValidationException")
			return true
		}
		return false
	})
	outcome := runWithStub(t, tailClaim{regions: regions, rotation: cycleRotation(t.TempDir(), "work-1")}, stub)
	if got := postureIDs(outcome); !slices.Contains(got, "i-w1") {
		t.Fatalf("rows = %v, want west read past east fallback fold error", got)
	}
}

// TestPostureCycleFindingOnlyResourcesAdvanceAcrossClaims proves
// finding-only spill rows past the room are not lost.
func TestPostureCycleFindingOnlyResourcesAdvanceAcrossClaims(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	for i := 1; i <= 9; i++ {
		id := fmt.Sprintf("i-f%02d", i)
		fleet.findings["us-east-1"] = append(fleet.findings["us-east-1"], cycleFinding{
			awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "f-"+id, "HIGH", id),
		})
	}
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()
	var union []string
	for claim := 1; claim <= 3; claim++ {
		outcome, _ := runCycleClaim(t, fleet, tailClaim{
			limits: limits, rotation: cycleRotation(dir, fmt.Sprintf("work-%d", claim)),
		})
		union = append(union, postureIDs(outcome)...)
	}
	slices.Sort(union)
	want := make([]string, 0, 9)
	for i := 1; i <= 9; i++ {
		want = append(want, fmt.Sprintf("i-f%02d", i))
	}
	if !slices.Equal(union, want) {
		t.Fatalf("finding-only union = %v, want all 9 across 3 claims", union)
	}
}

// TestPostureCycleFallbackRoomStepsPastRemainingShards proves a
// fallback fold that fills the room steps past its region's remaining
// shards in the same claim, so the next claim reads the next region.
func TestPostureCycleFallbackRoomStepsPastRemainingShards(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("i-e%d", i)
		fleet.findings["us-east-1"] = append(fleet.findings["us-east-1"], cycleFinding{
			awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "e-"+id, "HIGH", id),
		})
	}
	regions := []string{"us-east-1", "us-west-2"}
	limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 3)
	dir := t.TempDir()
	run := func(work string) Outcome {
		return runWithStub(t, tailClaim{
			regions: regions, limits: limits, rotation: cycleRotation(dir, work),
		}, deniedCoverageStub(t, fleet, "us-east-1"))
	}
	run("work-1")
	second := run("work-2")
	if got := postureIDs(second); !slices.Contains(got, "i-w1") {
		t.Fatalf("claim 2 rows = %v, want west on claim 2, not claim 5", got)
	}
}

// TestPostureCycleOldestAgeMidSecondCycleUsesPriorStart proves claims
// after the first of a later cycle still date carried rows from the
// prior cycle start while the cycle is incomplete.
func TestPostureCycleOldestAgeMidSecondCycleUsesPriorStart(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()
	runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")})
	matches, err := filepath.Glob(filepath.Join(dir, "posture-cycle-*.cursor"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("cursor files = %v err %v", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(raw))
	now := cfgTimeFixed().Unix()
	// Fields 8/10 are the cycle starts; 14 is the prior cycle start.
	fields[8] = strconv.FormatInt(now-600, 10)
	fields[10] = strconv.FormatInt(now-600, 10)
	fields[14] = strconv.FormatInt(now-3600, 10)
	if err := os.WriteFile(matches[0], []byte(strings.Join(fields, " ")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	runCycleClaim(t, fleet, tailClaim{limits: limits, logs: logs, rotation: cycleRotation(dir, "work-2")})
	requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{
		"claims_in_cycle": 2.0, "oldest_row_age_seconds": 3600.0,
	})
}

// TestPostureCycleSkippedShardStaysStalledAfterLaterShardsFinish proves
// a skipped stuck shard in an earlier claim keeps the finishing claim
// stalled, with shards_done below the total.
func TestPostureCycleSkippedShardStaysStalledAfterLaterShardsFinish(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", ec2IDs("i-w", 6)...)
	regions := []string{"us-east-1", "us-west-2"}
	limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 3)
	dir := t.TempDir()
	stub := func() *tailStub {
		return layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
			if call.kind == "posture" && call.region == "us-east-1" {
				serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
				return true
			}
			return false
		})
	}
	runWithStub(t, tailClaim{regions: regions, limits: limits, rotation: cycleRotation(dir, "work-1")}, stub())
	runWithStub(t, tailClaim{regions: regions, limits: limits, rotation: cycleRotation(dir, "work-2")}, stub())
	// Claim 3 is the sweep over west's empty later shards; east's
	// skipped shards from claim 1 must keep it stalled.
	logs := &syncBuffer{}
	runWithStub(t, tailClaim{regions: regions, limits: limits, logs: logs, rotation: cycleRotation(dir, "work-3")}, stub())
	requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{
		"outcome": "stalled", "shards_done": 4.0, "shards_total": 8.0,
	})
	logLines := linesWithMessage(t, logs, "posture read")
	for _, line := range logLines {
		if line["region"] == "us-west-2" && line["cycle_complete"] != false {
			t.Errorf("west posture read cycle_complete = %v, want false in a skipped cycle", line["cycle_complete"])
		}
	}
}

// TestPostureCycleDuplicateDenialWarningsDoNotBurnRoom proves identical
// per-shard denials are charged once per region.
func TestPostureCycleDuplicateDenialWarningsDoNotBurnRoom(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01", "i-02")
	fleet.set("us-east-1", "MACHINE_IMAGE", "ami-01")
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 2, 3)
	stub := layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
		if call.kind == "posture" {
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
			return true
		}
		return false
	})
	outcome := runWithStub(t, tailClaim{limits: limits, rotation: cycleRotation(t.TempDir(), "work-1")}, stub)
	if got := postureIDs(outcome); len(got) != 3 {
		t.Fatalf("rows = %v, want all 3 surviving one deduped denial warning", got)
	}
}

// TestPostureCycleCanceledSecondRegionFlushesFirst proves a
// cancellation in a later region still leaves the earlier region's
// posture read line.
func TestPostureCycleCanceledSecondRegionFlushesFirst(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1")
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stub := layeredCycleStub(t, fleet, func(_ http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind == "coverage" && call.region == "us-west-2" {
			cancel()
			holdUntilClientGivesUp(r)
			return true
		}
		return false
	})
	logs := &syncBuffer{}
	_, err := tailClaim{
		regions: []string{"us-east-1", "us-west-2"}, logs: logs,
		rotation: cycleRotation(t.TempDir(), "work-1"),
	}.run(ctx, t, stub)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("CollectReport error = %v, want context.Canceled", err)
	}
	seen := map[string]bool{}
	for _, line := range linesWithMessage(t, logs, "posture read") {
		if region, ok := line["region"].(string); ok {
			seen[region] = true
		}
	}
	if !seen["us-east-1"] || !seen["us-west-2"] {
		t.Fatalf("posture read regions = %v, want east flushed beside canceled west", seen)
	}
}
