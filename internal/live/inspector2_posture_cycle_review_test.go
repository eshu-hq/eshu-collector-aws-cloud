// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"testing"
)

// postureTruncatedRegions returns the sorted regions carrying a
// posture-truncated warning.
func postureTruncatedRegions(outcome Outcome) []string {
	var out []string
	for _, warning := range inspector2Warnings(outcome) {
		if warning.Attributes["effect"] == "posture-truncated" {
			out = append(out, warning.Boundary.Region)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func lambdaFindingJSON(t *testing.T, id, fnName string) string {
	t.Helper()
	arn := "arn:aws:lambda:us-east-1:123456789012:function:" + fnName
	raw, err := json.Marshal(map[string]any{
		"awsAccountId": "123456789012", "findingArn": "arn:aws:inspector2:us-east-1:123456789012:finding/" + id,
		"type": "PACKAGE_VULNERABILITY", "title": "t", "severity": "HIGH", "status": "ACTIVE",
		"inspectorScore": 7.5, "firstObservedAt": 1765375200, "lastObservedAt": 1765378800,
		"resources": []map[string]any{{
			"type": "AWS_LAMBDA_FUNCTION", "id": arn, "region": "us-east-1",
			"details": map[string]any{"awsLambdaFunction": map[string]any{"functionName": fnName}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal lambda finding: %v", err)
	}
	return string(raw)
}

func seedForShardOffset(t *testing.T, offset, shards int) string {
	t.Helper()
	cfg := Config{AccountID: "123456789012", ClaimRotation: ClaimRotationConfig{Scope: "scope-108"}}
	for i := range 10000 {
		seed := fmt.Sprintf("seed-%d", i)
		if seedRotationOffset(rotationScopeKey(cfg)+"\x00posture-cycle", seed, shards) == offset {
			return seed
		}
	}
	t.Fatalf("no seed with offset %d of %d", offset, shards)
	return ""
}

// TestPostureCycleRetryOfCompletingClaimStaysPartial proves a same-work
// retry of the claim that completed a cycle re-emits its slice as a
// partial (truncated, posture_cycle warnings), never as a clean complete
// account posture that would wipe the rows earlier claims refreshed.
func TestPostureCycleRetryOfCompletingClaimStaysPartial(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()
	run := func(work string) Outcome {
		outcome, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, work)})
		return outcome
	}
	run("work-1")
	run("work-2")
	lastSlice := run("work-3")
	if got := postureIDs(lastSlice); !slices.Equal(got, []string{"i-07", "i-08", "i-09"}) {
		t.Fatalf("last slice rows = %v", got)
	}
	retry := run("work-3")
	if got, want := postureIDs(retry), postureIDs(lastSlice); !slices.Equal(got, want) {
		t.Fatalf("retry rows = %v, want identical slice %v", got, want)
	}
	requireCycleWarnings(t, retry, "us-east-1")

	completing := run("work-4")
	if got := postureIDs(completing); len(got) != 0 {
		t.Fatalf("completing sweep rows = %v, want none", got)
	}
	completingRetry := run("work-4")
	if got := postureIDs(completingRetry); len(got) != 0 {
		t.Fatalf("completing retry rows = %v, want the identical empty sweep, never a clean new cycle", got)
	}
	requireCycleWarnings(t, completingRetry, "us-east-1")
	if got := postureIDs(run("work-5")); !slices.Equal(got, []string{"i-01", "i-02", "i-03"}) {
		t.Errorf("next work rows = %v, want a new cycle from i-01", got)
	}
}

// TestPostureCycleSeedStartedCycleVisitsEveryShardOnce proves a fresh
// cycle whose start shard comes from the seed (offset > 0) visits every
// shard exactly once, wrapping back to the seed origin, and that a
// same-work retry of its first claim stays partial.
func TestPostureCycleSeedStartedCycleVisitsEveryShardOnce(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01", "i-02")
	fleet.set("us-east-1", "MACHINE_IMAGE", "ami-01", "ami-02")
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 2)
	dir := t.TempDir()
	seed := seedForShardOffset(t, 3, 4) // MACHINE_IMAGE shard first
	rot := func(work, claimSeed string) ClaimRotationConfig {
		r := cycleRotation(dir, work)
		r.Seed = claimSeed
		return r
	}
	run := func(work, claimSeed string, logs *syncBuffer) Outcome {
		outcome, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, logs: logs, rotation: rot(work, claimSeed)})
		return outcome
	}
	first := run("work-1", seed, nil)
	if got := postureIDs(first); !slices.Equal(got, []string{"ami-01", "ami-02"}) {
		t.Fatalf("seed claim 1 rows = %v, want the AMI shard at the seed origin", got)
	}
	retry := run("work-1", seed+"-attempt-2", nil)
	if got, want := postureIDs(retry), postureIDs(first); !slices.Equal(got, want) {
		t.Fatalf("seed retry rows = %v, want identical slice %v", got, want)
	}
	requireCycleWarnings(t, retry, "us-east-1")

	second := run("work-2", "seed-other", nil)
	if got := postureIDs(second); !slices.Equal(got, []string{"i-01", "i-02"}) {
		t.Fatalf("seed claim 2 rows = %v, want the EC2 shard, never a repeated AMI shard", got)
	}
	// Claim 2 spent its room on EC2, so the sweep claim visits the
	// remaining ECR and Lambda shards and completes the cycle with a
	// cumulative shards_done.
	logs := &syncBuffer{}
	sweep := run("work-3", "seed-other", logs)
	if got := postureIDs(sweep); len(got) != 0 {
		t.Fatalf("seed sweep rows = %v, want none", got)
	}
	requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{
		"outcome": "complete", "shards_done": 4.0, "shards_total": 4.0, "claims_in_cycle": 3.0,
	})
	if got := postureIDs(run("work-4", "seed-other", nil)); len(got) != 2 {
		t.Errorf("cycle 2 rows = %v, want a fresh two-row slice", got)
	}
}

// TestPostureCycleExhaustedRoomStopsBeforeNewShards proves room spent by
// an earlier shard never lets the driver enter a later shard: its
// finding-only resources stay for the next claim, and this claim warns
// partial.
func TestPostureCycleExhaustedRoomStopsBeforeNewShards(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01", "i-02")
	fleet.findings["us-east-1"] = []cycleFinding{
		{awsType: "AWS_LAMBDA_FUNCTION", json: lambdaFindingJSON(t, "only", "fn-only")},
	}
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 2)
	dir := t.TempDir()

	first, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")})
	if got := postureIDs(first); !slices.Equal(got, []string{"i-01", "i-02"}) {
		t.Fatalf("claim 1 rows = %v, want only the EC2 slice", got)
	}
	requireCycleWarnings(t, first, "us-east-1")

	second, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-2")})
	wantLambda := "arn:aws:lambda:us-east-1:123456789012:function:fn-only"
	if got := postureIDs(second); !slices.Equal(got, []string{wantLambda}) {
		t.Errorf("claim 2 rows = %v, want the finding-only Lambda row", got)
	}
	requireCycleWarnings(t, second, "us-east-1")
}

// TestPostureCycleExhaustedPageBudgetFoldsNoCoverageRows proves a claim
// findings page budget spent exactly at a shard boundary stops before
// the next shard: no zero-finding coverage rows are emitted for it.
func TestPostureCycleExhaustedPageBudgetFoldsNoCoverageRows(t *testing.T) {
	t.Parallel()

	digest := "sha256:aaaaaaaaaaaaaaaa"
	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01")
	fleet.set("us-east-1", "AWS_ECR_CONTAINER_IMAGE", digest)
	findings := defaultInspector2FindingsConfig()
	findings.MaxFindingPages = 1
	dir := t.TempDir()

	first, _ := runCycleClaim(t, fleet, tailClaim{
		findings: findings, rotation: cycleRotation(dir, "work-1"),
	})
	if got := postureIDs(first); !slices.Equal(got, []string{"i-01"}) {
		t.Fatalf("claim 1 rows = %v, want no ECR row folded without its findings stream", got)
	}
	if got := postureTruncatedRegions(first); !slices.Equal(got, []string{"us-east-1"}) {
		t.Errorf("posture-truncated regions = %v, want us-east-1 partial", got)
	}
	second, _ := runCycleClaim(t, fleet, tailClaim{
		findings: findings, rotation: cycleRotation(dir, "work-2"),
	})
	if got := postureIDs(second); !slices.Contains(got, digest) {
		t.Errorf("claim 2 rows = %v, want the ECR row with its findings stream read", got)
	}
}

// deniedCoverageStub layers a ListCoverage denial for denyRegion (empty
// denies every region) over the fleet.
func deniedCoverageStub(t *testing.T, fleet *cycleFleet, denyRegion string) *tailStub {
	t.Helper()
	fleetReply := fleet.replyFunc(t)
	return newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind == "coverage" && (denyRegion == "" || call.region == denyRegion) {
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
			return true
		}
		return fleetReply(w, r, call)
	})
}

func runWithStub(t *testing.T, claim tailClaim, stub *tailStub) Outcome {
	t.Helper()
	outcome, err := claim.run(context.Background(), t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	return outcome
}

// TestPostureCycleDeniedRegionDoesNotBlockHealthyAdvance proves a denied
// ListCoverage region keeps its full fold and warns posture-truncated,
// while the healthy region still advances its watermark claim to claim.
func TestPostureCycleDeniedRegionDoesNotBlockHealthyAdvance(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1")
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1", "i-w2", "i-w3")
	fleet.findings["us-east-1"] = []cycleFinding{
		{awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "folded", "HIGH", "i-0folded")},
	}
	regions := []string{"us-east-1", "us-west-2"}
	limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 3)
	dir := t.TempDir()
	run := func(work string) Outcome {
		return runWithStub(t, tailClaim{
			regions: regions, limits: limits, rotation: cycleRotation(dir, work),
		}, deniedCoverageStub(t, fleet, "us-east-1"))
	}

	first := run("work-1")
	if got := postureIDs(first); !slices.Contains(got, "i-0folded") || !slices.Contains(got, "i-w1") {
		t.Fatalf("claim 1 rows = %v, want the east fold and the first west slice row", got)
	}
	if total := first.factsWithoutPosture() + first.postureSignalFacts() + len(first.VulnerabilityPostures); total > limits.MaxRecordsPerClaim {
		t.Errorf("claim 1 facts = %d, want within %d", total, limits.MaxRecordsPerClaim)
	}
	if got := postureTruncatedRegions(first); !slices.Equal(got, regions) {
		t.Errorf("posture-truncated regions = %v, want both regions (fallback never suppresses it)", got)
	}
	second := run("work-2")
	if got := postureIDs(second); !slices.Contains(got, "i-w2") || slices.Contains(got, "i-w1") {
		t.Errorf("claim 2 rows = %v, want west advanced to i-w2 past the denied region", got)
	}
}

// TestPostureCycleFallbackGetsOwnPageAllowance proves each denied
// region's fallback fold draws its own max_finding_pages, not the
// claim-wide budget another fallback already spent.
func TestPostureCycleFallbackGetsOwnPageAllowance(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.findings["us-east-1"] = []cycleFinding{
		{awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "east", "HIGH", "i-0east")},
	}
	fleet.findings["us-west-2"] = []cycleFinding{
		{awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "west", "HIGH", "i-0west")},
	}
	regions := []string{"us-east-1", "us-west-2"}
	findings := defaultInspector2FindingsConfig()
	findings.MaxFindingPages = 1
	outcome := runWithStub(t, tailClaim{
		regions: regions, findings: findings, rotation: cycleRotation(t.TempDir(), "work-1"),
	}, deniedCoverageStub(t, fleet, ""))
	if got := postureIDs(outcome); !slices.Contains(got, "i-0east") || !slices.Contains(got, "i-0west") {
		t.Fatalf("rows = %v, want both regions' fallback folds", got)
	}
}

// TestPostureCycleCoveredOutsideSliceNeverSpills proves a covered
// resource outside the current slice is skipped by the findings fold,
// never re-emitted as a degraded finding-only spill row, and never
// steals the room of the next shard.
func TestPostureCycleCoveredOutsideSliceNeverSpills(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01", "i-02", "i-03")
	fleet.set("us-east-1", "MACHINE_IMAGE", "ami-01", "ami-02")
	for _, id := range []string{"i-01", "i-02", "i-03"} {
		fleet.findings["us-east-1"] = append(fleet.findings["us-east-1"], cycleFinding{
			awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "f-"+id, "HIGH", id),
		})
	}
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 2)
	dir := t.TempDir()

	first, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")})
	if got := postureIDs(first); !slices.Equal(got, []string{"i-01", "i-02"}) {
		t.Fatalf("claim 1 rows = %v", got)
	}
	second, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-2")})
	if got := postureIDs(second); !slices.Equal(got, []string{"ami-01", "i-03"}) {
		t.Fatalf("claim 2 rows = %v, want the remaining EC2 row (coverage-seeded, finding folded) and the first AMI row", got)
	}
	for _, row := range second.VulnerabilityPostures {
		if row.ResourceID == "i-03" && row.HighCount != 1 {
			t.Errorf("i-03 high count = %d, want its finding folded over its coverage seed", row.HighCount)
		}
	}
}

// TestPostureCycleForeignCoverageNeverWedges proves a foreign-account
// ListCoverage entry is filtered and tallied in the shard seed, so the
// watermark advances past the account's own resources.
func TestPostureCycleForeignCoverageNeverWedges(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01", "i-02")
	fleetReply := fleet.replyFunc(t)
	stub := func() *tailStub {
		return newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
			if call.kind == "coverage" && call.resourceType == "AWS_EC2_INSTANCE" {
				body := `{"coveredResources":[` +
					`{"accountId":"999999999999","resourceId":"i-00foreign","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}},` +
					`{"accountId":"123456789012","resourceId":"i-01","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}},` +
					`{"accountId":"123456789012","resourceId":"i-02","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}]}`
				serveJSON(t, body)(w, r)
				return true
			}
			return fleetReply(w, r, call)
		})
	}
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 1)
	dir := t.TempDir()

	first := runWithStub(t, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")}, stub())
	if got := postureIDs(first); !slices.Equal(got, []string{"i-01"}) {
		t.Fatalf("claim 1 rows = %v, want the first own resource past the foreign entry", got)
	}
	if first.SkippedForeignPostures < 1 {
		t.Errorf("skipped foreign postures = %d, want the foreign coverage entry tallied", first.SkippedForeignPostures)
	}
	second := runWithStub(t, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-2")}, stub())
	if got := postureIDs(second); !slices.Equal(got, []string{"i-02"}) {
		t.Errorf("claim 2 rows = %v, want the watermark advanced to i-02", got)
	}
}

// TestPostureCycleStuckShardStepsPast proves a permanently denied
// ListFindings in one region steps past its shards for this cycle: the
// healthy region still reads, and the cycle logs stalled.
func TestPostureCycleStuckShardStepsPast(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1")
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
	fleetReply := fleet.replyFunc(t)
	stub := func() *tailStub {
		return newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
			if call.kind == "posture" && call.region == "us-east-1" {
				serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
				return true
			}
			return fleetReply(w, r, call)
		})
	}
	regions := []string{"us-east-1", "us-west-2"}
	dir := t.TempDir()
	logs := &syncBuffer{}
	first := runWithStub(t, tailClaim{
		regions: regions, logs: logs, rotation: cycleRotation(dir, "work-1"),
	}, stub())
	if got := postureIDs(first); !slices.Contains(got, "i-w1") {
		t.Fatalf("claim 1 rows = %v, want the healthy west row past the stuck east shard", got)
	}
	requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{"outcome": "stalled"})
	second := runWithStub(t, tailClaim{regions: regions, rotation: cycleRotation(dir, "work-2")}, stub())
	if got := postureIDs(second); !slices.Contains(got, "i-w1") || !slices.Contains(got, "i-e1") {
		t.Errorf("claim 2 rows = %v, want the stuck shard retried on the next cycle", got)
	}
}

// TestPostureCycleCursorKeyedOnConfiguredRegions proves the cursor file
// is keyed on the sorted configured regions, not the transient tails
// subset, and the plan still spans every configured region.
func TestPostureCycleCursorKeyedOnConfiguredRegions(t *testing.T) {
	t.Parallel()

	config := Config{
		AccountID: "123456789012", Regions: []string{"us-west-2", "us-east-1"},
		Services:      []string{"inspector2"},
		ClaimRotation: cycleRotation(t.TempDir(), "work-1"),
	}
	subset, ok := postureCycleCursorPath(config, []string{"us-east-1"})
	if !ok {
		t.Fatal("cursor path not ok with a state dir")
	}
	full, _ := postureCycleCursorPath(config, []string{"us-east-1", "us-west-2"})
	if subset != full {
		t.Errorf("cursor paths %q vs %q, want one file keyed on configured regions", subset, full)
	}
	plan := Collector{}.planPostureCycle(config, []string{"us-east-1"}, cfgTimeFixed())
	if len(plan.shards) != 8 {
		t.Errorf("plan shards = %d, want all 8 shards of the configured regions", len(plan.shards))
	}
}

// TestPostureCycleCanceledClaimLogsPostureRead proves a canceled cycle
// claim still leaves the per-region posture read line with outcome
// canceled, matching the one-pass tail.
func TestPostureCycleCanceledClaimLogsPostureRead(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fleetReply := fleet.replyFunc(t)
	stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind == "coverage" {
			cancel()
			holdUntilClientGivesUp(r)
			return true
		}
		return fleetReply(w, r, call)
	})
	logs := &syncBuffer{}
	_, err := tailClaim{logs: logs, rotation: cycleRotation(t.TempDir(), "work-1")}.run(ctx, t, stub)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("CollectReport error = %v, want context.Canceled", err)
	}
	requireLine(t, linesWithMessage(t, logs, "posture read"), map[string]any{
		"outcome": "canceled", "region": "us-east-1",
	})
}

// TestPostureCycleOldestRowAgeUsesPriorCycleStart proves claim 1 of a
// new cycle reports the oldest carried row age from the prior cycle's
// start, never zero. The cursor is written in the v2 format by hand:
// a completed cycle whose prior start is one hour before the fixed now.
func TestPostureCycleOldestRowAgeUsesPriorCycleStart(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01")
	dir := t.TempDir()
	config := Config{
		AccountID: "123456789012", Regions: []string{"us-east-1"},
		Services:      []string{"iam", "inspector2", "lambda"},
		ClaimRotation: cycleRotation(dir, "work-0"),
	}
	path, ok := postureCycleCursorPath(config, []string{"us-east-1"})
	if !ok {
		t.Fatal("cursor path not ok")
	}
	now := cfgTimeFixed().Unix()
	line := fmt.Sprintf("v2 - us-east-1 AWS_EC2_INSTANCE - us-east-1 AWS_EC2_INSTANCE - %d 0 %d 0 us-east-1 AWS_EC2_INSTANCE %d 0 0 stream\n",
		now-3600, now-3600, now-3600)
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	outcome, _ := runCycleClaim(t, fleet, tailClaim{logs: logs, rotation: cycleRotation(dir, "work-1")})
	if len(outcome.VulnerabilityPostures) == 0 {
		t.Fatal("want the small account row")
	}
	requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{
		"oldest_row_age_seconds": 3600.0,
	})
}
