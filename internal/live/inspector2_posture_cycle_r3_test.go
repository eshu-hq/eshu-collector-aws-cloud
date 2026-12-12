// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func readCursorStallCount(t *testing.T, dir string) (string, int) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "posture-cycle-*.cursor"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("cursor files = %v err %v", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 32 {
		t.Fatalf("cursor fields = %d (%q), want 32", len(fields), raw)
	}
	// Fields 24..28 are nextStall: region, type, watermark, spill, count.
	var count int
	if _, err := fmt.Sscanf(fields[28], "%d", &count); err != nil {
		t.Fatalf("parse nextStall count %q: %v", fields[28], err)
	}
	return fields[5] + "/" + fields[6], count
}

func customEC2FindingJSON(t *testing.T, id, resID, resRegion string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"awsAccountId": "123456789012", "findingArn": "arn:aws:inspector2:us-east-1:123456789012:finding/" + id,
		"type": "PACKAGE_VULNERABILITY", "title": "t", "severity": "HIGH", "status": "ACTIVE",
		"inspectorScore": 7.5, "firstObservedAt": 1765375200, "lastObservedAt": 1765378800,
		"resources": []map[string]any{{"type": "AWS_EC2_INSTANCE", "id": resID, "region": resRegion}},
	})
	if err != nil {
		t.Fatalf("marshal custom finding: %v", err)
	}
	return string(raw)
}

func ecrDigestFindingJSON(t *testing.T, id, digest string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"awsAccountId": "123456789012", "findingArn": "arn:aws:inspector2:us-east-1:123456789012:finding/" + id,
		"type": "PACKAGE_VULNERABILITY", "title": "t", "severity": "HIGH", "status": "ACTIVE",
		"inspectorScore": 7.5, "firstObservedAt": 1765375200, "lastObservedAt": 1765378800,
		"resources": []map[string]any{{
			"type": "AWS_ECR_CONTAINER_IMAGE", "id": digest, "region": "us-east-1",
			"details": map[string]any{"awsEcrContainerImage": map[string]any{"registry": "123456789012", "imageHash": digest}},
		}},
	})
	if err != nil {
		t.Fatalf("marshal ecr finding: %v", err)
	}
	return string(raw)
}

// TestPostureCycleR3ExpiredCtxNeverStallsOrStepsPast proves expired-ctx
// stall semantics across all three cases:
//  1. Pre-expired context at a stalled (or fresh) head preserves stall
//     unchanged and never steps past.
//  2. Mid-walk deadline on a later shard preserves stall unchanged
//     (does not record a stall) and never steps past.
//  3. Live-entered start shard expiring mid-read on 2 consecutive
//     claims records stall=1 on the 1st and steps past on the 2nd so
//     healthy later shards/regions refresh.
func TestPostureCycleR3ExpiredCtxNeverStallsOrStepsPast(t *testing.T) {
	t.Parallel()
	t.Run("pre-expired context preserves stalled head unchanged", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 6)...)
		limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
		dir := t.TempDir()

		runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")})
		// Claim 2: transient 500 records stall count 1 at EC2 watermark i-03.
		errStub := layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
			if call.kind == "posture" && call.resourceType == "AWS_EC2_INSTANCE" {
				serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
				return true
			}
			return false
		})
		runWithStub(t, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-2")}, errStub)
		if head, count := readCursorStallCount(t, dir); head != "us-east-1/AWS_EC2_INSTANCE" || count != 1 {
			t.Fatalf("after 1st cut: head=%s stall=%d, want EC2 stall=1", head, count)
		}

		// Claim 3: pre-expired context before posture tail starts (0 AWS calls).
		preCtx := newExpiringContext()
		defer preCtx.expire()
		preStub := fleet.stub(t)
		if _, err := (tailClaim{
			limits: limits, rotation: cycleRotation(dir, "work-3"),
			onLambda: func(string) { preCtx.expire() },
		}).run(preCtx, t, preStub); err != nil {
			t.Fatalf("pre-expired CollectReport error = %v", err)
		}
		if calls := preStub.saw("us-east-1", "coverage") + preStub.saw("us-east-1", "posture"); calls != 0 {
			t.Errorf("pre-expired posture calls = %d, want 0", calls)
		}
		if head, count := readCursorStallCount(t, dir); head != "us-east-1/AWS_EC2_INSTANCE" || count != 1 {
			t.Fatalf("after pre-expired ctx: head=%s stall=%d, want EC2 preserved with stall=1", head, count)
		}

		// Claim 4: healthy claim resumes at i-04..i-06.
		resumed, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-4")})
		if got := postureIDs(resumed); !slices.Equal(got, []string{"i-04", "i-05", "i-06"}) {
			t.Fatalf("resumed rows = %v, want i-04..i-06", got)
		}
	})

	t.Run("mid-walk deadline on later shard preserves stall and never steps past", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1")
		fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
		regions := []string{"us-east-1", "us-west-2"}
		dir := t.TempDir()

		// Claim 1: east completes; west EC2 is entered mid-walk and expires mid-read.
		midCtx := newExpiringContext()
		defer midCtx.expire()
		midStub := layeredCycleStub(t, fleet, func(_ http.ResponseWriter, r *http.Request, call tailStubCall) bool {
			if call.kind == "posture" && call.region == "us-west-2" && call.resourceType == "AWS_EC2_INSTANCE" {
				midCtx.expire()
				holdUntilClientGivesUp(r)
				return true
			}
			return false
		})
		if _, err := (tailClaim{regions: regions, rotation: cycleRotation(dir, "work-1")}).run(midCtx, t, midStub); err != nil {
			t.Fatalf("mid-walk CollectReport error = %v", err)
		}
		if head, count := readCursorStallCount(t, dir); head != "us-west-2/AWS_EC2_INSTANCE" || count != 0 {
			t.Fatalf("after mid-walk deadline: head=%s stall=%d, want west EC2 with stall=0", head, count)
		}

		// Claim 2: healthy claim reads west EC2 cleanly.
		resumed, _ := runCycleClaim(t, fleet, tailClaim{regions: regions, rotation: cycleRotation(dir, "work-2")})
		if got := postureIDs(resumed); !slices.Contains(got, "i-w1") {
			t.Fatalf("resumed rows = %v, want i-w1 from preserved west EC2 head", got)
		}
	})

	t.Run("live-entered start shard expiring mid-read steps past on 2nd claim", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1")
		fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
		regions := []string{"us-east-1", "us-west-2"}
		dir := t.TempDir()

		runExpiringStart := func(work string) {
			t.Helper()
			ctx := newExpiringContext()
			defer ctx.expire()
			stub := layeredCycleStub(t, fleet, func(_ http.ResponseWriter, r *http.Request, call tailStubCall) bool {
				if call.kind == "posture" && call.region == "us-east-1" && call.resourceType == "AWS_EC2_INSTANCE" {
					ctx.expire()
					holdUntilClientGivesUp(r)
					return true
				}
				return false
			})
			if _, err := (tailClaim{regions: regions, rotation: cycleRotation(dir, work)}).run(ctx, t, stub); err != nil {
				t.Fatalf("%s CollectReport error = %v", work, err)
			}
		}
		// Claim 1: live-entered start shard expires mid-read -> records stall=1.
		runExpiringStart("work-1")
		if head, count := readCursorStallCount(t, dir); head != "us-east-1/AWS_EC2_INSTANCE" || count != 1 {
			t.Fatalf("after 1st live-start expiry: head=%s stall=%d, want east EC2 stall=1", head, count)
		}
		// Claim 2: 2nd consecutive live-start expiry -> steps past east EC2.
		runExpiringStart("work-2")
		if head, count := readCursorStallCount(t, dir); head != "us-east-1/AWS_ECR_CONTAINER_IMAGE" || count != 0 {
			t.Fatalf("after 2nd live-start expiry: head=%s stall=%d, want stepped past to east ECR stall=0", head, count)
		}
		// Claim 3: healthy later shards/regions refresh.
		third, _ := runCycleClaim(t, fleet, tailClaim{regions: regions, rotation: cycleRotation(dir, "work-3")})
		if got := postureIDs(third); !slices.Contains(got, "i-w1") {
			t.Fatalf("claim 3 rows = %v, want healthy us-west-2 i-w1 refreshed after stepping past stuck east EC2", got)
		}
	})

	t.Run("zero stall stays zero across repeated pre-expired claims", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01")
		dir := t.TempDir()
		for i := 1; i <= 2; i++ {
			ctx := newExpiringContext()
			_, err := (tailClaim{
				rotation: cycleRotation(dir, fmt.Sprintf("work-%d", i)),
				onLambda: func(string) { ctx.expire() },
			}).run(ctx, t, fleet.stub(t))
			ctx.expire()
			if err != nil {
				t.Fatalf("claim %d error = %v", i, err)
			}
			if head, count := readCursorStallCount(t, dir); head != "us-east-1/AWS_EC2_INSTANCE" || count != 0 {
				t.Fatalf("claim %d: head=%s stall=%d, want EC2 with stall=0", i, head, count)
			}
		}
	})
}

// TestPostureCycleR3SecondConsecutiveTransientCutStepsPast proves a
// second consecutive non-expired transient cut at the same head steps past.
func TestPostureCycleR3SecondConsecutiveTransientCutStepsPast(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1")
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
	regions := []string{"us-east-1", "us-west-2"}
	dir := t.TempDir()
	cutStub := func() *tailStub {
		return layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
			if call.kind == "posture" && call.region == "us-east-1" && call.resourceType == "AWS_EC2_INSTANCE" {
				serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
				return true
			}
			return false
		})
	}
	first := runWithStub(t, tailClaim{regions: regions, rotation: cycleRotation(dir, "work-1")}, cutStub())
	if slices.Contains(postureIDs(first), "i-w1") {
		t.Fatalf("claim 1 rows = %v, want halt on 1st cut before west", postureIDs(first))
	}
	second := runWithStub(t, tailClaim{regions: regions, rotation: cycleRotation(dir, "work-2")}, cutStub())
	if !slices.Contains(postureIDs(second), "i-w1") {
		t.Fatalf("claim 2 rows = %v, want west read after 2nd consecutive cut steps past east EC2", postureIDs(second))
	}
}

// TestPostureCycleR3NonFreshPageBudgetHaltsInsteadOfSkipping proves a
// shard truncated only because an earlier shard consumed part of the
// shared pageBudget halts and re-reads cleanly on the next claim.
func TestPostureCycleR3NonFreshPageBudgetHaltsInsteadOfSkipping(t *testing.T) {
	t.Parallel()
	const imgA = "sha256:aaaaaaaaaaaaaaaa"
	const imgB = "sha256:bbbbbbbbbbbbbbbb"
	for _, tc := range []struct {
		name     string
		covered  []string
		page1    []string
		wantRows []string
		wantHigh int64
	}{
		{
			name: "covered shard", covered: []string{imgA},
			page1: []string{ecrDigestFindingJSON(t, "e1", imgA)}, wantRows: []string{imgA, imgB}, wantHigh: 2,
		},
		{
			name: "empty-coverage shard", covered: nil,
			page1: nil, wantRows: []string{imgB}, wantHigh: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fleet := newCycleFleet()
			fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01")
			if len(tc.covered) > 0 {
				fleet.set("us-east-1", "AWS_ECR_CONTAINER_IMAGE", tc.covered...)
			}
			findings := defaultInspector2FindingsConfig()
			findings.MaxFindingPages = 2
			stub := func() *tailStub {
				return layeredCycleStub(t, fleet, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
					if call.kind == "posture" && call.resourceType == "AWS_ECR_CONTAINER_IMAGE" {
						if call.nextToken == "" {
							serveJSON(t, findingsPage("p2", tc.page1...))(w, r)
						} else {
							serveJSON(t, findingsPage("", ecrDigestFindingJSON(t, "e2", imgA), ecrDigestFindingJSON(t, "e3", imgB)))(w, r)
						}
						return true
					}
					return false
				})
			}
			dir := t.TempDir()
			// Claim 1: EC2 spends 1 of 2 finding pages; ECR gets 1 page (non-fresh) and must halt.
			runWithStub(t, tailClaim{findings: findings, rotation: cycleRotation(dir, "work-1")}, stub())
			// Claim 2: ECR starts with fresh 2-page budget and reads both pages cleanly.
			second := runWithStub(t, tailClaim{findings: findings, rotation: cycleRotation(dir, "work-2")}, stub())
			gotIDs := postureIDs(second)
			for _, want := range tc.wantRows {
				if !slices.Contains(gotIDs, want) {
					t.Fatalf("claim 2 rows = %v, want %s from re-read ECR shard", gotIDs, want)
				}
			}
			if tc.wantHigh > 0 {
				for _, row := range second.VulnerabilityPostures {
					if row.ResourceID == imgA && row.HighCount != tc.wantHigh {
						t.Errorf("imgA high count = %d, want %d across both pages", row.HighCount, tc.wantHigh)
					}
				}
			}
		})
	}
}

// TestPostureCycleR3FailedRegionPreservesWatermarkThenStepsPast proves
// an intermittent bounded-read failure preserves the region's watermark,
// while a 2nd consecutive failure steps past the region's shards.
func TestPostureCycleR3FailedRegionPreservesWatermarkThenStepsPast(t *testing.T) {
	t.Parallel()
	regions := []string{"us-east-1", "us-west-2"}
	failEast := func(fleet *cycleFleet) *tailStub {
		return layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
			if call.kind == "status" && call.region == "us-east-1" {
				serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
				return true
			}
			return false
		})
	}
	t.Run("intermittent recovery preserves watermark", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 6)...)
		fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
		limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 3)
		dir := t.TempDir()
		runCycleClaim(t, fleet, tailClaim{regions: regions, limits: limits, rotation: cycleRotation(dir, "work-1")})
		// Claim 2: 1st bounded failure in east must halt and keep watermark i-03.
		second := runWithStub(t, tailClaim{regions: regions, limits: limits, rotation: cycleRotation(dir, "work-2")}, failEast(fleet))
		if slices.Contains(postureIDs(second), "i-w1") {
			t.Fatalf("claim 2 rows = %v, want halt on 1st failed region instead of stepping past", postureIDs(second))
		}
		// Claim 3: east recovers and resumes at i-04..i-06.
		third, _ := runCycleClaim(t, fleet, tailClaim{regions: regions, limits: limits, rotation: cycleRotation(dir, "work-3")})
		if got := postureIDs(third); !slices.Equal(got, []string{"i-04", "i-05", "i-06"}) {
			t.Fatalf("claim 3 rows = %v, want resumed i-04..i-06", got)
		}
	})
	t.Run("2nd consecutive failure steps past failed region", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 6)...)
		fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1")
		limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 3)
		dir := t.TempDir()
		runCycleClaim(t, fleet, tailClaim{regions: regions, limits: limits, rotation: cycleRotation(dir, "work-1")})
		runWithStub(t, tailClaim{regions: regions, limits: limits, rotation: cycleRotation(dir, "work-2")}, failEast(fleet))
		logs := &syncBuffer{}
		third := runWithStub(t, tailClaim{regions: regions, limits: limits, logs: logs, rotation: cycleRotation(dir, "work-3")}, failEast(fleet))
		if !slices.Contains(postureIDs(third), "i-w1") {
			t.Fatalf("claim 3 rows = %v, want west read after 2nd consecutive east failure", postureIDs(third))
		}
		requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{"outcome": "stalled", "shards_done": 4.0})
	})
}

// TestPostureCycleR3SpillFiltersForeignAndCrossRegion proves foreign
// account and cross-region finding-only spill rows never wedge spillWatermark.
func TestPostureCycleR3SpillFiltersForeignAndCrossRegion(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	fleet.findings["us-east-1"] = []cycleFinding{
		{awsType: "AWS_EC2_INSTANCE", json: customEC2FindingJSON(t, "foreign", "arn:aws:ec2:us-east-1:999999999999:instance/i-00foreign", "us-east-1")},
		{awsType: "AWS_EC2_INSTANCE", json: customEC2FindingJSON(t, "cross", "i-00cross", "us-west-2")},
		{awsType: "AWS_EC2_INSTANCE", json: customEC2FindingJSON(t, "own1", "i-01own", "us-east-1")},
		{awsType: "AWS_EC2_INSTANCE", json: customEC2FindingJSON(t, "own2", "i-02own", "us-east-1")},
	}
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 1)
	dir := t.TempDir()
	first, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")})
	if got := postureIDs(first); !slices.Equal(got, []string{"i-01own"}) {
		t.Fatalf("claim 1 rows = %v, want [i-01own]", got)
	}
	if first.SkippedForeignPostures < 1 {
		t.Errorf("SkippedForeignPostures = %d, want >= 1 for foreign spill row", first.SkippedForeignPostures)
	}
	second, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-2")})
	if got := postureIDs(second); !slices.Equal(got, []string{"i-02own"}) {
		t.Fatalf("claim 2 rows = %v, want [i-02own] (not wedged by foreign/cross-region spill)", got)
	}
}

// TestPostureCycleR3FoldErrDoesNotLeakSpillAcrossShards proves a foldErr
// early return clears state.spill.entries so later shards never admit them.
func TestPostureCycleR3FoldErrDoesNotLeakSpillAcrossShards(t *testing.T) {
	t.Parallel()
	fleet := newCycleFleet()
	stub := layeredCycleStub(t, fleet, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind == "posture" && call.resourceType == "AWS_EC2_INSTANCE" {
			if call.nextToken == "" {
				serveJSON(t, findingsPage("p2", postureFindingJSON(t, "leak", "HIGH", "i-0leak")))(w, r)
			} else {
				serveJSONError(t, w, http.StatusBadRequest, "ValidationException")
			}
			return true
		}
		return false
	})
	outcome := runWithStub(t, tailClaim{rotation: cycleRotation(t.TempDir(), "work-1")}, stub)
	if slices.Contains(postureIDs(outcome), "i-0leak") {
		t.Fatalf("rows = %v, want EC2 foldErr spill i-0leak cleared before ECR shard", postureIDs(outcome))
	}
}

// TestPostureCycleR3IncompleteStreamAndCursorReset proves incomplete
// streams never increment shards_done and cursor resets clear prevCycleStart.
func TestPostureCycleR3IncompleteStreamAndCursorReset(t *testing.T) {
	t.Parallel()
	t.Run("incomplete stream not counted done", func(t *testing.T) {
		t.Parallel()
		fleet := newCycleFleet()
		fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01")
		stub := layeredCycleStub(t, fleet, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
			if call.kind == "posture" {
				serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
				return true
			}
			return false
		})
		logs := &syncBuffer{}
		runWithStub(t, tailClaim{logs: logs, rotation: cycleRotation(t.TempDir(), "work-1")}, stub)
		requireLine(t, linesWithMessage(t, logs, "posture cycle"), map[string]any{"outcome": "stalled", "shards_done": 0.0})
	})

	t.Run("cursor reset clears prevCycleStart", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cfg := Config{
			AccountID: "123456789012", Regions: []string{"us-east-1"}, Services: []string{"inspector2"},
			ClaimRotation: cycleRotation(dir, "work-2"),
		}
		path, ok := postureCycleCursorPath(cfg, cfg.Regions)
		if !ok {
			t.Fatal("expected cursor path")
		}
		now := cfgTimeFixed()
		// Cursor points at removed region eu-west-1, forcing cursorReset=true.
		line := fmt.Sprintf("v2 - eu-west-1 AWS_EC2_INSTANCE - eu-west-1 AWS_EC2_INSTANCE - %d 1 %d 1 eu-west-1 AWS_EC2_INSTANCE %d 0 0 stream\n",
			now.Unix()-600, now.Unix()-600, now.Unix()-3600)
		if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
		plan := Collector{}.planPostureCycle(cfg, cfg.Regions, now)
		if !plan.cursorReset {
			t.Fatal("plan.cursorReset = false, want true")
		}
		if !plan.prevCycleStart.IsZero() {
			t.Errorf("plan.prevCycleStart = %v, want zero after cursor reset", plan.prevCycleStart)
		}
	})
}
