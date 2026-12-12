// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestPostureCycleMidFindingsDeadlineDoesNotAdvance proves a deadline in
// the findings fold keeps the watermark: the next claim retries the same
// shard from the same key.
func TestPostureCycleMidFindingsDeadlineDoesNotAdvance(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()

	ctx := newExpiringContext()
	defer ctx.expire()
	fleetReply := fleet.replyFunc(t)
	cut := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind == "posture" && call.resourceType == "AWS_EC2_INSTANCE" {
			if call.nextToken == "" {
				serveJSON(t, findingsPage("p2", postureFindingJSON(t, "f1", "HIGH", "i-01")))(w, r)
				return true
			}
			ctx.expire()
			holdUntilClientGivesUp(r)
			return true
		}
		return fleetReply(w, r, call)
	})
	outcome, err := tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")}.run(ctx, t, cut)
	if err != nil {
		t.Fatalf("cut CollectReport error = %v", err)
	}
	warnings := inspector2Warnings(outcome)
	if len(warnings) != 1 || warnings[0].Attributes["stop_reason"] != "claim_deadline" {
		t.Fatalf("warnings = %+v, want the real claim_deadline cut", warnings)
	}

	next, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-2")})
	if got := postureIDs(next); !slices.Equal(got, []string{"i-01", "i-02", "i-03"}) {
		t.Errorf("next claim rows = %v, want the same shard retried from i-01", got)
	}
}

// TestPostureCycleMalformedAndUnwritableCursorDegrades proves cursor
// problems warn and fall back without failing the claim, and an empty
// StateDir uses the seed (zero seed: the canonical start).
func TestPostureCycleMalformedAndUnwritableCursorDegrades(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()

	if _, err := (tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")}).run(context.Background(), t, fleet.stub(t)); err != nil {
		t.Fatalf("first CollectReport error = %v", err)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "posture-cycle-*.cursor"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("cursor files = %v (err %v)", matches, err)
	}
	if err := os.WriteFile(matches[0], []byte("not a cursor\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	outcome, _ := runCycleClaim(t, fleet, tailClaim{
		limits: limits, logs: logs, rotation: cycleRotation(dir, "work-2"),
	})
	if len(postureIDs(outcome)) != 3 {
		t.Errorf("rows = %v, want a three-row slice after a malformed cursor", postureIDs(outcome))
	}
	if lines := linesWithMessage(t, logs, "posture cycle cursor malformed; fresh cycle start applies"); len(lines) != 1 {
		t.Errorf("malformed-cursor warnings = %v, want one", lines)
	}

	// Unwritable: StateDir is a regular file.
	fileDir := filepath.Join(t.TempDir(), "state")
	if err := os.WriteFile(fileDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	outcome, _ = runCycleClaim(t, fleet, tailClaim{
		limits:   limits,
		rotation: ClaimRotationConfig{Scope: "scope-108", WorkKey: "work-1", StateDir: fileDir},
	})
	if len(postureIDs(outcome)) != 3 {
		t.Errorf("unwritable rows = %v, want a three-row slice", postureIDs(outcome))
	}

	// No StateDir and no seed: canonical start shard, first keys.
	outcome, _ = runCycleClaim(t, fleet, tailClaim{
		limits:   limits,
		rotation: ClaimRotationConfig{Scope: "scope-108", WorkKey: "work-1"},
	})
	if got := postureIDs(outcome); !slices.Equal(got, []string{"i-01", "i-02", "i-03"}) {
		t.Errorf("zero-seed rows = %v, want the canonical first slice", got)
	}
}

// TestPostureCycleWatermarkSurvivesDeleteAndInsert proves the watermark
// is a key, not an offset: deleting the watermark resource skips nothing,
// and a new resource sorting before it arrives on the next cycle.
func TestPostureCycleWatermarkSurvivesDeleteAndInsert(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()

	run := func(work string) []string {
		outcome, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, work)})
		return postureIDs(outcome)
	}
	if got := run("work-1"); !slices.Equal(got, []string{"i-01", "i-02", "i-03"}) {
		t.Fatalf("claim 1 = %v", got)
	}
	fleet.set("us-east-1", "AWS_EC2_INSTANCE",
		"i-00", "i-01", "i-02", "i-04", "i-05", "i-06", "i-07", "i-08", "i-09")
	if got := run("work-2"); !slices.Equal(got, []string{"i-04", "i-05", "i-06"}) {
		t.Fatalf("claim 2 = %v, want strictly after the deleted watermark i-03", got)
	}
	if got := run("work-3"); !slices.Equal(got, []string{"i-07", "i-08", "i-09"}) {
		t.Fatalf("claim 3 = %v", got)
	}
	if got := run("work-4"); len(got) != 0 {
		t.Fatalf("claim 4 = %v, want the empty-shard sweep that completes the cycle", got)
	}
	if got := run("work-5"); !slices.Equal(got, []string{"i-00", "i-01", "i-02"}) {
		t.Fatalf("claim 5 = %v, want the inserted i-00 on the new cycle", got)
	}
}

// TestPostureCycleZeroRoomMakesNoCalls proves R <= 0 reads no posture,
// warns every tail region posture_cycle, and does not advance.
func TestPostureCycleZeroRoomMakesNoCalls(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	base := cycleBaseFacts(t, fleet, nil)
	dir := t.TempDir()

	outcome, stub := runCycleClaim(t, fleet, tailClaim{
		limits: roomLimits(base, 1, 0), rotation: cycleRotation(dir, "work-1"),
	})
	if n := stub.saw("us-east-1", "coverage") + stub.saw("us-east-1", "posture"); n != 0 {
		t.Errorf("posture requests = %d, want none with zero row room", n)
	}
	requireCycleWarnings(t, outcome, "us-east-1")
	if len(outcome.VulnerabilityPostures) != 0 {
		t.Errorf("rows = %v, want none", postureIDs(outcome))
	}

	next, _ := runCycleClaim(t, fleet, tailClaim{
		limits: roomLimits(base, 1, 3), rotation: cycleRotation(dir, "work-2"),
	})
	if got := postureIDs(next); !slices.Equal(got, []string{"i-01", "i-02", "i-03"}) {
		t.Errorf("rows after zero-room claim = %v, want the unadvanced first slice", got)
	}
}

// TestPostureCycleOversizedRowDoesNotWedge proves a payload-dropped row
// still advances the watermark past it, so the cycle cannot stall on it.
func TestPostureCycleOversizedRowDoesNotWedge(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	small := "sha256:" + strings.Repeat("a", 16)
	big := "sha256:" + strings.Repeat("b", 16)
	last := "sha256:" + strings.Repeat("c", 16)
	fleet.set("us-east-1", "AWS_ECR_CONTAINER_IMAGE", small, big, last)
	tags := make([]string, 0, 64)
	for i := range 64 {
		tags = append(tags, strings.Repeat("t", 96)+string(rune('a'+i%26))+string(rune('0'+i/26)))
	}
	fleet.tags[big] = tags

	// Measure a normal row, then set the payload limit just above it.
	probe, err := tailClaim{}.run(context.Background(), t, fleet.stub(t))
	if err != nil {
		t.Fatalf("probe error = %v", err)
	}
	var smallRow *collector.VulnerabilityPostureObservation
	for i := range probe.VulnerabilityPostures {
		if probe.VulnerabilityPostures[i].ResourceID == small {
			smallRow = &probe.VulnerabilityPostures[i]
		}
	}
	if smallRow == nil {
		t.Fatalf("probe rows = %v, want the small ECR row", postureIDs(probe))
	}
	size, err := collector.VulnerabilityPosturePayloadBytes(*smallRow, "")
	if err != nil {
		t.Fatal(err)
	}
	limits := roomLimits(probe.factsWithoutPosture(), 1, 2)
	limits.MaxPayloadBytes = size + 512
	dir := t.TempDir()

	outcome, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")})
	if got := postureIDs(outcome); !slices.Equal(got, []string{small}) {
		t.Fatalf("claim 1 rows = %v, want only the small row (big dropped for payload)", got)
	}
	next, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-2")})
	if got := postureIDs(next); !slices.Equal(got, []string{last}) {
		t.Errorf("claim 2 rows = %v, want past the dropped big row", got)
	}
}

// TestPostureCycleDeniedCoverageKeepsFullFold proves a denied
// ListCoverage keeps the legacy findings-only posture for the region and
// never advances its shards.
func TestPostureCycleDeniedCoverageKeepsFullFold(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-01")
	fleet.findings["us-east-1"] = []cycleFinding{
		{awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "folded", "HIGH", "i-0folded")},
	}
	fleetReply := fleet.replyFunc(t)
	deniedReply := func() *tailStub {
		return newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
			if call.kind == "coverage" {
				serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
				return true
			}
			return fleetReply(w, r, call)
		})
	}
	dir := t.TempDir()
	run := func(work string) Outcome {
		outcome, err := tailClaim{rotation: cycleRotation(dir, work)}.run(context.Background(), t, deniedReply())
		if err != nil {
			t.Fatalf("CollectReport error = %v", err)
		}
		return outcome
	}
	first := run("work-1")
	if got := postureRows(first); !slices.Contains(got, "i-0folded UNKNOWN COVERAGE_ACCESS_DENIED") {
		t.Fatalf("rows = %q, want the full-fold fallback row", got)
	}
	second := run("work-2")
	if got, want := postureRows(second), postureRows(first); !slices.Equal(got, want) {
		t.Errorf("second rows = %q, want unadvanced %q", got, want)
	}
}

// TestPostureCycleECRDigestPromotionPreserved proves a digest-only
// coverage entry still promotes to repo@digest when its finding folds in
// the cycle's candidate set.
func TestPostureCycleECRDigestPromotionPreserved(t *testing.T) {
	t.Parallel()

	digest := "sha256:abcdef0123456789"
	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_ECR_CONTAINER_IMAGE", digest)
	finding := `{"awsAccountId":"123456789012","findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-ecr","type":"PACKAGE_VULNERABILITY","title":"t","severity":"CRITICAL","status":"ACTIVE","inspectorScore":9.5,"firstObservedAt":1765375200,"lastObservedAt":1765378800,"resources":[{"type":"AWS_ECR_CONTAINER_IMAGE","id":"arn:aws:ecr:us-east-1:123456789012:repository/app/backend/` + digest + `","region":"us-east-1","details":{"awsEcrContainerImage":{"registry":"123456789012","repositoryName":"app/backend","imageHash":"` + digest + `"}}}]}`
	fleet.findings["us-east-1"] = []cycleFinding{{awsType: "AWS_ECR_CONTAINER_IMAGE", json: finding}}

	outcome, _ := runCycleClaim(t, fleet, tailClaim{rotation: cycleRotation(t.TempDir(), "work-1")})
	if len(outcome.VulnerabilityPostures) != 1 {
		t.Fatalf("rows = %v, want one promoted row", postureIDs(outcome))
	}
	row := outcome.VulnerabilityPostures[0]
	if row.ResourceID != "app/backend@"+digest || row.CriticalCount != 1 {
		t.Errorf("row = %s critical %d, want app/backend@%s with the finding folded", row.ResourceID, row.CriticalCount, digest)
	}
}
