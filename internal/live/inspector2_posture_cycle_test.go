// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// cycleFinding is one posture-fold finding the fleet stub serves.
type cycleFinding struct {
	awsType string
	json    string
}

// cycleFleet is the mutable covered-resource set of a posture-cycle stub:
// region -> AWS resource type -> resource IDs, plus fold findings and
// optional per-resource image tags (for the oversized-row case).
type cycleFleet struct {
	mu        sync.Mutex
	resources map[string]map[string][]string
	findings  map[string][]cycleFinding
	tags      map[string][]string
}

func newCycleFleet() *cycleFleet {
	return &cycleFleet{
		resources: map[string]map[string][]string{},
		findings:  map[string][]cycleFinding{},
		tags:      map[string][]string{},
	}
}

func (f *cycleFleet) set(region, awsType string, ids ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resources[region] == nil {
		f.resources[region] = map[string][]string{}
	}
	f.resources[region][awsType] = append([]string(nil), ids...)
}

// stub returns a fresh tailStub serving this fleet. Coverage and posture
// findings honor the request's one-value resourceType filter the way AWS
// does; an unfiltered request (legacy mode) serves every type.
func (f *cycleFleet) stub(t *testing.T) *tailStub {
	t.Helper()
	return newTailStub(t, f.replyFunc(t))
}

// replyFunc is the fleet's tailStub reply, so a test can layer its own
// replies over the fleet on a single stub (one body read per request).
func (f *cycleFleet) replyFunc(t *testing.T) func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		switch call.kind {
		case "coverage":
			f.mu.Lock()
			defer f.mu.Unlock()
			byType := f.resources[call.region]
			var covered []map[string]any
			types := []string{call.resourceType}
			if call.resourceType == "" {
				types = []string{"AWS_EC2_INSTANCE", "AWS_ECR_CONTAINER_IMAGE", "AWS_LAMBDA_FUNCTION", "MACHINE_IMAGE"}
			}
			for _, awsType := range types {
				for _, id := range byType[awsType] {
					entry := map[string]any{
						"accountId":    "123456789012",
						"resourceId":   id,
						"resourceType": awsType,
						"scanType":     "PACKAGE",
						"scanStatus":   map[string]any{"statusCode": "ACTIVE", "reason": "SUCCESSFUL"},
					}
					if tags := f.tags[id]; len(tags) > 0 {
						entry["resourceMetadata"] = map[string]any{"ecrImage": map[string]any{"tags": tags}}
					}
					covered = append(covered, entry)
				}
			}
			raw, err := json.Marshal(map[string]any{"coveredResources": covered})
			if err != nil {
				t.Fatalf("marshal fleet coverage: %v", err)
			}
			serveJSON(t, string(raw))(w, r)
			return true
		case "posture":
			f.mu.Lock()
			defer f.mu.Unlock()
			var body []string
			for _, finding := range f.findings[call.region] {
				if call.resourceType == "" || call.resourceType == finding.awsType {
					body = append(body, finding.json)
				}
			}
			serveJSON(t, findingsPage("", body...))(w, r)
			return true
		}
		return false
	}
}

// cycleBaseFacts probes factsWithoutPosture with one legacy claim over the
// fleet, so a test can pick a record limit that leaves an exact row room.
func cycleBaseFacts(t *testing.T, fleet *cycleFleet, regions []string) int {
	t.Helper()
	outcome, err := tailClaim{regions: regions}.run(context.Background(), t, fleet.stub(t))
	if err != nil {
		t.Fatalf("probe CollectReport error = %v", err)
	}
	return outcome.factsWithoutPosture()
}

// roomLimits builds limits leaving exactly room posture rows: the base
// facts plus one dual-emitted warning pair (aws_warning + cloud.warning)
// per tail region.
func roomLimits(base, tails, room int) collector.ResourceUse {
	limits := collector.DefaultResourceUse()
	limits.MaxRecordsPerClaim = base + 2*tails + room
	return limits
}

func cycleRotation(dir, work string) ClaimRotationConfig {
	return ClaimRotationConfig{
		Scope: "scope-108", WorkKey: work, StateDir: dir,
	}
}

func runCycleClaim(t *testing.T, fleet *cycleFleet, claim tailClaim) (Outcome, *tailStub) {
	t.Helper()
	stub := fleet.stub(t)
	outcome, err := claim.run(context.Background(), t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	return outcome, stub
}

func postureIDs(outcome Outcome) []string {
	var out []string
	for _, row := range outcome.VulnerabilityPostures {
		out = append(out, row.ResourceID)
	}
	slices.Sort(out)
	return out
}

func requireCycleWarnings(t *testing.T, outcome Outcome, regions ...string) {
	t.Helper()
	warnings := inspector2Warnings(outcome)
	if len(warnings) != len(regions) {
		t.Fatalf("inspector2 warnings = %+v, want one per region %v", warnings, regions)
	}
	for _, warning := range warnings {
		requireAttributes(t, warning.Attributes, map[string]any{
			"effect": "posture-truncated", "stop_reason": "posture_cycle",
			"error_code": "POSTURE_CYCLE_PARTIAL",
		})
		if !slices.Contains(regions, warning.Boundary.Region) {
			t.Errorf("warning region %q not in %v", warning.Boundary.Region, regions)
		}
	}
	for _, row := range outcome.VulnerabilityPostures {
		if row.Truncated == nil || !*row.Truncated || row.ScanStatus != "TRUNCATED" {
			t.Errorf("row %s not marked truncated in a partial cycle claim", row.ResourceID)
		}
	}
}

func ec2IDs(prefix string, n int) []string {
	out := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, fmt.Sprintf("%s%02d", prefix, i))
	}
	return out
}

// TestPostureCycleCoversAllResourcesAcrossClaims proves the #108 contract:
// nine EC2 resources with room for three rows per claim are all refreshed
// in three claims, each within the record budget and each warning
// posture_cycle; a sweep claim then visits the shards no claim had room
// to enter, completes the cycle, and the next claim starts a new cycle.
func TestPostureCycleCoversAllResourcesAcrossClaims(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()

	want := [][]string{{"i-01", "i-02", "i-03"}, {"i-04", "i-05", "i-06"}, {"i-07", "i-08", "i-09"}}
	var union []string
	var lastLogs *syncBuffer
	for i, slice := range want {
		lastLogs = &syncBuffer{}
		outcome, _ := runCycleClaim(t, fleet, tailClaim{
			limits: limits, logs: lastLogs,
			rotation: cycleRotation(dir, fmt.Sprintf("work-%d", i+1)),
		})
		if got := postureIDs(outcome); !slices.Equal(got, slice) {
			t.Fatalf("claim %d rows = %v, want %v", i+1, got, slice)
		}
		requireCycleWarnings(t, outcome, "us-east-1")
		if total := outcome.factsWithoutPosture() + outcome.postureSignalFacts() + len(outcome.VulnerabilityPostures); total > limits.MaxRecordsPerClaim {
			t.Errorf("claim %d facts = %d, want within %d", i+1, total, limits.MaxRecordsPerClaim)
		}
		union = append(union, slice...)
	}
	if len(union) != 9 {
		t.Fatalf("union = %v, want all nine resources", union)
	}
	// The third claim spent its whole room on the EC2 slice, so the
	// driver never entered the later shards: a short sweep claim
	// visits them (finding-only resources included) and completes the
	// cycle before the next cycle starts.
	sweepLogs := &syncBuffer{}
	sweep, _ := runCycleClaim(t, fleet, tailClaim{
		limits: limits, logs: sweepLogs, rotation: cycleRotation(dir, "work-4"),
	})
	if got := postureIDs(sweep); len(got) != 0 {
		t.Fatalf("sweep claim rows = %v, want none from the empty later shards", got)
	}
	requireCycleWarnings(t, sweep, "us-east-1")
	requireLine(t, linesWithMessage(t, sweepLogs, "posture cycle"), map[string]any{
		"account_id": "123456789012", "claims_in_cycle": 4.0, "outcome": "complete",
		"shards_total": 4.0, "shards_done": 4.0,
	})

	outcome, _ := runCycleClaim(t, fleet, tailClaim{
		limits: limits, rotation: cycleRotation(dir, "work-5"),
	})
	if got := postureIDs(outcome); !slices.Equal(got, want[0]) {
		t.Errorf("fifth claim rows = %v, want a new cycle from %v", got, want[0])
	}
}

// TestPostureCycleSameWorkRetryDoesNotAdvance proves a retry of the same
// work item re-emits the identical slice, and only the next work item
// moves the watermark.
func TestPostureCycleSameWorkRetryDoesNotAdvance(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	dir := t.TempDir()

	first, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-1")})
	retryRotation := cycleRotation(dir, "work-1")
	retryRotation.Seed = "work-1-attempt-2"
	retry, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: retryRotation})
	if got, want := postureIDs(retry), postureIDs(first); !slices.Equal(got, want) {
		t.Fatalf("retry rows = %v, want identical slice %v", got, want)
	}
	next, _ := runCycleClaim(t, fleet, tailClaim{limits: limits, rotation: cycleRotation(dir, "work-2")})
	if got := postureIDs(next); !slices.Equal(got, []string{"i-04", "i-05", "i-06"}) {
		t.Errorf("next work rows = %v, want the second slice", got)
	}
}

// TestPostureCycleTwoRegionsTwoTypes proves every tail region warns on
// every partial claim, including one that contributed no rows, and the
// union completes in ceil(total/room) claims.
func TestPostureCycleTwoRegionsTwoTypes(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-e1", "i-e2")
	fleet.set("us-east-1", "MACHINE_IMAGE", "ami-e1", "ami-e2")
	fleet.set("us-west-2", "AWS_EC2_INSTANCE", "i-w1", "i-w2")
	fleet.set("us-west-2", "MACHINE_IMAGE", "ami-w1")
	regions := []string{"us-east-1", "us-west-2"}
	limits := roomLimits(cycleBaseFacts(t, fleet, regions), 2, 3)
	dir := t.TempDir()

	seen := map[string]int{}
	for claim := 1; claim <= 3; claim++ {
		outcome, _ := runCycleClaim(t, fleet, tailClaim{
			regions: regions, limits: limits,
			rotation: cycleRotation(dir, fmt.Sprintf("work-%d", claim)),
		})
		requireCycleWarnings(t, outcome, regions...)
		for _, id := range postureIDs(outcome) {
			seen[id]++
		}
	}
	if len(seen) != 7 {
		t.Fatalf("covered = %v, want all seven resources in three claims", seen)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("%s refreshed %d times in one cycle, want 1", id, n)
		}
	}
}

// TestPostureCycleSmallAccountMatchesLegacyCleanly proves an account that
// fits in one claim emits the legacy rows with no truncation and no
// warning, finding-only resources included, and resets the cursor.
func TestPostureCycleSmallAccountMatchesLegacyCleanly(t *testing.T) {
	t.Parallel()

	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", "i-0a", "i-0b")
	fleet.findings["us-east-1"] = []cycleFinding{
		{awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "on-a", "HIGH", "i-0a")},
		{awsType: "AWS_EC2_INSTANCE", json: postureFindingJSON(t, "only", "HIGH", "i-0only")},
	}
	legacy, err := tailClaim{}.run(context.Background(), t, fleet.stub(t))
	if err != nil {
		t.Fatalf("legacy CollectReport error = %v", err)
	}

	dir := t.TempDir()
	outcome, _ := runCycleClaim(t, fleet, tailClaim{rotation: cycleRotation(dir, "work-1")})
	if got, want := postureRows(outcome), postureRows(legacy); !slices.Equal(got, want) {
		t.Fatalf("cycle rows = %q, want legacy rows %q", got, want)
	}
	if len(inspector2Warnings(outcome)) != 0 || len(outcome.Warnings) != 0 {
		t.Errorf("warnings = %+v / %v, want none for a one-claim cycle", outcome.WarningObservations, outcome.Warnings)
	}
	matches, err := filepath.Glob(filepath.Join(dir, "posture-cycle-*.cursor"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("cursor files = %v (err %v), want one", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 32 || fields[0] != "v3" || fields[11] != "0" || fields[31] != "stream" {
		t.Errorf("reset cursor = %q, want v3 ... 0 stream", raw)
	}
}
