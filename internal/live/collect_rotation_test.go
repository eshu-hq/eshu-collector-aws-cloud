// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

var rotationServices = []string{"svc-a", "svc-b", "svc-c", "svc-d", "svc-e"}

// rotationBudgetClaim runs one claim whose budget dies after budgetReads
// successful reads (0 means the budget never dies) and returns the services
// read, in order, plus the ClaimBudgetExhausted set. Each call builds a
// fresh Collector, mirroring one process per claim: only the rotation
// state directory carries anything between calls.
func rotationBudgetClaim(t *testing.T, rotation ClaimRotationConfig, budgetReads int, logs *bytes.Buffer) (read []string, skipped map[string]bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loaders := map[string]Loader{}
	for _, service := range rotationServices {
		loaders[service] = func(_ context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			read = append(read, service)
			if budgetReads > 0 && len(read) == budgetReads {
				cancel()
			}
			return []collector.Record{{ID: service, Name: service}}, nil
		}
	}
	c := Collector{LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	if logs != nil {
		c.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: rotationServices, ClaimRotation: rotation,
	}
	outcome, err := c.CollectReport(ctx, config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	skipped = map[string]bool{}
	for _, w := range outcome.WarningObservations {
		if w.Attributes["error_code"] == errorCodeClaimBudgetExhausted {
			skipped[w.Boundary.ServiceKind] = true
		}
	}
	return read, skipped
}

// TestCollectReportBudgetSkipsDoNotRepeatOnConsecutiveClaims is the #95
// acceptance test. On the fixed order the budget below skips svc-d and
// svc-e on every claim; with the resume cursor the next claim starts at
// the first unread pair, so no pair is skipped on two consecutive claims
// while another pair (svc-a) is read on both.
func TestCollectReportBudgetSkipsDoNotRepeatOnConsecutiveClaims(t *testing.T) {
	t.Parallel()

	// No seed on the first claim, so it starts canonical; later claims
	// carry per-claim seeds, which the cursor outranks.
	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: t.TempDir()}
	readFirst, skippedFirst := rotationBudgetClaim(t, rotation, 3, nil)
	if len(readFirst) != 3 {
		t.Fatalf("first claim read = %v, want exactly three reads before the budget died", readFirst)
	}
	if got := strings.Join(readFirst, ","); got != "svc-a,svc-b,svc-c" {
		t.Fatalf("first claim read = %s, want the canonical first three", got)
	}
	if len(skippedFirst) != 2 {
		t.Fatalf("first claim skipped = %v, want exactly the two pairs past the budget", skippedFirst)
	}

	rotation.Seed = "generation-2"
	readSecond, skippedSecond := rotationBudgetClaim(t, rotation, 3, nil)
	for service := range skippedFirst {
		if skippedSecond[service] {
			t.Fatalf("%s skipped for claim budget on two consecutive claims (first %v, second %v)",
				service, skippedFirst, skippedSecond)
		}
		if !containsString(readSecond, service) {
			t.Fatalf("%s skipped on the first claim was not read on the second: read %v", service, readSecond)
		}
	}
	// The two claims' read sets overlap: rotation moves the window, it
	// does not drop the pairs the first claim read from the second.
	secondRead := map[string]bool{}
	for _, service := range readSecond {
		secondRead[service] = true
	}
	overlap := 0
	for _, service := range readFirst {
		if secondRead[service] {
			overlap++
		}
	}
	if overlap == 0 {
		t.Fatalf("read sets %v and %v do not overlap, want a shared pair read on both claims", readFirst, readSecond)
	}
	// Every pair is read at least once across the two claims, and svc-a is
	// read on both: the criterion is about the skipped set moving, not
	// about earlier services being dropped.
	everRead := map[string]bool{}
	for _, service := range append(readFirst, readSecond...) {
		everRead[service] = true
	}
	if len(everRead) != len(rotationServices) {
		t.Fatalf("pairs read across two claims = %v, want all %v", everRead, rotationServices)
	}

	// A third claim keeps the rotation moving instead of settling back.
	rotation.Seed = "generation-3"
	_, skippedThird := rotationBudgetClaim(t, rotation, 3, nil)
	for service := range skippedSecond {
		if skippedThird[service] {
			t.Fatalf("%s skipped on claims two and three (second %v, third %v)", service, skippedSecond, skippedThird)
		}
	}
}

// TestCollectReportRotationCursorKeyedPerScope proves two activations in
// one account and state directory rotate independently: the second scope
// does not resume from the first scope's cursor.
func TestCollectReportRotationCursorKeyedPerScope(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	first := ClaimRotationConfig{Scope: "scope-1", StateDir: dir}
	if _, skipped := rotationBudgetClaim(t, first, 3, nil); !skipped["svc-d"] || !skipped["svc-e"] {
		t.Fatalf("scope-1 first claim skipped = %v, want svc-d and svc-e", skipped)
	}
	other := ClaimRotationConfig{Scope: "scope-2", StateDir: dir}
	readOther, _ := rotationBudgetClaim(t, other, 3, nil)
	if got := strings.Join(readOther, ","); got != "svc-a,svc-b,svc-c" {
		t.Fatalf("scope-2 first claim read = %s, want the canonical start, not scope-1's cursor", got)
	}
	readFirstAgain, _ := rotationBudgetClaim(t, first, 3, nil)
	if len(readFirstAgain) == 0 || readFirstAgain[0] != "svc-d" {
		t.Fatalf("scope-1 second claim read = %v, want a resume at svc-d", readFirstAgain)
	}
}

// TestCollectReportRotationSeedStartsLaterWithoutCursor proves the
// seed-only path (no surviving state directory) still moves the start:
// a seed whose offset lands on svc-d reads svc-d first, deterministically.
func TestCollectReportRotationSeedStartsLaterWithoutCursor(t *testing.T) {
	t.Parallel()

	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: rotationServices, ClaimRotation: ClaimRotationConfig{Scope: "scope-1"},
	}
	scopeKey := rotationScopeKey(config)
	seed := ""
	for i := 0; i < 1000 && seed == ""; i++ {
		candidate := fmt.Sprintf("generation-%d", i)
		if seedRotationOffset(scopeKey, candidate, len(rotationServices)) == 3 {
			seed = candidate
		}
	}
	if seed == "" {
		t.Fatal("no seed in generation-0..999 hashes to offset 3")
	}
	for range 2 {
		read, _ := rotationBudgetClaim(t, ClaimRotationConfig{Scope: "scope-1", Seed: seed}, 0, nil)
		if got := strings.Join(read, ","); got != "svc-d,svc-e,svc-a,svc-b,svc-c" {
			t.Fatalf("seeded claim read = %s, want rotation to svc-d with wrap", got)
		}
	}
}

// TestCollectReportRotationLogsStart proves the operator signal names the
// rotated start pair, the offset, and where the offset came from.
func TestCollectReportRotationLogsStart(t *testing.T) {
	t.Parallel()

	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: t.TempDir()}
	rotationBudgetClaim(t, rotation, 3, nil)
	var logs bytes.Buffer
	rotationBudgetClaim(t, rotation, 3, &logs)
	var found map[string]any
	for _, line := range logLines(t, &logs) {
		if line["msg"] == "claim service order rotated" {
			found = line
		}
	}
	if found == nil {
		t.Fatalf("no rotation line in %q", logs.String())
	}
	if found["start_service"] != "svc-d" || found["start_region"] != "us-east-1" ||
		found["rotation_source"] != rotationSourceCursor || found["rotation_offset"] != float64(3) ||
		found["account_id"] != "111122223333" {
		t.Fatalf("rotation line = %v, want svc-d/us-east-1 resume cursor at offset 3", found)
	}
}

// TestCollectReportRotationCursorSurvivesAllowlistChange proves a cursor
// naming a pair the allowlists dropped falls back to the canonical start
// instead of resuming at a stale offset.
func TestCollectReportRotationCursorSurvivesAllowlistChange(t *testing.T) {
	t.Parallel()

	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: t.TempDir()}
	rotationBudgetClaim(t, rotation, 3, nil)

	// Same scope and state dir, but svc-d/svc-e leave the allowlist: the
	// keyed cursor file differs and nothing resumes mid-list.
	ctx := context.Background()
	var read []string
	loaders := map[string]Loader{}
	for _, service := range []string{"svc-a", "svc-b", "svc-c"} {
		loaders[service] = func(_ context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			read = append(read, service)
			return []collector.Record{{ID: service, Name: service}}, nil
		}
	}
	c := Collector{LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: []string{"svc-a", "svc-b", "svc-c"}, ClaimRotation: rotation,
	}
	if _, err := c.CollectReport(ctx, config); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if got := strings.Join(read, ","); got != "svc-a,svc-b,svc-c" {
		t.Fatalf("changed allowlist read = %s, want the canonical start", got)
	}
}

// TestCollectReportRotationKeepsThrottleRetry proves a throttled pair in a
// rotated order still gets its end-of-run retry and recovers silently.
func TestCollectReportRotationKeepsThrottleRetry(t *testing.T) {
	t.Parallel()

	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: t.TempDir()}
	rotationBudgetClaim(t, rotation, 3, nil) // cursor now resumes at svc-d

	var order []string
	flaky := &flakyLoader{failures: []error{errThrottled}, record: "svc-d"}
	loaders := map[string]Loader{}
	for _, service := range rotationServices {
		if service == "svc-d" {
			loaders[service] = func(ctx context.Context, cfg aws.Config, id VerifiedIdentity) ([]collector.Record, error) {
				order = append(order, "svc-d")
				return flaky.load(ctx, cfg, id)
			}
			continue
		}
		loaders[service] = func(_ context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			order = append(order, service)
			return []collector.Record{{ID: service, Name: service}}, nil
		}
	}
	c := Collector{LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: rotationServices, ClaimRotation: rotation,
	}
	outcome, err := c.CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if len(outcome.Warnings) != 0 {
		t.Fatalf("warnings = %v, want none after the rotated retry recovers", outcome.Warnings)
	}
	if got := strings.Join(order, ","); got != "svc-d,svc-e,svc-a,svc-b,svc-c,svc-d" {
		t.Fatalf("call order = %s, want rotated start at svc-d and its retry last", got)
	}
}

// TestCollectReportNoRotationKeepsCanonicalOrder proves the zero rotation
// config (fixtures, direct library use) reads exactly as before.
func TestCollectReportNoRotationKeepsCanonicalOrder(t *testing.T) {
	t.Parallel()

	read, skipped := rotationBudgetClaim(t, ClaimRotationConfig{}, 0, nil)
	if got := strings.Join(read, ","); got != strings.Join(rotationServices, ",") {
		t.Fatalf("unrotated read = %s, want canonical order", got)
	}
	if len(skipped) != 0 {
		t.Fatalf("unrotated skipped = %v, want none", skipped)
	}
}

// TestCollectReportRotationCursorUnwritableStillCollects proves cursor
// persistence is fairness state, not evidence: an unwritable state dir
// logs and the claim still returns its facts.
func TestCollectReportRotationCursorUnwritableStillCollects(t *testing.T) {
	t.Parallel()

	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile(blocker) = %v", err)
	}
	var logs bytes.Buffer
	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: filepath.Join(blocker, "state")}
	read, _ := rotationBudgetClaim(t, rotation, 3, &logs)
	if len(read) != 3 {
		t.Fatalf("read = %v, want the claim's three reads kept", read)
	}
	if !strings.Contains(logs.String(), "claim rotation cursor not persisted") {
		t.Fatalf("logs missing the cursor failure signal:\n%s", logs.String())
	}
}
