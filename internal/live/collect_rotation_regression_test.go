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
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// deadlineClaim runs one claim under a real context deadline. The slow
// service blocks until the deadline cuts it off mid-read (returning
// ctx.Err()) when slowBlocks is set, and reads instantly otherwise. It
// returns the loader invocation order (attempted), the successful reads,
// and the ClaimBudgetExhausted set.
func deadlineClaim(t *testing.T, services []string, slow string, slowBlocks bool, rotation ClaimRotationConfig) (attempted, read []string, skipped map[string]bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	loaders := map[string]Loader{}
	for _, service := range services {
		loaders[service] = func(ctx context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			attempted = append(attempted, service)
			if service == slow && slowBlocks {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			read = append(read, service)
			return []collector.Record{{ID: service, Name: service}}, nil
		}
	}
	c := Collector{LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: services, ClaimRotation: rotation,
	}
	outcome, err := c.CollectReport(ctx, config)
	// A claim whose first pair eats the whole budget reads nothing and
	// fails; its cursor was still saved, which is what those tests check.
	if err != nil && !strings.Contains(err.Error(), "read nothing") {
		t.Fatalf("CollectReport error = %v", err)
	}
	skipped = map[string]bool{}
	for _, w := range outcome.WarningObservations {
		if w.Attributes["error_code"] == errorCodeClaimBudgetExhausted {
			skipped[w.Boundary.ServiceKind] = true
		}
	}
	return attempted, read, skipped
}

// TestCollectReportMidReadDeadlineMidListPairResumesFirst proves a pair
// whose own read the deadline cut off mid-list becomes the resume cursor,
// not the never-started pair after it: [a..h, slow, j] must resume at
// slow, so slow is read first (and succeeds) on the next claim.
func TestCollectReportMidReadDeadlineMidListPairResumesFirst(t *testing.T) {
	t.Parallel()

	services := []string{"svc-a", "svc-b", "svc-c", "svc-d", "svc-e", "svc-f", "svc-g", "svc-h", "svc-slow", "svc-j"}
	// No seed on the first claim, so it starts canonical; the cursor it
	// writes outranks the second claim's seed.
	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: t.TempDir()}
	_, readFirst, skippedFirst := deadlineClaim(t, services, "svc-slow", true, rotation)
	if containsString(readFirst, "svc-slow") {
		t.Fatalf("first claim read = %v, want svc-slow cut off mid-read", readFirst)
	}
	if !skippedFirst["svc-j"] {
		t.Fatalf("first claim budget-skipped = %v, want svc-j never started", skippedFirst)
	}

	rotation.Seed = "claim-2"
	_, readSecond, _ := deadlineClaim(t, services, "svc-slow", false, rotation)
	if len(readSecond) == 0 || readSecond[0] != "svc-slow" {
		t.Fatalf("second claim read = %v, want a resume at svc-slow, not svc-j", readSecond)
	}
	if !containsString(readSecond, "svc-j") {
		t.Fatalf("second claim read = %v, want svc-j read after the resume", readSecond)
	}
}

// TestCollectReportMidReadDeadlineFinalPairResumesFirst proves the final
// pair cut off mid-read still becomes the cursor even though no pair
// follows it: [a, b, c] with c slow must resume at c, not restart at a and
// starve c on every claim.
func TestCollectReportMidReadDeadlineFinalPairResumesFirst(t *testing.T) {
	t.Parallel()

	services := []string{"svc-a", "svc-b", "svc-c"}
	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: t.TempDir()}
	_, readFirst, skippedFirst := deadlineClaim(t, services, "svc-c", true, rotation)
	if got := strings.Join(readFirst, ","); got != "svc-a,svc-b" {
		t.Fatalf("first claim read = %s, want svc-a and svc-b with svc-c cut off", got)
	}
	if len(skippedFirst) != 0 {
		t.Fatalf("first claim budget-skipped = %v, want none (svc-c failed mid-read, not unstarted)", skippedFirst)
	}

	rotation.Seed = "claim-2"
	_, readSecond, _ := deadlineClaim(t, services, "svc-c", false, rotation)
	if len(readSecond) == 0 || readSecond[0] != "svc-c" {
		t.Fatalf("second claim read = %v, want a resume at the final pair svc-c", readSecond)
	}
}

// TestCollectReportOversizedFirstPairStillAdvances proves an oversized
// service at order[0] does not wedge the cursor on itself: the next claim
// starts at the first never-started pair after it.
func TestCollectReportOversizedFirstPairStillAdvances(t *testing.T) {
	t.Parallel()

	services := []string{"svc-slow", "svc-b", "svc-c"}
	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: t.TempDir()}
	deadlineClaim(t, services, "svc-slow", true, rotation)

	rotation.Seed = "claim-2"
	attempted, _, _ := deadlineClaim(t, services, "svc-slow", false, rotation)
	if len(attempted) == 0 || attempted[0] != "svc-b" {
		t.Fatalf("second claim attempted = %v, want an advance past svc-slow to svc-b", attempted)
	}
}

// TestCollectReportReadNothingRetryAdvancesPastSlowPair proves the
// oversized-first-pair exception to same-work pinning: attempt 1 of a
// work item reads nothing because svc-slow at order[0] spends the whole
// budget, so its cursor must not pin the work item to that start. The
// retry (same WorkKey, svc-slow still hanging) starts at the next pair
// and commits the healthy services instead of failing every attempt.
func TestCollectReportReadNothingRetryAdvancesPastSlowPair(t *testing.T) {
	t.Parallel()

	services := []string{"svc-slow", "svc-b", "svc-c"}
	dir := t.TempDir()
	// No seed on attempt 1, so it starts canonical at svc-slow.
	first := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-1", StateDir: dir}
	attemptedFirst, readFirst, _ := deadlineClaim(t, services, "svc-slow", true, first)
	if len(readFirst) != 0 {
		t.Fatalf("first attempt read = %v, want nothing read (svc-slow spent the budget)", readFirst)
	}
	if len(attemptedFirst) == 0 || attemptedFirst[0] != "svc-slow" {
		t.Fatalf("first attempt attempted = %v, want a start at svc-slow", attemptedFirst)
	}

	retry := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-1", Seed: "work-1-attempt-2", StateDir: dir}
	attemptedRetry, readRetry, _ := deadlineClaim(t, services, "svc-slow", true, retry)
	if len(attemptedRetry) == 0 || attemptedRetry[0] != "svc-b" {
		t.Fatalf("retry attempted = %v, want an advance past svc-slow to svc-b, not a pinned start", attemptedRetry)
	}
	if got := strings.Join(readRetry, ","); got != "svc-b,svc-c" {
		t.Fatalf("retry read = %s, want the healthy services svc-b,svc-c committed", got)
	}
}

// TestCollectReportSameWorkRetryReusesStart proves a claim whose result
// was never committed does not advance the rotation: its retry (same work
// item, later attempt) starts where the uncommitted attempt started, so
// across committed claims no pair is skipped twice.
func TestCollectReportSameWorkRetryReusesStart(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	// WorkKey without a seed: the first claim starts canonical.
	claim1 := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-1", StateDir: dir}
	readFirst, skippedFirst := rotationBudgetClaim(t, claim1, 3, nil)
	if got := strings.Join(readFirst, ","); got != "svc-a,svc-b,svc-c" {
		t.Fatalf("committed claim 1 read = %s, want svc-a,svc-b,svc-c", got)
	}

	// Claim 2 runs but its result is never committed (host died); only its
	// cursor write survives, exactly as in production.
	uncommitted := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-2", Seed: "work-2-attempt-1", StateDir: dir}
	readUncommitted, _ := rotationBudgetClaim(t, uncommitted, 3, nil)
	if len(readUncommitted) == 0 || readUncommitted[0] != "svc-d" {
		t.Fatalf("uncommitted claim 2 read = %v, want a start at svc-d", readUncommitted)
	}

	retry := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-2", Seed: "work-2-attempt-2", StateDir: dir}
	readRetry, skippedRetry := rotationBudgetClaim(t, retry, 3, nil)
	if len(readRetry) == 0 || readRetry[0] != "svc-d" {
		t.Fatalf("claim 2 retry read = %v, want the uncommitted start svc-d reused, not an advance", readRetry)
	}
	for service := range skippedFirst {
		if skippedRetry[service] {
			t.Fatalf("%s skipped on both committed claims (first %v, retry %v)", service, skippedFirst, skippedRetry)
		}
	}
	everRead := map[string]bool{}
	for _, service := range append(readFirst, readRetry...) {
		everRead[service] = true
	}
	if len(everRead) != len(rotationServices) {
		t.Fatalf("pairs read across committed claims = %v, want all %v", everRead, rotationServices)
	}
}

// TestCollectReportFailedCursorWriteRemovesStaleCursor proves a failed
// cursor write drops the previous cursor instead of pinning the scope to
// its start forever. The cursor path pre-created as a directory makes the
// atomic rename fail while the removal can still succeed.
func TestCollectReportFailedCursorWriteRemovesStaleCursor(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: dir}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: rotationServices, ClaimRotation: rotation,
	}
	path, ok := rotationCursorPath(config)
	if !ok {
		t.Fatal("rotationCursorPath = not ok, want a state dir path")
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("MkdirAll(cursor path) = %v", err)
	}
	var logs bytes.Buffer
	rotationBudgetClaim(t, rotation, 3, &logs)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("stale cursor path stat error = %v, want it removed after the failed write", err)
	}
	if !strings.Contains(logs.String(), "claim rotation cursor not persisted") {
		t.Fatalf("logs missing the cursor failure signal:\n%s", logs.String())
	}
}

// TestCollectReportMalformedCursorFallsBackWithWarning proves a malformed
// cursor file degrades to the seed/canonical start with a warning, and an
// unreadable one (a directory) does the same on its own log line.
func TestCollectReportMalformedCursorFallsBackWithWarning(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: dir}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: rotationServices, ClaimRotation: rotation,
	}
	path, _ := rotationCursorPath(config)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("MkdirAll = %v", err)
	}
	if err := os.WriteFile(path, []byte("garbage\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(cursor) = %v", err)
	}
	var logs bytes.Buffer
	read, _ := rotationBudgetClaim(t, rotation, 0, &logs)
	if got := strings.Join(read, ","); got != strings.Join(rotationServices, ",") {
		t.Fatalf("malformed-cursor claim read = %s, want the canonical start", got)
	}
	if !strings.Contains(logs.String(), "claim rotation cursor malformed") {
		t.Fatalf("logs missing the malformed-cursor warning:\n%s", logs.String())
	}
}

// TestCollectReportUnreadableCursorFallsBackWithWarning proves an
// unreadable cursor (the path is a directory, so the read fails with a
// non-not-exist error) degrades to the canonical start on its own log
// line, distinct from the malformed-content warning above.
func TestCollectReportUnreadableCursorFallsBackWithWarning(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: dir}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: rotationServices, ClaimRotation: rotation,
	}
	path, _ := rotationCursorPath(config)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatalf("MkdirAll(cursor path) = %v", err)
	}
	var logs bytes.Buffer
	read, _ := rotationBudgetClaim(t, rotation, 0, &logs)
	if got := strings.Join(read, ","); got != strings.Join(rotationServices, ",") {
		t.Fatalf("unreadable-cursor claim read = %s, want the canonical start", got)
	}
	if !strings.Contains(logs.String(), "claim rotation cursor unreadable") {
		t.Fatalf("logs missing the unreadable-cursor warning:\n%s", logs.String())
	}
}

// TestCollectReportFullSuccessResetsCursor proves a claim that reads
// everything resets the cursor to the canonical first pair.
func TestCollectReportFullSuccessResetsCursor(t *testing.T) {
	t.Parallel()

	rotation := ClaimRotationConfig{Scope: "scope-1", StateDir: t.TempDir()}
	rotationBudgetClaim(t, rotation, 3, nil) // cursor resumes at svc-d

	rotation.Seed = "claim-2"
	readFull, skippedFull := rotationBudgetClaim(t, rotation, 0, nil)
	if len(skippedFull) != 0 || len(readFull) != len(rotationServices) {
		t.Fatalf("full claim read = %v skipped = %v, want everything read", readFull, skippedFull)
	}
	if readFull[0] != "svc-d" {
		t.Fatalf("full claim read = %v, want it to start at the cursor svc-d", readFull)
	}

	rotation.Seed = "claim-3"
	readThird, _ := rotationBudgetClaim(t, rotation, 3, nil)
	if len(readThird) == 0 || readThird[0] != "svc-a" {
		t.Fatalf("third claim read = %v, want a reset to the canonical first pair svc-a", readThird)
	}
}

// TestCollectReportSinglePairWritesNoCursor proves single-pair scopes
// never create cursor files.
func TestCollectReportSinglePairWritesNoCursor(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	c := Collector{LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: verifiedIdentity, Loaders: map[string]Loader{
		"svc-a": func(_ context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "svc-a", Name: "svc-a"}}, nil
		},
	}}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"svc-a"},
		ClaimRotation: ClaimRotationConfig{Scope: "scope-1", Seed: "claim-1", StateDir: dir},
	}
	if _, err := c.CollectReport(context.Background(), config); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(state) = %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("state dir entries = %v, want no cursor file for a single pair", entries)
	}
}

// seededMultiRegionClaim runs one full multi-region claim whose seed lands
// on the wanted canonical offset and returns the pairs attempted plus the
// regions LoadConfig was called for (one entry per openRegion).
func seededMultiRegionClaim(t *testing.T, regions, services []string, wantOffset int, load func(pair string) ([]collector.Record, error)) (attempted, opened []string) {
	t.Helper()
	config := Config{
		AccountID: "111122223333", Regions: regions, Services: services,
		ClaimRotation: ClaimRotationConfig{Scope: "scope-1"},
	}
	pairs := canonicalPairs(config)
	scopeKey := rotationScopeKey(config)
	seed := ""
	for i := 0; i < 2000 && seed == ""; i++ {
		candidate := fmt.Sprintf("generation-%d", i)
		if seedRotationOffset(scopeKey, candidate, len(pairs)) == wantOffset {
			seed = candidate
		}
	}
	if seed == "" {
		t.Fatalf("no seed hashes to offset %d", wantOffset)
	}
	config.ClaimRotation.Seed = seed
	loaders := map[string]Loader{}
	for _, service := range services {
		loaders[service] = func(_ context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			pair := service + "@" + cfg.Region
			attempted = append(attempted, pair)
			return load(pair)
		}
	}
	c := Collector{LoadConfig: fakeConfig(&opened), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	if _, err := c.CollectReport(context.Background(), config); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	return attempted, opened
}

// TestCollectReportMultiRegionWrapOpensRegionOnce proves a wrapped
// multi-region order opens each region once, reads account-global
// services once in the first configured region, and still covers every
// canonical pair.
func TestCollectReportMultiRegionWrapOpensRegionOnce(t *testing.T) {
	t.Parallel()

	// Canonical: a@e1, iam@e1, b@e1, a@w2, b@w2. Offset 3 wraps to w2 first.
	attempted, opened := seededMultiRegionClaim(t,
		[]string{"us-east-1", "us-west-2"}, []string{"svc-a", "iam", "svc-b"}, 3,
		func(pair string) ([]collector.Record, error) {
			return []collector.Record{{ID: pair, Name: pair}}, nil
		})
	if got := strings.Join(attempted, ","); got != "svc-a@us-west-2,svc-b@us-west-2,svc-a@us-east-1,iam@us-east-1,svc-b@us-east-1" {
		t.Fatalf("wrapped claim attempted = %s, want the w2 run first and iam once in us-east-1", got)
	}
	if got := strings.Join(opened, ","); got != "us-west-2,us-east-1" {
		t.Fatalf("opened regions = %s, want each region opened exactly once", got)
	}
}

// TestCollectReportWrappedThrottleRetriesAtLastRegionRun proves a pair
// throttled in a region's early partial run retries only after that
// region's last run, not immediately with no cool-down.
func TestCollectReportWrappedThrottleRetriesAtLastRegionRun(t *testing.T) {
	t.Parallel()

	// Canonical: a@e1, b@e1, c@e1, a@w2, b@w2, c@w2. Offset 4 gives
	// b@w2, c@w2, a@e1, b@e1, c@e1, a@w2: w2 is split across two runs.
	throttled := false
	attempted, _ := seededMultiRegionClaim(t,
		[]string{"us-east-1", "us-west-2"}, []string{"svc-a", "svc-b", "svc-c"}, 4,
		func(pair string) ([]collector.Record, error) {
			if pair == "svc-b@us-west-2" && !throttled {
				throttled = true
				return nil, errThrottled
			}
			return []collector.Record{{ID: pair, Name: pair}}, nil
		})
	want := "svc-b@us-west-2,svc-c@us-west-2,svc-a@us-east-1,svc-b@us-east-1,svc-c@us-east-1,svc-a@us-west-2,svc-b@us-west-2"
	if got := strings.Join(attempted, ","); got != want {
		t.Fatalf("wrapped claim attempted = %s, want the svc-b@us-west-2 retry after the last w2 run: %s", got, want)
	}
}

// TestReadPostureTailsRunsInRegionNameOrder proves posture tails read in
// alphabetical region order whatever order the rotated service pass
// queued them in. An expired deadline cuts each posture read before any
// AWS call, so the order is observable from the posture read log lines.
func TestReadPostureTailsRunsInRegionNameOrder(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	c := Collector{Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Minute))
	defer cancel()
	outcome := newEmptyOutcome()
	outcome.postureTails = []postureTail{
		{region: "us-west-2"}, {region: "eu-west-1"}, {region: "us-east-1"},
	}
	readers := map[string]regionReader{"us-west-2": {}, "eu-west-1": {}, "us-east-1": {}}
	if err := c.readPostureTails(ctx, &outcome, Config{AccountID: "111122223333"}, readers); err != nil {
		t.Fatalf("readPostureTails error = %v", err)
	}
	var order []string
	for _, line := range logLines(t, &logs) {
		if line["msg"] == "posture read" {
			region, ok := line["region"].(string)
			if !ok {
				t.Fatalf("posture read line region = %v, want a string", line["region"])
			}
			order = append(order, region)
		}
	}
	sorted := append([]string{}, order...)
	sort.Strings(sorted)
	if strings.Join(order, ",") != strings.Join(sorted, ",") || len(order) != 3 {
		t.Fatalf("posture read order = %v, want alphabetical region order", order)
	}
}
