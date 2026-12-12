// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// threePairServices is the minimal rotation fixture: with a budget of two
// reads the first work item reads [svc-a svc-b] and owes svc-c.
var threePairServices = []string{"svc-a", "svc-b", "svc-c"}

// threePairClaimOptions selects one failure shape for threePairClaim:
// failFast fails every pair at once with budget left, expired cancels the
// context before any loader runs, and budgetReads cancels the context
// after that many successful reads (the spent-budget shape).
type threePairClaimOptions struct {
	budgetReads int
	failFast    bool
	expired     bool
}

// threePairClaim runs one claim over threePairServices and returns the
// loader invocation order and the successful reads. A read-nothing
// failure is an allowed outcome; its cursor write is what the tests here
// observe through the next claim's start.
func threePairClaim(t *testing.T, rotation ClaimRotationConfig, opts threePairClaimOptions) (attempted, read []string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if opts.expired {
		cancel()
	}
	loaders := map[string]Loader{}
	for _, service := range threePairServices {
		loaders[service] = func(_ context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			attempted = append(attempted, service)
			if opts.failFast {
				return nil, errors.New("loader failed fast")
			}
			read = append(read, service)
			if opts.budgetReads > 0 && len(read) == opts.budgetReads {
				cancel()
			}
			return []collector.Record{{ID: service, Name: service}}, nil
		}
	}
	c := Collector{LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: threePairServices, ClaimRotation: rotation,
	}
	if _, err := c.CollectReport(ctx, config); err != nil && !strings.Contains(err.Error(), "read nothing") {
		t.Fatalf("CollectReport error = %v", err)
	}
	return attempted, read
}

// owedPairSetup runs work-1 with a budget of two reads, so it commits
// [svc-a svc-b] and owes svc-c to the next work item.
func owedPairSetup(t *testing.T, dir string) {
	t.Helper()
	first := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-1", StateDir: dir}
	_, readFirst := threePairClaim(t, first, threePairClaimOptions{budgetReads: 2})
	if got := strings.Join(readFirst, ","); got != "svc-a,svc-b" {
		t.Fatalf("work-1 read = %s, want svc-a,svc-b owing svc-c", got)
	}
}

// TestCollectReportFastFailReadNothingRetryReusesStart proves the
// advance-past-start exception needs a read the deadline actually cut:
// work-2 attempt 1 fails fast on every pair with budget left, so its
// read-nothing failure must keep the same-work pin. Attempt 2 then
// starts at the owed svc-c instead of skipping it a second consecutive
// committed claim.
func TestCollectReportFastFailReadNothingRetryReusesStart(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	owedPairSetup(t, dir)

	attempt1 := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-2", Seed: "work-2-attempt-1", StateDir: dir}
	attemptedFirst, readFirst := threePairClaim(t, attempt1, threePairClaimOptions{failFast: true})
	if len(attemptedFirst) == 0 || attemptedFirst[0] != "svc-c" {
		t.Fatalf("work-2 attempt 1 attempted = %v, want a start at the owed svc-c", attemptedFirst)
	}
	if len(readFirst) != 0 {
		t.Fatalf("work-2 attempt 1 read = %v, want nothing read (every pair failed fast)", readFirst)
	}

	attempt2 := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-2", Seed: "work-2-attempt-2", StateDir: dir}
	_, readRetry := threePairClaim(t, attempt2, threePairClaimOptions{budgetReads: 2})
	if got := strings.Join(readRetry, ","); got != "svc-c,svc-a" {
		t.Fatalf("work-2 attempt 2 read = %s, want svc-c,svc-a (the pinned start), not an advance to svc-a,svc-b", got)
	}
}

// hungRegionClaim runs one claim over svc-a in us-east-1 and eu-west-1,
// where eu-west-1's identity check hangs until the claim context is done,
// and returns the regions actually read.
func hungRegionClaim(t *testing.T, rotation ClaimRotationConfig) (read []string) {
	t.Helper()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	loaders := map[string]Loader{
		"svc-a": func(_ context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			read = append(read, cfg.Region)
			return []collector.Record{{ID: "svc-a/" + cfg.Region, Name: "svc-a"}}, nil
		},
	}
	c := Collector{
		LoadConfig: fakeConfig(&[]string{}),
		VerifyIdentity: func(ctx context.Context, cfg aws.Config) (VerifiedIdentity, error) {
			if cfg.Region != "eu-west-1" {
				return verifiedIdentity(ctx, cfg)
			}
			cancel(context.DeadlineExceeded)
			<-ctx.Done()
			return VerifiedIdentity{}, ctx.Err()
		},
		Loaders: loaders,
	}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1", "eu-west-1"},
		Services: []string{"svc-a"}, ClaimRotation: rotation,
	}
	if _, err := c.CollectReport(ctx, config); err != nil && !strings.Contains(err.Error(), "read nothing") {
		t.Fatalf("CollectReport error = %v", err)
	}
	return read
}

// TestCollectReportHungRegionOpenAdvancesPastStart proves the
// advance-past-start exception also fires when the deadline cuts a
// region open, not just a read: claim 1 reads us-east-1 and owes the
// hung eu-west-1, claim 2 spends its whole budget opening eu-west-1
// and reads nothing, and claim 3 must advance past eu-west-1 and read
// us-east-1 again instead of wedging on the hung region forever. Each
// claim is a new work item, so no same-work pin applies.
func TestCollectReportHungRegionOpenAdvancesPastStart(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	claim := func(work string) []string {
		rotation := ClaimRotationConfig{Scope: "scope-1", WorkKey: work, StateDir: dir}
		return hungRegionClaim(t, rotation)
	}
	if got := strings.Join(claim("work-1"), ","); got != "us-east-1" {
		t.Fatalf("claim 1 read = %s, want us-east-1 owing the hung eu-west-1", got)
	}
	if got := claim("work-2"); len(got) != 0 {
		t.Fatalf("claim 2 read = %v, want nothing (budget spent opening eu-west-1)", got)
	}
	if got := strings.Join(claim("work-3"), ","); got != "us-east-1" {
		t.Fatalf("claim 3 read = %s, want us-east-1 (advanced past the hung eu-west-1)", got)
	}
}

// hungRegionMultiClaim runs one claim over threePairServices in
// us-east-1 and eu-west-1, where eu-west-1's identity check hangs
// until the claim context is done, and returns the service/region
// pairs actually read.
func hungRegionMultiClaim(t *testing.T, rotation ClaimRotationConfig) (read []string) {
	t.Helper()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	loaders := map[string]Loader{}
	for _, service := range threePairServices {
		loaders[service] = func(_ context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			read = append(read, service+"/"+cfg.Region)
			return []collector.Record{{ID: service + "/" + cfg.Region, Name: service}}, nil
		}
	}
	c := Collector{
		LoadConfig: fakeConfig(&[]string{}),
		VerifyIdentity: func(ctx context.Context, cfg aws.Config) (VerifiedIdentity, error) {
			if cfg.Region != "eu-west-1" {
				return verifiedIdentity(ctx, cfg)
			}
			cancel(context.DeadlineExceeded)
			<-ctx.Done()
			return VerifiedIdentity{}, ctx.Err()
		},
		Loaders: loaders,
	}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1", "eu-west-1"},
		Services: threePairServices, ClaimRotation: rotation,
	}
	if _, err := c.CollectReport(ctx, config); err != nil && !strings.Contains(err.Error(), "read nothing") {
		t.Fatalf("CollectReport error = %v", err)
	}
	return read
}

// TestCollectReportHungRegionOpenAdvancesPastWholeRegion proves a
// read-nothing claim cut while opening its start region advances past
// the whole hung region, not one pair: claim 1 reads us-east-1 and
// owes eu-west-1, claim 2 spends its whole budget opening eu-west-1
// and reads nothing, and claim 3 must read the healthy us-east-1 at
// once instead of losing one claim per eu-west-1 service (svc-b,
// then svc-c) before reaching it. Each claim is a new work item, so
// no same-work pin applies.
func TestCollectReportHungRegionOpenAdvancesPastWholeRegion(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	claim := func(work string) []string {
		rotation := ClaimRotationConfig{Scope: "scope-1", WorkKey: work, StateDir: dir}
		return hungRegionMultiClaim(t, rotation)
	}
	wantHealthy := "svc-a/us-east-1,svc-b/us-east-1,svc-c/us-east-1"
	if got := strings.Join(claim("work-1"), ","); got != wantHealthy {
		t.Fatalf("claim 1 read = %s, want %s owing the hung eu-west-1", got, wantHealthy)
	}
	if got := claim("work-2"); len(got) != 0 {
		t.Fatalf("claim 2 read = %v, want nothing (budget spent opening eu-west-1)", got)
	}
	if got := strings.Join(claim("work-3"), ","); got != wantHealthy {
		t.Fatalf("claim 3 read = %s, want %s (advanced past the whole hung eu-west-1)", got, wantHealthy)
	}
}

// TestCollectReportHungRegionOpenSingleRegionFallback proves the
// single-region fallback of the whole-region advance: when every pair
// shares the hung region there is no other region to jump to, so the
// read-nothing cursor must carry no work identity ("-") and resume at
// order[1] (svc-b), one pair past the start. Asserting the cursor
// file directly pins the fallback: resuming at order[0] would retry
// svc-a behind the same hung open on every attempt.
func TestCollectReportHungRegionOpenSingleRegionFallback(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	services := []string{"svc-a", "svc-b"}
	rotation := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-1", StateDir: dir}
	config := Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: services, ClaimRotation: rotation,
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	var attempted []string
	loaders := map[string]Loader{}
	for _, service := range services {
		loaders[service] = func(_ context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			attempted = append(attempted, service)
			return []collector.Record{{ID: service, Name: service}}, nil
		}
	}
	c := Collector{
		LoadConfig: fakeConfig(&[]string{}),
		VerifyIdentity: func(ctx context.Context, _ aws.Config) (VerifiedIdentity, error) {
			cancel(context.DeadlineExceeded)
			<-ctx.Done()
			return VerifiedIdentity{}, ctx.Err()
		},
		Loaders: loaders,
	}
	if _, err := c.CollectReport(ctx, config); err == nil || !strings.Contains(err.Error(), "read nothing") {
		t.Fatalf("CollectReport error = %v, want a read-nothing failure", err)
	}
	if len(attempted) != 0 {
		t.Fatalf("attempted = %v, want no loader run behind the hung region open", attempted)
	}
	path, ok := rotationCursorPath(config)
	if !ok {
		t.Fatal("rotationCursorPath = not ok, want a state dir path")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path is the test's own cursor file
	if err != nil {
		t.Fatalf("ReadFile(cursor) = %v", err)
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 5 {
		t.Fatalf("cursor = %q, want five fields (work, start pair, next pair)", string(raw))
	}
	if fields[0] != "-" {
		t.Fatalf("cursor work field = %q, want %q so a same-work retry advances", fields[0], "-")
	}
	if got := fields[3] + "/" + fields[4]; got != "svc-b/us-east-1" {
		t.Fatalf("cursor next = %s, want svc-b/us-east-1 (order[1], the single-region fallback)", got)
	}
}

// TestCollectReportExpiredContextRetryReusesStart proves the same pin
// when the context was already expired before any loader ran: no read
// was cut in flight, so work-2 attempt 1 must not advance the cursor
// past the owed svc-c either.
func TestCollectReportExpiredContextRetryReusesStart(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	owedPairSetup(t, dir)

	attempt1 := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-2", Seed: "work-2-attempt-1", StateDir: dir}
	attemptedFirst, readFirst := threePairClaim(t, attempt1, threePairClaimOptions{expired: true})
	if len(attemptedFirst) != 0 || len(readFirst) != 0 {
		t.Fatalf("work-2 attempt 1 attempted = %v read = %v, want no loader run under an expired context", attemptedFirst, readFirst)
	}

	attempt2 := ClaimRotationConfig{Scope: "scope-1", WorkKey: "work-2", Seed: "work-2-attempt-2", StateDir: dir}
	_, readRetry := threePairClaim(t, attempt2, threePairClaimOptions{budgetReads: 2})
	if got := strings.Join(readRetry, ","); got != "svc-c,svc-a" {
		t.Fatalf("work-2 attempt 2 read = %s, want svc-c,svc-a (the pinned start), not an advance to svc-a,svc-b", got)
	}
}
