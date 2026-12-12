// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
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
