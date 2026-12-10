// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestRunCollectWithTimeoutCancelsWorkContext proves the wall-time wrapper
// hands the work a context bounded by the claim timeout and cancels it when
// the bound is breached, so in-flight AWS reads stop instead of leaking.
func TestRunCollectWithTimeoutCancelsWorkContext(t *testing.T) {
	t.Parallel()

	canceled := make(chan struct{})
	sawDeadline := make(chan bool, 1)
	bounds := collector.DefaultResourceUse()
	bounds.ClaimTimeoutSeconds = 1
	started := time.Now()
	_, _, err := runCollectWithTimeout(func(ctx context.Context) (sdk.Result, string, error) {
		deadline, ok := ctx.Deadline()
		sawDeadline <- ok && deadline.Sub(started) <= 2*time.Second
		<-ctx.Done()
		close(canceled)
		return sdk.Result{}, "", ctx.Err()
	}, bounds)
	if err == nil || !strings.Contains(err.Error(), "wall-time bound of 1 seconds exceeded") {
		t.Fatalf("runCollectWithTimeout(slow) error = %v, want wall-time bound failure", err)
	}
	if !<-sawDeadline {
		t.Fatal("work context carried no deadline within the claim timeout")
	}
	select {
	case <-canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("work context was not canceled after the wall-time bound")
	}
}

// TestLiveCollectionDeadline proves the collection deadline is the earlier
// of the wall-time bound and the claim deadline, minus the reserve of
// max(10s, 10% of the claim timeout) kept for building and emitting facts.
func TestLiveCollectionDeadline(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name     string
		hard     time.Time
		claim    time.Time
		timeout  int
		wantFrom time.Time
		wantSub  time.Duration
	}{
		{"default timeout, reserve is 10 percent", start.Add(300 * time.Second), time.Time{}, 300, start, 270 * time.Second},
		{"short timeout, reserve floors at 10s", start.Add(60 * time.Second), time.Time{}, 60, start, 50 * time.Second},
		{"large timeout, reserve scales", start.Add(1000 * time.Second), time.Time{}, 1000, start, 900 * time.Second},
		{"earlier claim deadline wins", start.Add(300 * time.Second), start.Add(100 * time.Second), 300, start, 70 * time.Second},
		{"later claim deadline ignored", start.Add(300 * time.Second), start.Add(time.Hour), 300, start, 270 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := liveCollectionDeadline(tc.hard, tc.claim, tc.timeout)
			if want := tc.wantFrom.Add(tc.wantSub); !got.Equal(want) {
				t.Fatalf("liveCollectionDeadline = %s, want %s", got, want)
			}
		})
	}
}

// TestCollectLiveBoundsLoadersAndCommitsPartial proves the live path gives
// the loaders a context carrying the collection deadline and still returns a
// partial result (not an error) when one service fails.
func TestCollectLiveBoundsLoadersAndCommitsPartial(t *testing.T) {
	t.Parallel()

	var loaderDeadline time.Time
	reader := live.Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) { return aws.Config{Region: region}, nil },
		VerifyIdentity: func(context.Context, aws.Config) (live.VerifiedIdentity, error) {
			return live.VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, nil
		},
		Loaders: map[string]live.Loader{
			"iam": func(ctx context.Context, _ aws.Config, _ live.VerifiedIdentity) ([]collector.Record, error) {
				loaderDeadline, _ = ctx.Deadline()
				return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
			},
			"sqs": func(context.Context, aws.Config, live.VerifiedIdentity) ([]collector.Record, error) {
				return nil, context.DeadlineExceeded
			},
		},
	}
	plan := stdioPlan{
		claim: demoClaim(),
		live: live.Config{
			AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"iam", "sqs"},
			Limits: collector.DefaultResourceUse(), SourceURI: "aws://111122223333",
		},
	}
	// The host claim deadline lands before the 300s wall-time bound, so it must
	// be the one the loaders see, less the 30s reserve (10% of 300s).
	now := time.Now()
	plan.claim.Deadline = now.Add(100 * time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), now.Add(300*time.Second))
	defer cancel()
	result, _, err := collectLiveWith(ctx, plan, func(string) (string, bool) { return "", false }, reader)
	if err != nil {
		t.Fatalf("collectLiveWith error = %v, want a partial result", err)
	}
	if result.State != sdk.ResultPartial {
		t.Fatalf("State = %q, want partial", result.State)
	}
	if want := plan.claim.Deadline.Add(-30 * time.Second); !loaderDeadline.Equal(want) {
		t.Fatalf("loader deadline = %s, want the claim deadline minus the 30s reserve, %s", loaderDeadline, want)
	}
}
