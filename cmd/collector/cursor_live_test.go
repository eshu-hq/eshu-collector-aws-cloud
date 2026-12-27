// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// liveCursorClaim runs one live claim through the production collect and
// cursor decision with a host cursor model, failing sqs with sqsErr when
// set and returning iamRecords from iam.
func liveCursorClaim(t *testing.T, host *cursorHost, iamRecords []collector.Record, sqsErr error) (sdk.Result, *scopecursor.Update) {
	t.Helper()
	reader := live.Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) { return aws.Config{Region: region}, nil },
		VerifyIdentity: func(context.Context, aws.Config) (live.VerifiedIdentity, error) {
			return live.VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, nil
		},
		Loaders: map[string]live.Loader{
			"iam": func(context.Context, aws.Config, live.VerifiedIdentity) ([]collector.Record, error) {
				return iamRecords, nil
			},
			"sqs": func(context.Context, aws.Config, live.VerifiedIdentity) ([]collector.Record, error) {
				if sqsErr != nil {
					return nil, sqsErr
				}
				return []collector.Record{{ID: "arn:queue", Name: "queue"}}, nil
			},
		},
	}
	plan := stdioPlan{
		claim: demoClaim(),
		live: live.Config{
			AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"iam", "sqs"},
			Limits: collector.DefaultResourceUse(), SourceURI: "aws://111122223333",
			Retry: live.RetryConfig{MaxAttempts: 1, MaxBackoffSeconds: 1},
		},
		liveMode: true,
	}
	plan.claim.GenerationID = "generation-" + time.Now().UTC().Format("150405.000000000")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	result, _, err := collectLiveWith(ctx, plan, func(string) (string, bool) { return "", false }, reader)
	if err != nil {
		t.Fatalf("collectLiveWith error = %v", err)
	}
	cursor := hostCursor{}
	if host.stored != nil {
		cursor = hostCursor{found: true, state: scopecursor.State{CursorValue: host.stored.CursorValue, Metadata: host.stored.Metadata}}
	}
	out, update := applyHostCursor(result, cursor, cursorConfigFingerprint(plan), time.Now().UTC(), io.Discard)
	if update != nil {
		if update.Hold {
			t.Fatalf("live %s result emitted hold; ruling forbids hold on a committed result", out.State)
		}
		host.stored = update
	}
	return out, update
}

// The arbiter-required sequence: a clean claim arms digest D1; a partial
// claim (sqs fails, iam observes R deleted) commits and must advance the
// unconfirmed sentinel; a clean claim with R recreated digests to D1 again
// and must emit in full instead of confirming the partial generation.
func TestLiveCursorPartialThenRecreatedFullEmits(t *testing.T) {
	t.Parallel()

	recordR := collector.Record{ID: "arn:role/r", Name: "r"}
	recordX := collector.Record{ID: "arn:role/x", Name: "x"}
	for name, sqsErr := range map[string]error{
		"deadline":  context.DeadlineExceeded,
		"throttled": &smithy.GenericAPIError{Code: "ThrottlingException", Message: "rate exceeded"},
	} {
		host := &cursorHost{}
		first, armed := liveCursorClaim(t, host, []collector.Record{recordR, recordX}, nil)
		if first.State != sdk.ResultComplete || armed == nil || armed.CursorValue == collector.ScopeCursorUnconfirmed {
			t.Fatalf("%s claim 1 = %s, cursor %+v; want clean complete armed with a real digest", name, first.State, armed)
		}
		again, confirmed := liveCursorClaim(t, host, []collector.Record{recordR, recordX}, nil)
		if again.State != sdk.ResultUnchanged || confirmed != nil {
			t.Fatalf("%s identical claim = %s, cursor %+v; want unchanged with no cursor (live digest must be deterministic)", name, again.State, confirmed)
		}

		partial, sentinel := liveCursorClaim(t, host, []collector.Record{recordX}, sqsErr)
		if partial.State != sdk.ResultPartial || len(partial.Facts) == 0 {
			t.Fatalf("%s claim 2 = %s with %d facts, want a committed partial", name, partial.State, len(partial.Facts))
		}
		if sentinel == nil || sentinel.CursorValue != collector.ScopeCursorUnconfirmed {
			t.Fatalf("%s claim 2 cursor = %+v, want the unconfirmed sentinel advance", name, sentinel)
		}

		third, rearmed := liveCursorClaim(t, host, []collector.Record{recordR, recordX}, nil)
		if third.State != sdk.ResultComplete || len(third.Facts) == 0 {
			t.Fatalf("%s claim 3 = %s with %d facts, want a full emit over the partial generation", name, third.State, len(third.Facts))
		}
		if rearmed == nil || rearmed.CursorValue != armed.CursorValue {
			t.Fatalf("%s claim 3 cursor = %+v, want the re-armed D1 %q (the hazard the sentinel closes)", name, rearmed, armed.CursorValue)
		}
	}
}

// Claim-budget rotation changes only the read order, so two clean claims
// whose rotation seeds start at different service-region pairs must produce
// the same cursor digest: the digest is over canonical order, not read order.
func TestLiveCursorDigestIgnoresRotationOrder(t *testing.T) {
	t.Parallel()

	run := func(seed string) (sdk.Result, string) {
		var order []string
		loader := func(name string) live.Loader {
			return func(_ context.Context, cfg aws.Config, _ live.VerifiedIdentity) ([]collector.Record, error) {
				order = append(order, name+"/"+cfg.Region)
				return []collector.Record{{ID: "arn:" + name + ":" + cfg.Region, Name: name}}, nil
			}
		}
		reader := live.Collector{
			LoadConfig: func(_ context.Context, region string) (aws.Config, error) { return aws.Config{Region: region}, nil },
			VerifyIdentity: func(context.Context, aws.Config) (live.VerifiedIdentity, error) {
				return live.VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, nil
			},
			Loaders: map[string]live.Loader{"iam": loader("iam"), "sqs": loader("sqs"), "sns": loader("sns")},
		}
		plan := stdioPlan{claim: demoClaim(), liveMode: true, live: live.Config{
			AccountID: "111122223333", Regions: []string{"us-east-1", "us-west-2"}, Services: []string{"iam", "sns", "sqs"},
			Limits: collector.DefaultResourceUse(), SourceURI: "aws://111122223333",
			ClaimRotation: live.ClaimRotationConfig{Scope: "scope\x00aws-cloud-primary", Seed: seed, WorkKey: seed},
		}}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		result, _, err := collectLiveWith(ctx, plan, func(string) (string, bool) { return "", false }, reader)
		if err != nil {
			t.Fatalf("collectLiveWith(seed %q) error = %v", seed, err)
		}
		return result, strings.Join(order, ",")
	}
	base, baseOrder := run("seed-0")
	for i := 1; i < 64; i++ {
		other, otherOrder := run(fmt.Sprintf("seed-%d", i))
		if otherOrder == baseOrder {
			continue
		}
		for _, result := range []sdk.Result{base, other} {
			if !collector.ScopeCursorClean(result.State, result.Statuses, result.Facts) {
				t.Fatalf("rotated claim is not clean: %s", result.State)
			}
		}
		a, errA := collector.ScopeCursorDigest(base.Facts)
		b, errB := collector.ScopeCursorDigest(other.Facts)
		if errA != nil || errB != nil || a != b {
			t.Fatalf("read orders %q vs %q gave digests %q vs %q (%v, %v); want identical", baseOrder, otherOrder, a, b, errA, errB)
		}
		return
	}
	t.Fatalf("no seed changed the read order from %q; rotation not exercised", baseOrder)
}
