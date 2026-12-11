// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestCollectReportDeadlineDuringOpenRegionReturnsPartial proves the claim
// deadline expiring while a later region's identity check is in flight
// degrades that region to ClaimBudgetExhausted warnings and keeps the first
// region's facts, instead of failing the whole claim with the context error.
func TestCollectReportDeadlineDuringOpenRegionReturnsPartial(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	var regions []string
	read := map[string]int{}
	loaders := map[string]Loader{}
	for _, service := range []string{"sqs", "sns"} {
		loaders[service] = func(_ context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			read[service+"/"+cfg.Region]++
			return []collector.Record{{ID: "arn:" + service, Name: service}}, nil
		}
	}
	c := Collector{
		LoadConfig: fakeConfig(&regions),
		VerifyIdentity: func(ctx context.Context, cfg aws.Config) (VerifiedIdentity, error) {
			if cfg.Region != "us-west-2" {
				return verifiedIdentity(ctx, cfg)
			}
			// The deadline lands while the second region's STS check is
			// in flight; the check unblocks with the context error.
			cancel(context.DeadlineExceeded)
			<-ctx.Done()
			return VerifiedIdentity{}, ctx.Err()
		},
		Loaders: loaders,
	}
	config := Config{AccountID: "111122223333", Regions: []string{"us-east-1", "us-west-2"}, Services: []string{"sqs", "sns"}}
	outcome, err := c.CollectReport(ctx, config)
	if err != nil {
		t.Fatalf("CollectReport error = %v, want a partial outcome when the deadline hits openRegion", err)
	}
	if read["sqs/us-east-1"] != 1 || read["sns/us-east-1"] != 1 || len(read) != 2 {
		t.Fatalf("reads = %v, want only the first region read", read)
	}
	codes := map[string]string{}
	for _, w := range outcome.WarningObservations {
		if w.Boundary.Region != "us-west-2" || w.WarningKind != "loader_failed" || w.ErrorClass != "network_timeout" ||
			w.Attributes["effect"] != "loader-failed" {
			t.Fatalf("warning = %+v, want only us-west-2 loader_failed/network_timeout/loader-failed", w)
		}
		code, ok := w.Attributes["error_code"].(string)
		if !ok {
			t.Fatalf("warning = %+v, want a string error_code", w)
		}
		codes[w.Boundary.ServiceKind] = code
	}
	if len(codes) != 2 || codes["sqs"] != "ClaimBudgetExhausted" || codes["sns"] != "ClaimBudgetExhausted" {
		t.Fatalf("us-west-2 warning codes = %v, want sqs and sns ClaimBudgetExhausted", codes)
	}
	if outcome.readNothing() {
		t.Fatal("outcome read nothing, want the first region's facts kept")
	}
}
