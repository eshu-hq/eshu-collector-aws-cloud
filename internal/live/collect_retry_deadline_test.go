// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestCollectReportRetryHittingDeadlineWarnsDeadlineExceeded proves the
// end-of-pass retry that is itself cut off by the claim deadline leaves
// exactly one warning that reports the deadline (not the first throttle) and
// carries the effect core's carry-forward keys on.
func TestCollectReportRetryHittingDeadlineWarnsDeadlineExceeded(t *testing.T) {
	t.Parallel()

	insp := &flakyLoader{failures: []error{errThrottled, fmt.Errorf("operation error Inspector2: ListFindings, %w", context.DeadlineExceeded)}}
	outcome, err := retryPassCollector(map[string]Loader{
		"inspector2": insp.load,
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}, nil).CollectReport(context.Background(), retryPassConfig("inspector2", "iam"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if insp.calls != 2 {
		t.Fatalf("inspector calls = %d, want the first read and one retry", insp.calls)
	}
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("observations = %+v, want exactly one warning", outcome.WarningObservations)
	}
	got := outcome.WarningObservations[0]
	if got.WarningKind != "loader_failed" || got.ErrorClass != "network_timeout" ||
		got.Attributes["error_code"] != "DeadlineExceeded" || got.Attributes["effect"] != "loader-failed" {
		t.Fatalf("warning = %+v, want loader_failed/network_timeout/DeadlineExceeded with effect loader-failed", got)
	}
}

// TestLoaderErrorClassDeadlineBeatsThrottle proves a chain that carries both
// an AWS throttling error and the claim deadline classifies as the deadline:
// the call was cut off, so retrying it as throttled would be wrong.
func TestLoaderErrorClassDeadlineBeatsThrottle(t *testing.T) {
	t.Parallel()

	chains := map[string]error{
		"joined":  errors.Join(errThrottled, context.DeadlineExceeded),
		"wrapped": fmt.Errorf("retry delay: %w: %w", context.DeadlineExceeded, errThrottled),
	}
	for name, err := range chains {
		class, code := loaderErrorClass(err)
		if class != "network_timeout" || code != "DeadlineExceeded" {
			t.Fatalf("%s: loaderErrorClass = %s/%s, want network_timeout/DeadlineExceeded", name, class, code)
		}
		if isThrottledFailure(err) {
			t.Fatalf("%s: a deadline-cut call must not be queued for the end-of-pass retry", name)
		}
	}
	if class, code := loaderErrorClass(errThrottled); class != "throttled" || code != "ThrottlingException" {
		t.Fatalf("plain throttle = %s/%s, want throttled/ThrottlingException", class, code)
	}
}
