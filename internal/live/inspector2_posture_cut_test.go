// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/smithy-go"
)

// TestCutPostureClassifiesByTheClaimContext proves the claim context decides
// what stopped a posture stream: an expired deadline truncates whatever the
// interrupted call reported, and only a canceled claim fails.
func TestCutPostureClassifiesByTheClaimContext(t *testing.T) {
	t.Parallel()

	expired := newExpiringContext()
	expired.expire()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	canceledCall := fmt.Errorf("inspector2 list findings: %w", &smithy.CanceledError{Err: context.Canceled})

	for _, tc := range []struct {
		name         string
		ctx          context.Context
		err          error
		stop, reason string
		fails        bool
	}{
		{
			name: "deadline over a canceled call", ctx: expired, err: canceledCall,
			stop: "claim_deadline", reason: "FINDINGS_CLAIM_BUDGET_TRUNCATED",
		},
		{name: "canceled claim", ctx: canceled, err: context.DeadlineExceeded, fails: true},
		{
			name: "canceled call under a live claim", ctx: context.Background(), err: canceledCall,
			stop: "read_error", reason: "FINDINGS_READ_ERROR_TRUNCATED",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cut, err := cutPosture(tc.ctx, postureStreamFindings, tc.err)
			if tc.fails {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cutPosture error = %v, want context.Canceled", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("cutPosture error = %v, want a truncation", err)
			}
			if cut.stopReason != tc.stop || cut.reason != tc.reason {
				t.Errorf("cut = %s/%s, want %s/%s", cut.stopReason, cut.reason, tc.stop, tc.reason)
			}
		})
	}
}
