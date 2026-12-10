// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// TestAssumeScopeRoleProductionClientAppliesAdaptiveRetry drives the exported
// AssumeScopeRole, which builds its own STS client with sts.NewFromConfig, at
// a stub endpoint that always throttles (AWS_ENDPOINT_URL_STS, as the IRSA
// test does). The hit count proves the production client retries under the
// effective adaptive policy from retry.max_attempts, not the SDK's 3-attempt
// standard default or the collector's 10-attempt default. The test mutates the process environment, so it is not
// parallel.
func TestAssumeScopeRoleProductionClientAppliesAdaptiveRetry(t *testing.T) {
	isolateAWSEnv(t)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusBadRequest)
		if _, err := io.WriteString(w, stubThrottleResponse); err != nil {
			t.Errorf("write throttle response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKID")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "SECRET")

	const attempts = 2
	ctx := t.Context()
	base, settings, err := loadAmbientRetryConfig(ctx, "us-east-1", RetryConfig{MaxAttempts: attempts}, zeroBackoff)
	if err != nil {
		t.Fatalf("loadAmbientRetryConfig error = %v", err)
	}
	if settings.mode != aws.RetryModeAdaptive {
		t.Fatalf("retry mode = %q, want adaptive", settings.mode)
	}
	started := time.Now()
	_, err = AssumeScopeRole(ctx, base, "arn:aws:iam::111122223333:role/scope", "external-id")
	if err == nil {
		t.Fatal("AssumeScopeRole error = nil, want the throttled exchange to fail after its attempts")
	}
	if got := hits.Load(); got != attempts {
		t.Fatalf("STS hits = %d, want exactly %d (retry.max_attempts on the production STS client)", got, attempts)
	}
	// zeroBackoff removes the standard retryer's sleeps, so only the adaptive
	// rate limiter can slow the second attempt (its rate floors at 0.5 requests/s, so the wait is on the order of a second).
	if elapsed := time.Since(started); elapsed < 200*time.Millisecond {
		t.Fatalf("exchange took %s, want the adaptive rate limiter to pace the retry (>= 200ms)", elapsed)
	}
}
