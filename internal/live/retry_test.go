// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// applyRetry is a test helper wrapping applyRetryWithContext with a background
// context and the config's own region as fallback.
func applyRetry(cfg aws.Config, rc RetryConfig, backoff retry.BackoffDelayer) (aws.Config, retrySettings, error) {
	return applyRetryWithContext(context.Background(), cfg, cfg.Region, rc, backoff)
}

// retryConfigWith builds the host config map for a retry block.
func retryConfigWith(block map[string]any) map[string]any {
	return map[string]any{
		"target_scopes":    map[string]any{"account_id": "111122223333"},
		"allowed_regions":  []any{"us-east-1"},
		"allowed_services": []any{"iam"},
		"retry":            block,
	}
}

// TestParseConfigRetryDefaultsAndValues proves an absent retry block leaves
// both fields unset (the resolver then applies env or defaults) and valid
// values pass through unchanged.
func TestParseConfigRetryDefaultsAndValues(t *testing.T) {
	t.Parallel()

	absent := retryConfigWith(nil)
	delete(absent, "retry")
	parsed, err := ParseConfig(absent)
	if err != nil {
		t.Fatalf("ParseConfig(no retry) error = %v", err)
	}
	if parsed.Retry != (RetryConfig{}) {
		t.Fatalf("Retry = %+v, want zero value when the block is absent", parsed.Retry)
	}
	parsed, err = ParseConfig(retryConfigWith(map[string]any{"max_attempts": float64(20), "max_backoff_seconds": float64(1)}))
	if err != nil {
		t.Fatalf("ParseConfig(bounds) error = %v", err)
	}
	if parsed.Retry.MaxAttempts != 20 || parsed.Retry.MaxBackoffSeconds != 1 {
		t.Fatalf("Retry = %+v, want 20 attempts and 1s backoff", parsed.Retry)
	}
	parsed, err = ParseConfig(retryConfigWith(map[string]any{"max_attempts": float64(1)}))
	if err != nil || parsed.Retry.MaxAttempts != 1 || parsed.Retry.MaxBackoffSeconds != 0 {
		t.Fatalf("ParseConfig(one field) = %+v, %v; want only max_attempts set", parsed.Retry, err)
	}
}

// TestParseConfigRetryRejectsInvalid proves every out-of-range or malformed
// retry value fails closed with the offending key named.
func TestParseConfigRetryRejectsInvalid(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		block any
		want  string
	}{
		{"attempts zero", map[string]any{"max_attempts": float64(0)}, "retry.max_attempts"},
		{"attempts negative", map[string]any{"max_attempts": float64(-1)}, "retry.max_attempts"},
		{"attempts too high", map[string]any{"max_attempts": float64(21)}, "retry.max_attempts"},
		{"attempts fractional", map[string]any{"max_attempts": 2.5}, "retry.max_attempts"},
		{"attempts string", map[string]any{"max_attempts": "10"}, "retry.max_attempts"},
		{"backoff zero", map[string]any{"max_backoff_seconds": float64(0)}, "retry.max_backoff_seconds"},
		{"backoff too high", map[string]any{"max_backoff_seconds": float64(61)}, "retry.max_backoff_seconds"},
		{"backoff fractional", map[string]any{"max_backoff_seconds": 1.5}, "retry.max_backoff_seconds"},
		{"block not object", "fast", "retry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := retryConfigWith(nil)
			config["retry"] = tc.block
			_, err := ParseConfig(config)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseConfig error = %v, want rejection naming %q", err, tc.want)
			}
		})
	}
}

// TestResolveRetryDefaults proves the defaults: adaptive mode, 10 attempts,
// 20s max backoff.
func TestResolveRetryDefaults(t *testing.T) {
	t.Parallel()

	got, err := resolveRetrySettings(aws.Config{}, RetryConfig{})
	if err != nil {
		t.Fatalf("resolveRetrySettings error = %v", err)
	}
	if got.maxAttempts != 10 || got.mode != aws.RetryModeAdaptive || got.maxBackoff != 20*time.Second {
		t.Fatalf("settings = %+v, want 10 attempts, adaptive, 20s", got)
	}
}

// TestResolveRetryPrecedence proves config beats the SDK-resolved
// environment, which beats the defaults, per field.
func TestResolveRetryPrecedence(t *testing.T) {
	t.Parallel()

	env := aws.Config{RetryMaxAttempts: 7, RetryMode: aws.RetryModeStandard}
	got, err := resolveRetrySettings(env, RetryConfig{})
	if err != nil || got.maxAttempts != 7 || got.mode != aws.RetryModeStandard {
		t.Fatalf("env only = %+v, %v; want 7 attempts, standard", got, err)
	}
	got, err = resolveRetrySettings(env, RetryConfig{MaxAttempts: 15, MaxBackoffSeconds: 5})
	if err != nil || got.maxAttempts != 15 || got.mode != aws.RetryModeStandard || got.maxBackoff != 5*time.Second {
		t.Fatalf("config over env = %+v, %v; want 15 attempts, env mode kept, 5s", got, err)
	}
}

// TestResolveRetryRejectsOutOfRangeEnv proves an AWS_MAX_ATTEMPTS value
// outside 1..20 fails the claim and names its source.
func TestResolveRetryRejectsOutOfRangeEnv(t *testing.T) {
	t.Parallel()

	for _, value := range []int{-3, 21, 500} {
		_, err := resolveRetrySettings(aws.Config{RetryMaxAttempts: value}, RetryConfig{})
		if err == nil || !strings.Contains(err.Error(), "AWS_MAX_ATTEMPTS") {
			t.Fatalf("RetryMaxAttempts=%d error = %v, want rejection naming AWS_MAX_ATTEMPTS", value, err)
		}
	}
	// A valid config value masks the out-of-range env: config wins, so the
	// bad env value is never the effective one.
	if _, err := resolveRetrySettings(aws.Config{RetryMaxAttempts: 500}, RetryConfig{MaxAttempts: 5}); err != nil {
		t.Fatalf("config over bad env error = %v, want accepted", err)
	}
}

// TestRetryerIsAdaptiveWithJitteredCappedBackoff proves the default retryer
// is adaptive mode, honors the attempt ceiling, and its delays are jittered
// (not constant) and bounded by the configured max backoff.
func TestRetryerIsAdaptiveWithJitteredCappedBackoff(t *testing.T) {
	t.Parallel()

	cfg, settings, err := applyRetry(aws.Config{}, RetryConfig{MaxAttempts: 12, MaxBackoffSeconds: 4}, nil)
	if err != nil {
		t.Fatalf("applyRetry error = %v", err)
	}
	if cfg.RetryMaxAttempts != 12 || cfg.RetryMode != aws.RetryModeAdaptive || settings.maxAttempts != 12 {
		t.Fatalf("cfg attempts/mode = %d/%s, want 12/adaptive", cfg.RetryMaxAttempts, cfg.RetryMode)
	}
	retryer := cfg.Retryer()
	if _, ok := retryer.(*retry.AdaptiveMode); !ok {
		t.Fatalf("Retryer type = %T, want *retry.AdaptiveMode", retryer)
	}
	if retryer.MaxAttempts() != 12 {
		t.Fatalf("MaxAttempts = %d, want 12", retryer.MaxAttempts())
	}
	throttle := &smithy.GenericAPIError{Code: "ThrottlingException"}
	seen := map[time.Duration]bool{}
	var longest time.Duration
	for i := 0; i < 200; i++ {
		delay, err := retryer.RetryDelay(10, throttle)
		if err != nil {
			t.Fatalf("RetryDelay error = %v", err)
		}
		if delay < 0 || delay > 4*time.Second {
			t.Fatalf("RetryDelay = %s, want within the 4s cap", delay)
		}
		seen[delay] = true
		longest = max(longest, delay)
	}
	if len(seen) < 100 {
		t.Fatalf("only %d distinct delays in 200 draws, want jittered values", len(seen))
	}
	if longest <= time.Second {
		t.Fatalf("longest delay = %s at attempt 10, want exponential growth past the 1s base", longest)
	}
	for i := 0; i < 200; i++ {
		delay, err := retryer.RetryDelay(1, throttle)
		if err != nil || delay > time.Second {
			t.Fatalf("attempt 1 delay = %s, %v; want at most the 1s base", delay, err)
		}
	}
}

// TestRetryerHonorsEnvRetryMode proves AWS_RETRY_MODE=standard (resolved by
// the SDK into cfg.RetryMode) selects the standard retryer.
func TestRetryerHonorsEnvRetryMode(t *testing.T) {
	t.Parallel()

	cfg, _, err := applyRetry(aws.Config{RetryMode: aws.RetryModeStandard, RetryMaxAttempts: 4}, RetryConfig{}, nil)
	if err != nil {
		t.Fatalf("applyRetry error = %v", err)
	}
	retryer := cfg.Retryer()
	if _, ok := retryer.(*retry.Standard); !ok || retryer.MaxAttempts() != 4 {
		t.Fatalf("Retryer = %T attempts %d, want *retry.Standard with 4", retryer, retryer.MaxAttempts())
	}
	if cfg.RetryMaxAttempts != 4 {
		t.Fatalf("cfg.RetryMaxAttempts = %d, want 4", cfg.RetryMaxAttempts)
	}
}

// TestApplyRetryConfigOverridesEnvAttempts proves a config max_attempts also
// rewrites cfg.RetryMaxAttempts, which the SDK clients apply after the
// retryer and would otherwise let AWS_MAX_ATTEMPTS win.
func TestApplyRetryConfigOverridesEnvAttempts(t *testing.T) {
	t.Parallel()

	cfg, _, err := applyRetry(aws.Config{RetryMaxAttempts: 3}, RetryConfig{MaxAttempts: 9}, nil)
	if err != nil {
		t.Fatalf("applyRetry error = %v", err)
	}
	if cfg.RetryMaxAttempts != 9 || cfg.Retryer().MaxAttempts() != 9 {
		t.Fatalf("cfg attempts = %d / retryer %d, want 9 / 9", cfg.RetryMaxAttempts, cfg.Retryer().MaxAttempts())
	}
}

// TestRetryerIsFreshPerClient proves each client gets its own retryer, so
// adaptive rate-limit and token state never leaks across services.
func TestRetryerIsFreshPerClient(t *testing.T) {
	t.Parallel()

	cfg, _, err := applyRetry(aws.Config{}, RetryConfig{}, nil)
	if err != nil {
		t.Fatalf("applyRetry error = %v", err)
	}
	if cfg.Retryer() == cfg.Retryer() {
		t.Fatal("Retryer() returned a shared instance, want one per client")
	}
}

// TestCollectReportAppliesRetryToLoaderConfig proves CollectReport installs
// the resolved retryer on the config every loader receives, and fails the
// claim before reading when the effective attempt ceiling is invalid.
func TestCollectReportAppliesRetryToLoaderConfig(t *testing.T) {
	t.Parallel()

	var attempts int
	var mode aws.RetryMode
	loadWith := func(env aws.Config) func(context.Context, string) (aws.Config, error) {
		return func(_ context.Context, region string) (aws.Config, error) {
			env.Region = region
			return env, nil
		}
	}
	loaders := map[string]Loader{
		"iam": func(_ context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			attempts = cfg.Retryer().MaxAttempts()
			mode = cfg.RetryMode
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}
	config := Config{AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"iam"}}
	c := Collector{LoadConfig: loadWith(aws.Config{}), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	if _, err := c.CollectReport(context.Background(), config); err != nil {
		t.Fatalf("CollectReport(defaults) error = %v", err)
	}
	if attempts != 10 || mode != aws.RetryModeAdaptive {
		t.Fatalf("loader saw %d attempts / %s, want 10 / adaptive", attempts, mode)
	}
	c.LoadConfig = loadWith(aws.Config{RetryMaxAttempts: 6})
	if _, err := c.CollectReport(context.Background(), config); err != nil || attempts != 6 {
		t.Fatalf("CollectReport(env 6) = %v attempts %d, want env honored when config omits it", err, attempts)
	}
	config.Retry.MaxAttempts = 14
	if _, err := c.CollectReport(context.Background(), config); err != nil || attempts != 14 {
		t.Fatalf("CollectReport(config 14) = %v attempts %d, want config over env", err, attempts)
	}
	config.Retry.MaxAttempts = 0
	c.LoadConfig = loadWith(aws.Config{RetryMaxAttempts: 99})
	called := false
	loaders["iam"] = func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		called = true
		return nil, nil
	}
	_, err := c.CollectReport(context.Background(), config)
	if err == nil || !strings.Contains(err.Error(), "AWS_MAX_ATTEMPTS") || called {
		t.Fatalf("CollectReport(env 99) error = %v called = %v, want fail-closed before reading", err, called)
	}
}

const stubThrottleResponse = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error>` +
	`<Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message></Error>` +
	`<RequestId>stub</RequestId></ErrorResponse>`

// zeroBackoff keeps SDK retry tests free of real sleeps.
var zeroBackoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })

// TestAssumeScopeRolePreservesRetryer proves the retryer installed on the
// base config survives the assume exchange and is applied to the STS client:
// the stub throttles the first two AssumeRole calls and the exchange still
// succeeds on the third attempt, then fails when the ceiling is lowered.
func TestAssumeScopeRolePreservesRetryer(t *testing.T) {
	t.Parallel()

	const role = "arn:aws:iam::111122223333:role/irsa-eshu-aws-collector-cross-account-role"
	run := func(maxAttempts int, throttles int32) (aws.Config, aws.Config, int32, error) {
		var hits atomic.Int32
		newClient := stubSTSClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/xml")
			if hits.Add(1) <= throttles {
				w.WriteHeader(http.StatusBadRequest)
				if _, err := io.WriteString(w, stubThrottleResponse); err != nil {
					t.Errorf("writing throttle response: %v", err)
				}
				return
			}
			if _, err := io.WriteString(w, stubAssumeRoleResponse); err != nil {
				t.Errorf("writing assume response: %v", err)
			}
		})
		env := stubBaseConfig()
		env.RetryMode = aws.RetryModeStandard
		base, _, err := applyRetry(env, RetryConfig{MaxAttempts: maxAttempts}, zeroBackoff)
		if err != nil {
			t.Fatalf("applyRetry error = %v", err)
		}
		assumed, err := assumeWithClient(context.Background(), base, role, "ext", newClient)
		return base, assumed, hits.Load(), err
	}
	base, assumed, hits, err := run(5, 2)
	if err != nil {
		t.Fatalf("assume with 5 attempts error = %v, want recovery from two throttles", err)
	}
	if hits != 3 {
		t.Fatalf("STS hits = %d, want 3 (two throttles then success)", hits)
	}
	if assumed.Retryer == nil || assumed.RetryMaxAttempts != 5 || assumed.RetryMode != base.RetryMode {
		t.Fatalf("assumed retry = retryer %v attempts %d mode %s, want the base settings", assumed.Retryer != nil, assumed.RetryMaxAttempts, assumed.RetryMode)
	}
	if got := assumed.Retryer().MaxAttempts(); got != 5 {
		t.Fatalf("assumed retryer attempts = %d, want 5", got)
	}
	_, _, hits, err = run(2, 5)
	if err == nil || hits != 2 {
		t.Fatalf("assume with 2 attempts = %v after %d hits, want failure after exactly 2", err, hits)
	}
}
