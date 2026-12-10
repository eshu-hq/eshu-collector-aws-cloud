// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
)

// TestParseConfigRetryRejectsNullAndUnknownKeys proves an explicit null on any
// retry key, and any key the retry block does not define, fails closed with
// the offending key named, so a typo such as "max_attemps" never silently
// falls back to a default.
func TestParseConfigRetryRejectsNullAndUnknownKeys(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		block any
		want  string
	}{
		{"retry null", nil, `"retry"`},
		{"max_attempts null", map[string]any{"max_attempts": nil}, "retry.max_attempts"},
		{"max_backoff_seconds null", map[string]any{"max_backoff_seconds": nil}, "retry.max_backoff_seconds"},
		{"misspelled key", map[string]any{"max_attemps": float64(5)}, "retry.max_attemps"},
		{"unknown key beside valid key", map[string]any{"max_attempts": float64(5), "mode": "standard"}, "retry.mode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := retryConfigWith(nil)
			config["retry"] = tc.block
			_, err := ParseConfig(config)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseConfig error = %v, want rejection naming %s", err, tc.want)
			}
		})
	}
}

// TestParseConfigRetryEmptyBlockIsUnset proves an empty retry object is the
// same as no block: it names no key, so every field stays unset.
func TestParseConfigRetryEmptyBlockIsUnset(t *testing.T) {
	t.Parallel()

	parsed, err := ParseConfig(retryConfigWith(map[string]any{}))
	if err != nil || parsed.Retry != (RetryConfig{}) {
		t.Fatalf("ParseConfig(empty retry) = %+v, %v; want zero RetryConfig and no error", parsed.Retry, err)
	}
}

// TestAWSMaxAttemptsZeroMeansUnset pins the SDK semantics the docs state:
// AWS_MAX_ATTEMPTS=0 loads as "unset" (the SDK reports no value), so the
// effective ceiling is the 10-attempt default and the claim does not fail.
// This test mutates the process environment, so it is not parallel.
func TestAWSMaxAttemptsZeroMeansUnset(t *testing.T) {
	isolateAWSEnv(t)
	t.Setenv("AWS_MAX_ATTEMPTS", "0")
	cfg, err := awsconfig.LoadDefaultConfig(t.Context(), awsconfig.WithRegion("us-east-1"))
	if err != nil {
		t.Fatalf("LoadDefaultConfig error = %v", err)
	}
	got, err := resolveRetrySettings(cfg, RetryConfig{})
	if err != nil || got.maxAttempts != defaultRetryMaxAttempts {
		t.Fatalf("AWS_MAX_ATTEMPTS=0 settings = %+v, %v; want the %d-attempt default", got, err, defaultRetryMaxAttempts)
	}
	if _, err := resolveRetrySettings(aws.Config{RetryMaxAttempts: 0}, RetryConfig{}); err != nil {
		t.Fatalf("zero RetryMaxAttempts error = %v, want accepted as unset", err)
	}
}
