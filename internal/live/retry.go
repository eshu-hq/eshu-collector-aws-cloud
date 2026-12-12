// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
)

// Retry bounds. The defaults replace the SDK's 3-attempt standard retryer,
// which dropped a whole service's findings for a polling cycle whenever a
// transient throttling burst outlasted three attempts.
const (
	defaultRetryMaxAttempts = 10
	minRetryMaxAttempts     = 1
	maxRetryMaxAttempts     = 20

	defaultRetryMaxBackoffSeconds = 20
	minRetryMaxBackoffSeconds     = 1
	maxRetryMaxBackoffSeconds     = 60
)

// RetryConfig carries the optional retry.* activation fields. A zero field
// means "not configured": the effective value then comes from the SDK-resolved
// environment (AWS_MAX_ATTEMPTS, AWS_RETRY_MODE) and finally the defaults.
type RetryConfig struct {
	// MaxAttempts is retry.max_attempts, 1..20 total attempts per AWS call.
	MaxAttempts int
	// MaxBackoffSeconds is retry.max_backoff_seconds, 1..60: the cap on one
	// jittered exponential backoff delay.
	MaxBackoffSeconds int
}

// retrySettings is the fully resolved retry policy for one claim.
type retrySettings struct {
	maxAttempts int
	mode        aws.RetryMode
	maxBackoff  time.Duration
}

// parseRetryConfig reads the optional retry block. Absent keys stay zero. A
// present key fails closed when it is null, outside its range, or not an
// integer; so does a null or non-object block and any key the block does not
// define. A typo such as "max_attemps" therefore never silently falls back to
// a default.
func parseRetryConfig(config map[string]any) (RetryConfig, error) {
	var parsed RetryConfig
	raw, present := config["retry"]
	if !present {
		return parsed, nil
	}
	block, ok := raw.(map[string]any)
	if !ok {
		return RetryConfig{}, fmt.Errorf("config %q must be an object", "retry")
	}
	var unknown []string
	for key := range block {
		if key != "max_attempts" && key != "max_backoff_seconds" {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		return RetryConfig{}, fmt.Errorf("config %q is not a known key; use max_attempts or max_backoff_seconds", "retry."+unknown[0])
	}
	var err error
	if parsed.MaxAttempts, err = retryBound(block, "max_attempts", minRetryMaxAttempts, maxRetryMaxAttempts); err != nil {
		return RetryConfig{}, err
	}
	if parsed.MaxBackoffSeconds, err = retryBound(block, "max_backoff_seconds", minRetryMaxBackoffSeconds, maxRetryMaxBackoffSeconds); err != nil {
		return RetryConfig{}, err
	}
	return parsed, nil
}

// retryBound reads one optional integer field within [low, high]; absent
// returns zero and an explicit null is rejected.
func retryBound(block map[string]any, key string, low, high int) (int, error) {
	raw, present := block[key]
	if !present {
		return 0, nil
	}
	var value int
	switch number := raw.(type) {
	case float64:
		value = int(number)
		if float64(value) != number {
			return 0, fmt.Errorf("config %q must be an integer in %d..%d", "retry."+key, low, high)
		}
	case int:
		value = number
	default:
		return 0, fmt.Errorf("config %q must be an integer in %d..%d", "retry."+key, low, high)
	}
	if value < low || value > high {
		return 0, fmt.Errorf("config %q must be an integer in %d..%d, got %d", "retry."+key, low, high, value)
	}
	return value, nil
}

// resolveRetrySettings applies per-field precedence: retry.* config, then the
// SDK-resolved environment carried on cfg (AWS_MAX_ATTEMPTS, AWS_RETRY_MODE,
// or the shared config file), then the defaults. The attempt ceiling bound
// applies to the effective value, so an out-of-range AWS_MAX_ATTEMPTS fails
// the claim naming its source instead of being clamped.
func resolveRetrySettings(cfg aws.Config, rc RetryConfig) (retrySettings, error) {
	settings := retrySettings{
		maxAttempts: defaultRetryMaxAttempts,
		mode:        aws.RetryModeAdaptive,
		maxBackoff:  defaultRetryMaxBackoffSeconds * time.Second,
	}
	switch {
	case rc.MaxAttempts != 0:
		settings.maxAttempts = rc.MaxAttempts
	case cfg.RetryMaxAttempts != 0:
		if cfg.RetryMaxAttempts < minRetryMaxAttempts || cfg.RetryMaxAttempts > maxRetryMaxAttempts {
			return retrySettings{}, fmt.Errorf("AWS_MAX_ATTEMPTS (or shared config max_attempts) value %d is outside %d..%d",
				cfg.RetryMaxAttempts, minRetryMaxAttempts, maxRetryMaxAttempts)
		}
		settings.maxAttempts = cfg.RetryMaxAttempts
	}
	if cfg.RetryMode != "" {
		settings.mode = cfg.RetryMode
	}
	if rc.MaxBackoffSeconds != 0 {
		settings.maxBackoff = time.Duration(rc.MaxBackoffSeconds) * time.Second
	}
	return settings, nil
}

// newRetryer builds one retryer. The SDK calls the config's provider once per
// client, so every service client gets its own token buckets and adaptive
// rate limiter. backoff overrides the SDK's jittered exponential backoff (the
// capped default) and exists so tests run without real sleeps.
func (s retrySettings) newRetryer(backoff retry.BackoffDelayer) aws.Retryer {
	standard := func(o *retry.StandardOptions) {
		o.MaxAttempts = s.maxAttempts
		o.MaxBackoff = s.maxBackoff
		if backoff != nil {
			o.Backoff = backoff
		}
	}
	if s.mode == aws.RetryModeStandard {
		return retry.NewStandard(standard)
	}
	return retry.NewAdaptiveMode(func(o *retry.AdaptiveModeOptions) {
		o.StandardOptions = append(o.StandardOptions, standard)
	})
}

// applyRetry installs the resolved retry policy on cfg. It also writes
// cfg.RetryMaxAttempts and cfg.RetryMode: SDK clients re-apply
// cfg.RetryMaxAttempts on top of the retryer, so leaving an environment value
// there would let AWS_MAX_ATTEMPTS override a configured ceiling. Every
// config derived from the result (AssumeScopeRole copies it) keeps the
// policy, and the STS clients built from it retry the same way.
func applyRetry(cfg aws.Config, rc RetryConfig, backoff retry.BackoffDelayer) (aws.Config, retrySettings, error) {
	return applyRetryWithContext(context.Background(), cfg, cfg.Region, rc, backoff)
}

// applyRetryWithContext installs the resolved retry policy and per-attempt
// retry observer middleware on cfg without altering cfg.HTTPClient.
func applyRetryWithContext(ctx context.Context, cfg aws.Config, fallbackRegion string, rc RetryConfig, backoff retry.BackoffDelayer) (aws.Config, retrySettings, error) {
	settings, err := resolveRetrySettings(cfg, rc)
	if err != nil {
		return aws.Config{}, retrySettings{}, err
	}
	if fallbackRegion == "" {
		fallbackRegion = cfg.Region
	}
	settings.stamp(&cfg, backoff)
	cfg.APIOptions = append(slices.Clip(cfg.APIOptions), retryObserverOption(sdkRetryTallyFrom(ctx), fallbackRegion))
	return cfg, settings, nil
}

// stamp writes the resolved policy onto cfg: attempts, mode, and a retryer
// provider that gives every client its own token buckets.
func (s retrySettings) stamp(cfg *aws.Config, backoff retry.BackoffDelayer) {
	cfg.RetryMaxAttempts = s.maxAttempts
	cfg.RetryMode = s.mode
	cfg.Retryer = func() aws.Retryer { return s.newRetryer(backoff) }
}
