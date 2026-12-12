// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	smithymiddle "github.com/aws/smithy-go/middleware"
)

// loadAmbientRetryConfig resolves region-scoped AWS config through the default
// credential chain only: environment, shared config, ECS/EKS container and
// EC2 instance roles, and IRSA web identity. It never installs static
// credentials, and no caller may add them: credential material stays in the
// platform, never in code, config, or payloads.
//
// It also installs the effective retry policy and per-attempt retry observer
// before credential resolution. LoadDefaultConfig builds the IRSA web-identity
// STS client (and any shared-config assume-role STS client) from the config it
// has resolved so far, so options applied only after the load never reach those
// clients. Two passes fix that. Pass 1 loads the default chain solely to read
// what the SDK resolved from AWS_MAX_ATTEMPTS, AWS_RETRY_MODE, and the shared
// config file; its credential provider is never used. The policy resolves once
// from pass 1 plus rc. Pass 2 loads again with that retryer and retry-observer
// middleware (leaving *awshttp.BuildableClient untouched), which makes the SDK
// skip its own environment retry loading, so the policy is stamped on the
// result from pass 1 and never re-resolved from pass 2, which no longer
// carries the environment values.
func loadAmbientRetryConfig(ctx context.Context, region string, rc RetryConfig, backoff retry.BackoffDelayer) (aws.Config, retrySettings, error) {
	probe, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return aws.Config{}, retrySettings{}, err
	}
	settings, err := resolveRetrySettings(probe, rc)
	if err != nil {
		return aws.Config{}, retrySettings{}, fmt.Errorf("retry settings: %w", err)
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region),
		awsconfig.WithRetryer(func() aws.Retryer { return settings.newRetryer(backoff) }),
		awsconfig.WithAPIOptions([]func(*smithymiddle.Stack) error{
			retryObserverOption(sdkRetryTallyFrom(ctx), region),
		}),
	)
	if err != nil {
		return aws.Config{}, retrySettings{}, err
	}
	settings.stamp(&cfg, backoff)
	return cfg, settings, nil
}
