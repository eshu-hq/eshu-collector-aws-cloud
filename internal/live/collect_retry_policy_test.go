// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

const retryPolicyRoleARN = "arn:aws:iam::111122223333:role/irsa-eshu-aws-collector-cross-account-role"

// retryProbe records what a fake AssumeRole and the loaders see.
type retryProbe struct {
	baseRetryer   bool
	baseAttempts  int
	baseRetryerN  int
	baseMode      aws.RetryMode
	baseAdaptive  bool
	loaderRetryer bool
	loaderN       int
	loaderCfgN    int
	loaderMode    aws.RetryMode
}

func (p *retryProbe) assume(_ context.Context, base aws.Config, _, _ string) (aws.Config, error) {
	p.baseRetryer = base.Retryer != nil
	p.baseAttempts = base.RetryMaxAttempts
	p.baseMode = base.RetryMode
	if base.Retryer != nil {
		retryer := base.Retryer()
		p.baseRetryerN = retryer.MaxAttempts()
		_, p.baseAdaptive = retryer.(*retry.AdaptiveMode)
	}
	assumed := base
	assumed.Credentials = aws.AnonymousCredentials{}
	return assumed, nil
}

func (p *retryProbe) loaders() map[string]Loader {
	return map[string]Loader{
		"iam": func(_ context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			p.loaderRetryer = cfg.Retryer != nil
			p.loaderCfgN = cfg.RetryMaxAttempts
			p.loaderMode = cfg.RetryMode
			if cfg.Retryer != nil {
				p.loaderN = cfg.Retryer().MaxAttempts()
			}
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}
}

func assumingCollector(probe *retryProbe, env aws.Config) Collector {
	return Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			env.Region = region
			return env, nil
		},
		VerifyIdentity: verifiedIdentity,
		Loaders:        probe.loaders(),
		AssumeRole:     probe.assume,
	}
}

func assumingConfig() Config {
	return Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"iam"},
		RoleARN: retryPolicyRoleARN, ExternalID: "ext",
	}
}

// TestCollectReportConfigRetryReachesAssumeRoleAndLoaders proves the retry
// block set in config is on the base config handed to AssumeRole (so the STS
// client retries the same way) and on the config the loaders read with, even
// when the ambient environment asked for a different attempt ceiling.
func TestCollectReportConfigRetryReachesAssumeRoleAndLoaders(t *testing.T) {
	t.Parallel()

	probe := &retryProbe{}
	config := assumingConfig()
	config.Retry.MaxAttempts = 4
	if _, err := assumingCollector(probe, aws.Config{RetryMaxAttempts: 9}).CollectReport(context.Background(), config); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if !probe.baseRetryer || probe.baseAttempts != 4 || probe.baseRetryerN != 4 {
		t.Fatalf("AssumeRole base = retryer %v attempts %d retryer attempts %d, want a retryer capped at 4 over the env 9",
			probe.baseRetryer, probe.baseAttempts, probe.baseRetryerN)
	}
	if !probe.loaderRetryer || probe.loaderCfgN != 4 || probe.loaderN != 4 || probe.loaderMode != probe.baseMode {
		t.Fatalf("loader config = retryer %v attempts %d retryer attempts %d mode %s, want the same policy as the assume base (%s)",
			probe.loaderRetryer, probe.loaderCfgN, probe.loaderN, probe.loaderMode, probe.baseMode)
	}
}

// TestCollectReportDefaultAdaptiveRetryReachesSTS proves the default policy
// (adaptive, 10 attempts) is installed through the production openRegion path
// before the assume exchange, and that a real STS client built from that base
// recovers from a throttle.
func TestCollectReportDefaultAdaptiveRetryReachesSTS(t *testing.T) {
	t.Parallel()

	probe := &retryProbe{}
	var hits atomic.Int32
	newClient := stubSTSClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		if hits.Add(1) == 1 {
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
	c := assumingCollector(probe, stubBaseConfig())
	c.Backoff = zeroBackoff
	c.AssumeRole = func(ctx context.Context, base aws.Config, roleARN, externalID string) (aws.Config, error) {
		assumed, err := probe.assume(ctx, base, roleARN, externalID)
		if err != nil {
			return aws.Config{}, err
		}
		return assumeWithClient(ctx, assumed, roleARN, externalID, newClient)
	}
	if _, err := c.CollectReport(context.Background(), assumingConfig()); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if !probe.baseRetryer || !probe.baseAdaptive || probe.baseMode != aws.RetryModeAdaptive ||
		probe.baseAttempts != 10 || probe.baseRetryerN != 10 {
		t.Fatalf("AssumeRole base = retryer %v adaptive %v mode %s attempts %d/%d, want adaptive with 10 attempts",
			probe.baseRetryer, probe.baseAdaptive, probe.baseMode, probe.baseAttempts, probe.baseRetryerN)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("STS hits = %d, want a throttle then a recovered exchange", got)
	}
	if !probe.loaderRetryer || probe.loaderN != 10 || probe.loaderMode != aws.RetryModeAdaptive {
		t.Fatalf("loader config = retryer %v attempts %d mode %s, want adaptive with 10 attempts", probe.loaderRetryer, probe.loaderN, probe.loaderMode)
	}
}

// isolateAWSEnv points the SDK at empty shared files and disables IMDS so
// LoadDefaultConfig sees only the variables a test sets.
func isolateAWSEnv(t *testing.T) {
	t.Helper()
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatalf("write empty AWS file: %v", err)
	}
	t.Setenv("AWS_CONFIG_FILE", empty)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", empty)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_MAX_ATTEMPTS", "")
	t.Setenv("AWS_RETRY_MODE", "")
}

// TestCollectReportAmbientEnvRetryPolicy drives AWS_MAX_ATTEMPTS and
// AWS_RETRY_MODE through the real ambient config loader: the environment wins
// when the config has no retry block, and the config ceiling wins when set.
func TestCollectReportAmbientEnvRetryPolicy(t *testing.T) {
	isolateAWSEnv(t)
	t.Setenv("AWS_MAX_ATTEMPTS", "7")
	t.Setenv("AWS_RETRY_MODE", "standard")

	probe := &retryProbe{}
	c := Collector{VerifyIdentity: verifiedIdentity, Loaders: probe.loaders()}
	config := Config{AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"iam"}}
	if _, err := c.CollectReport(context.Background(), config); err != nil {
		t.Fatalf("CollectReport(env only) error = %v", err)
	}
	if probe.loaderN != 7 || probe.loaderCfgN != 7 || probe.loaderMode != aws.RetryModeStandard {
		t.Fatalf("env only: loader saw %d/%d attempts mode %s, want 7/7 standard from AWS_MAX_ATTEMPTS and AWS_RETRY_MODE",
			probe.loaderN, probe.loaderCfgN, probe.loaderMode)
	}
	config.Retry.MaxAttempts = 12
	if _, err := c.CollectReport(context.Background(), config); err != nil {
		t.Fatalf("CollectReport(env and config) error = %v", err)
	}
	if probe.loaderN != 12 || probe.loaderCfgN != 12 || probe.loaderMode != aws.RetryModeStandard {
		t.Fatalf("env and config: loader saw %d/%d attempts mode %s, want 12/12 standard (config ceiling, env mode)",
			probe.loaderN, probe.loaderCfgN, probe.loaderMode)
	}
}

// TestRemainingBudgetIgnoresReportClock proves a fixed or skewed report clock
// cannot change the end-of-pass retry decision: the budget is wall time left
// on the context, not a distance from the injectable report timestamp.
func TestRemainingBudgetIgnoresReportClock(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for name, clock := range map[string]func() time.Time{
		"report clock years in the past": func() time.Time { return time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC) },
		"report clock in the future":     func() time.Time { return time.Now().Add(time.Hour) },
	} {
		remaining, bounded := Collector{Now: clock}.remainingBudget(ctx)
		if !bounded || remaining <= 0 || remaining > 30*time.Second {
			t.Fatalf("%s: remaining = %s bounded = %v, want within (0, 30s]", name, remaining, bounded)
		}
	}
	insp := &flakyLoader{failures: []error{errThrottled, errThrottled}}
	c := retryPassCollector(map[string]Loader{"inspector2": insp.load}, nil)
	c.Now = func() time.Time { return time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC) }
	// The only service stays throttled, so the claim reads nothing and fails.
	if _, err := c.CollectReport(ctx, retryPassConfig("inspector2")); err == nil {
		t.Fatal("CollectReport error = nil, want the read-nothing failure for a lone throttled service")
	}
	if insp.calls != 1 {
		t.Fatalf("inspector calls = %d, want the retry skipped: 30s left is under twice the 20s max backoff", insp.calls)
	}
}
