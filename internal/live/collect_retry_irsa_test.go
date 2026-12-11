// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
)

const stubWebIdentityResponse = `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">` +
	`<AssumeRoleWithWebIdentityResult><AssumedRoleUser><Arn>arn:aws:sts::111122223333:assumed-role/r/s</Arn>` +
	`<AssumedRoleId>AROA:session</AssumedRoleId></AssumedRoleUser><Credentials>` +
	`<AccessKeyId>WEBKEY</AccessKeyId><SecretAccessKey>websecret</SecretAccessKey>` +
	`<SessionToken>webtoken</SessionToken><Expiration>2030-01-01T00:00:00Z</Expiration></Credentials>` +
	`</AssumeRoleWithWebIdentityResult><ResponseMetadata><RequestId>stub</RequestId></ResponseMetadata>` +
	`</AssumeRoleWithWebIdentityResponse>`

// irsaEnv wires the ambient chain to an IRSA web-identity exchange against a
// stub STS endpoint that throttles the first throttles calls and then succeeds.
// It returns the STS hit counter.
func irsaEnv(t *testing.T, throttles int32) *atomic.Int32 {
	t.Helper()
	isolateAWSEnv(t)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		if hits.Add(1) <= throttles {
			w.WriteHeader(http.StatusBadRequest)
			if _, err := io.WriteString(w, stubThrottleResponse); err != nil {
				t.Errorf("write throttle response: %v", err)
			}
			return
		}
		if _, err := io.WriteString(w, stubWebIdentityResponse); err != nil {
			t.Errorf("write web-identity response: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("jwt"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", token)
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::111122223333:role/irsa-eshu-aws-collector")
	t.Setenv("AWS_ENDPOINT_URL_STS", server.URL)
	return &hits
}

// irsaExchange runs the production openRegion path (ambient two-pass load)
// and forces the web-identity STS exchange through the verify hook.
func irsaExchange(t *testing.T, config Config) error {
	t.Helper()
	var exchangeErr error
	c := Collector{
		Backoff: zeroBackoff,
		VerifyIdentity: func(ctx context.Context, cfg aws.Config) (VerifiedIdentity, error) {
			_, exchangeErr = cfg.Credentials.Retrieve(ctx)
			return verifiedIdentity(ctx, cfg)
		},
	}
	config.AccountID, config.Regions, config.Services = "111122223333", []string{"us-east-1"}, []string{"iam"}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if _, err := c.openRegion(ctx, config, "us-east-1"); err != nil {
		t.Fatalf("openRegion error = %v, want the load to succeed so the exchange error is the signal", err)
	}
	return exchangeErr
}

// TestAmbientIRSAExchangeUsesEffectiveRetryPolicy proves the web-identity STS
// client, which LoadDefaultConfig builds before any post-load policy can be
// applied, retries under the effective policy: more than the SDK's 3 attempts
// by default, and exactly AWS_MAX_ATTEMPTS when the environment sets it.
func TestAmbientIRSAExchangeUsesEffectiveRetryPolicy(t *testing.T) {
	t.Run("default policy outlasts more than three throttles", func(t *testing.T) {
		hits := irsaEnv(t, 5)
		t.Setenv("AWS_RETRY_MODE", "standard")
		if err := irsaExchange(t, Config{}); err != nil {
			t.Fatalf("web-identity exchange error = %v, want success on attempt 6 under the 10-attempt default", err)
		}
		if got := hits.Load(); got != 6 {
			t.Fatalf("STS hits = %d, want 6 (five throttles then success)", got)
		}
	})
	t.Run("AWS_MAX_ATTEMPTS caps the exchange exactly", func(t *testing.T) {
		hits := irsaEnv(t, 1000)
		t.Setenv("AWS_RETRY_MODE", "standard")
		t.Setenv("AWS_MAX_ATTEMPTS", "4")
		if err := irsaExchange(t, Config{}); err == nil {
			t.Fatal("web-identity exchange error = nil, want failure after the capped attempts")
		}
		if got := hits.Load(); got != 4 {
			t.Fatalf("STS hits = %d, want exactly 4 (AWS_MAX_ATTEMPTS)", got)
		}
	})
	t.Run("config ceiling beats the environment", func(t *testing.T) {
		hits := irsaEnv(t, 1000)
		t.Setenv("AWS_RETRY_MODE", "standard")
		t.Setenv("AWS_MAX_ATTEMPTS", "4")
		if err := irsaExchange(t, Config{Retry: RetryConfig{MaxAttempts: 6}}); err == nil {
			t.Fatal("web-identity exchange error = nil, want failure after the capped attempts")
		}
		if got := hits.Load(); got != 6 {
			t.Fatalf("STS hits = %d, want exactly 6 (retry.max_attempts over env 4)", got)
		}
	})
}

// TestAmbientRetryBoundFromEnvFailsClaimNamingSource proves the two-pass load
// keeps the named-source bound error for an out-of-range AWS_MAX_ATTEMPTS.
func TestAmbientRetryBoundFromEnvFailsClaimNamingSource(t *testing.T) {
	isolateAWSEnv(t)
	t.Setenv("AWS_MAX_ATTEMPTS", strconv.Itoa(maxRetryMaxAttempts+1))
	c := Collector{VerifyIdentity: verifiedIdentity}
	_, err := c.openRegion(context.Background(), Config{AccountID: "111122223333"}, "us-east-1")
	if err == nil || !strings.Contains(err.Error(), "AWS_MAX_ATTEMPTS") {
		t.Fatalf("openRegion error = %v, want the out-of-range failure naming AWS_MAX_ATTEMPTS", err)
	}
}
