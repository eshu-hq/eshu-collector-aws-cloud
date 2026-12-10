// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// sendFailure wraps err the way the SDK reports a transport failure that
// outlasted its attempts.
func sendFailure(err error) error {
	return fmt.Errorf("operation error STS: GetCallerIdentity, exceeded maximum number of attempts, 2, %w",
		&smithyhttp.RequestSendError{Err: err})
}

// TestLoaderErrorClassConnectionErrors proves SDK-retryable connection
// failures that outlast their attempts bound to network_timeout/ConnectionError
// so core carries the prior evidence forward, while access denial, throttling,
// and the claim deadline keep precedence and a real AWS code is kept.
func TestLoaderErrorClassConnectionErrors(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		err       error
		wantClass string
		wantCode  string
	}{
		{"connection reset", sendFailure(&net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}), "network_timeout", "ConnectionError"},
		{"connection refused", sendFailure(&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}), "network_timeout", "ConnectionError"},
		{"unexpected EOF", sendFailure(io.ErrUnexpectedEOF), "network_timeout", "ConnectionError"},
		{"temporary DNS failure", sendFailure(&net.DNSError{Err: "server misbehaving", Name: "sts.example", IsTemporary: true}), "network_timeout", "ConnectionError"},
		{"permanent DNS failure stays loader_error", sendFailure(&net.DNSError{Err: "no such host", Name: "sts.example", IsNotFound: true}), "loader_error", "unknown"},
		{"plain error stays loader_error", fmt.Errorf("decode: %w", errors.New("boom")), "loader_error", "unknown"},
		{"real code kept", fmt.Errorf("send: %w: %w", &smithy.GenericAPIError{Code: "SomeCode", Fault: smithy.FaultClient}, syscall.ECONNRESET), "network_timeout", "SomeCode"},
		{"access denied beats connection error", fmt.Errorf("%w: %w", &smithy.GenericAPIError{Code: "AccessDenied", Fault: smithy.FaultClient}, syscall.ECONNRESET), "access_denied", "AccessDenied"},
		{"throttle beats connection error", fmt.Errorf("%w: %w", errThrottled, syscall.ECONNRESET), "throttled", "ThrottlingException"},
		{"deadline beats connection error", fmt.Errorf("%w: %w", context.DeadlineExceeded, syscall.ECONNRESET), "network_timeout", "DeadlineExceeded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			class, code := loaderErrorClass(tc.err)
			if class != tc.wantClass || code != tc.wantCode {
				t.Fatalf("loaderErrorClass = %s/%s, want %s/%s", class, code, tc.wantClass, tc.wantCode)
			}
		})
	}
}

// TestCollectReportConnectionResetWarnsLoaderFailedNetworkTimeout drives a
// real SDK client against a server that hijacks and closes every connection.
// The read exhausts its attempts and must surface as one loader_failed
// network_timeout/ConnectionError warning with the loader-failed effect.
func TestCollectReportConnectionResetWarnsLoaderFailedNetworkTimeout(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			return
		}
		conn, _, err := hijacker.Hijack()
		if err != nil {
			return
		}
		if err := conn.Close(); err != nil {
			t.Errorf("close hijacked connection: %v", err)
		}
	}))
	defer server.Close()

	load := func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
		client := sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = aws.String(server.URL) })
		_, err := client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		return nil, err
	}
	c := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			return aws.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider("AKID", "SECRET", "")}, nil
		},
		VerifyIdentity: verifiedIdentity,
		Loaders: map[string]Loader{
			"iam": load,
			"sqs": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:queue", Name: "queue"}}, nil
			},
		},
		Backoff: retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil }),
	}
	config := retryPassConfig("iam", "sqs")
	config.Retry = RetryConfig{MaxAttempts: 2}
	outcome, err := c.CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("server hits = %d, want the SDK to spend both attempts", got)
	}
	got := onlyWarning(t, outcome, "iam")
	if got.WarningKind != "loader_failed" || got.ErrorClass != "network_timeout" ||
		got.Attributes["error_code"] != "ConnectionError" || got.Attributes["effect"] != "loader-failed" {
		t.Fatalf("warning = %+v, want loader_failed/network_timeout/ConnectionError with effect loader-failed", got)
	}
}
