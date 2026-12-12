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
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

type stubRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn stubRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return fn(req)
}

type closedBodyReadCloser struct{}

func (closedBodyReadCloser) Read([]byte) (int, error) {
	return 0, &net.OpError{Op: "read", Net: "tcp", Err: net.ErrClosed}
}

func (closedBodyReadCloser) Close() error { return nil }

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

type stubRetryableErr struct{ msg string }

func (e stubRetryableErr) Error() string        { return e.msg }
func (e stubRetryableErr) RetryableError() bool { return true }

func httpResponseErr(status int, inner error) error {
	return &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
		Err:      inner,
	}
}

func retrySignalBaseConfig(region string, rt http.RoundTripper) aws.Config {
	return aws.Config{
		Region:       region,
		BaseEndpoint: aws.String("https://stub.invalid"),
		HTTPClient:   &http.Client{Transport: rt},
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
	}
}

// TestClassifySDKRetryError proves every SDK-retried error maps into the
// closed, low-cardinality error_class vocabulary without leaking raw error text.
func TestClassifySDKRetryError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want string
	}{
		{
			name: "closed connection during HTTP 200 response read (smithy WriteTo race)",
			err: httpResponseErr(http.StatusOK, &smithy.DeserializationError{
				Err: &net.OpError{Op: "read", Net: "tcp", Err: net.ErrClosed},
			}),
			want: retryErrorClassClosedConnection,
		},
		{
			name: "closed connection during request send",
			err:  &smithyhttp.RequestSendError{Err: &url.Error{Op: "Post", Err: &net.OpError{Op: "read", Net: "tcp", Err: net.ErrClosed}}},
			want: retryErrorClassClosedConnection,
		},
		{
			name: "closed connection by wrapped error text",
			err:  fmt.Errorf("read tcp 10.0.0.1:443: use of closed network connection"),
			want: retryErrorClassClosedConnection,
		},
		{
			name: "throttling API error code",
			err:  httpResponseErr(http.StatusBadRequest, &smithy.GenericAPIError{Code: "ThrottlingException", Message: "Rate exceeded"}),
			want: retryErrorClassThrottled,
		},
		{
			name: "throttling API error on HTTP 503 stays throttled",
			err:  httpResponseErr(http.StatusServiceUnavailable, &smithy.GenericAPIError{Code: "RequestLimitExceeded", Message: "Request limit exceeded"}),
			want: retryErrorClassThrottled,
		},
		{
			name: "unmodeled HTTP 429",
			err:  httpResponseErr(http.StatusTooManyRequests, errors.New("too many requests")),
			want: retryErrorClassThrottled,
		},
		{
			name: "context deadline exceeded",
			err:  fmt.Errorf("wrapped: %w", context.DeadlineExceeded),
			want: retryErrorClassTimeout,
		},
		{
			name: "transport timeout",
			err:  &smithyhttp.RequestSendError{Err: timeoutNetErr{}},
			want: retryErrorClassTimeout,
		},
		{
			name: "API request timeout code",
			err:  httpResponseErr(http.StatusRequestTimeout, &smithy.GenericAPIError{Code: "RequestTimeoutException"}),
			want: retryErrorClassTimeout,
		},
		{
			name: "HTTP 503 service unavailable",
			err:  httpResponseErr(http.StatusServiceUnavailable, &smithy.GenericAPIError{Code: "ServiceUnavailable", Fault: smithy.FaultServer}),
			want: retryErrorClassTransient5xx,
		},
		{
			name: "unmodeled HTTP 502",
			err:  httpResponseErr(http.StatusBadGateway, errors.New("bad gateway")),
			want: retryErrorClassTransient5xx,
		},
		{
			name: "SDK probable clock skew error",
			err:  fmt.Errorf("Probable clock skew error: %w", &smithy.GenericAPIError{Code: "InvalidSignatureException"}),
			want: retryErrorClassClockSkew,
		},
		{
			name: "RequestTimeTooSkewed code",
			err:  httpResponseErr(http.StatusForbidden, &smithy.GenericAPIError{Code: "RequestTimeTooSkewed"}),
			want: retryErrorClassClockSkew,
		},
		{
			name: "connection reset",
			err:  &smithyhttp.RequestSendError{Err: &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}},
			want: retryErrorClassNetworkError,
		},
		{
			name: "unexpected EOF on response body",
			err:  httpResponseErr(http.StatusOK, &smithy.DeserializationError{Err: io.ErrUnexpectedEOF}),
			want: retryErrorClassNetworkError,
		},
		{
			name: "server closed idle connection",
			err:  &smithyhttp.RequestSendError{Err: errors.New("http: server closed idle connection")},
			want: retryErrorClassNetworkError,
		},
		{
			name: "unknown retryable error maps to bounded other",
			err:  stubRetryableErr{msg: "secret-request-id-12345 custom failure"},
			want: retryErrorClassOther,
		},
		{
			name: "nil error maps to bounded other",
			err:  nil,
			want: retryErrorClassOther,
		},
	}

	allowed := []string{
		retryErrorClassClosedConnection,
		retryErrorClassThrottled,
		retryErrorClassTimeout,
		retryErrorClassTransient5xx,
		retryErrorClassClockSkew,
		retryErrorClassNetworkError,
		retryErrorClassOther,
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := classifySDKRetryError(tc.err)
			if got != tc.want {
				t.Fatalf("classifySDKRetryError(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if !slices.Contains(allowed, got) {
				t.Fatalf("classifySDKRetryError returned unbounded class %q", got)
			}
		})
	}
}

// TestNormalizeSDKServiceAndRegion proves service and region labels are always
// bounded and lowercase, falling back to "unknown" for unrecognised values.
func TestNormalizeSDKServiceAndRegion(t *testing.T) {
	t.Parallel()

	if got := normalizeSDKService("Elastic Load Balancing v2"); got != "elbv2" {
		t.Fatalf("normalizeSDKService(ELBv2) = %q, want elbv2", got)
	}
	if got := normalizeSDKService("Inspector2"); got != "inspector2" {
		t.Fatalf("normalizeSDKService(Inspector2) = %q, want inspector2", got)
	}
	if got := normalizeSDKService("UnexpectedServiceWithID-999"); got != "unknown" {
		t.Fatalf("normalizeSDKService(unrecognized) = %q, want unknown", got)
	}
	if got := resolveSDKRegion(context.Background(), ""); got != "unknown" {
		t.Fatalf("resolveSDKRegion(empty) = %q, want unknown", got)
	}
	if got := resolveSDKRegion(context.Background(), "eu-west-1"); got != "eu-west-1" {
		t.Fatalf("resolveSDKRegion(fallback) = %q, want eu-west-1", got)
	}
}

// TestSDKRetrySignalIdempotentMiddlewareInstall proves stamping retry config
// twice on a copied aws.Config never double-counts retried attempts.
func TestSDKRetrySignalIdempotentMiddlewareInstall(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	transport := stubRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if hits.Add(1) == 1 {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       closedBodyReadCloser{},
				Request:    req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"findings":[]}`)),
			Request:    req,
		}, nil
	})

	tally := &sdkRetryTally{}
	ctx := contextWithSDKRetryTally(context.Background(), tally)
	cfg := retrySignalBaseConfig("us-east-1", transport)
	cfg.RetryMode = aws.RetryModeStandard
	cfg, _, err := applyRetryWithContext(ctx, cfg, "us-east-1", RetryConfig{MaxAttempts: 4}, zeroBackoff)
	if err != nil {
		t.Fatalf("first applyRetryWithContext error = %v", err)
	}
	cfg, _, err = applyRetryWithContext(ctx, cfg, "us-east-1", RetryConfig{MaxAttempts: 4}, zeroBackoff)
	if err != nil {
		t.Fatalf("second applyRetryWithContext error = %v", err)
	}
	if _, err := awsinspector2.NewFromConfig(cfg).ListFindings(ctx, &awsinspector2.ListFindingsInput{}); err != nil {
		t.Fatalf("ListFindings error = %v", err)
	}
	want := []SDKRetryCount{{Service: "inspector2", Region: "us-east-1", ErrorClass: retryErrorClassClosedConnection, Count: 1}}
	if got := tally.snapshot(); !slices.Equal(got, want) {
		t.Fatalf("tally.snapshot() = %+v, want %+v (no double-counting)", got, want)
	}
}
