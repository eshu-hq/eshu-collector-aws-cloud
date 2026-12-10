// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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
		{"bare EOF from a peer that closed without a response", sendFailure(&url.Error{Op: "Post", URL: "https://sts.example", Err: io.EOF}), "network_timeout", "ConnectionError"},
		{"server closed idle connection", sendFailure(&url.Error{Op: "Post", URL: "http://sts.example", Err: errors.New("http: server closed idle connection")}), "network_timeout", "ConnectionError"},
		{"broken pipe on write", sendFailure(&net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("write", syscall.EPIPE)}), "network_timeout", "ConnectionError"},
		{"transport connection broken over EOF", sendFailure(&url.Error{Op: "Post", URL: "http://sts.example", Err: fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", io.EOF)}), "network_timeout", "ConnectionError"},
		{"transport connection broken over reset", sendFailure(&url.Error{Op: "Post", URL: "http://sts.example", Err: fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", syscall.ECONNRESET)}), "network_timeout", "ConnectionError"},
		{"transport connection broken over malformed response stays loader_error", sendFailure(&url.Error{Op: "Post", URL: "http://sts.example", Err: fmt.Errorf("net/http: HTTP/1.x transport connection broken: %w", errors.New(`malformed HTTP response "\x15\x03\x01"`))}), "loader_error", "unknown"},
		{"wrapper text without a cause stays loader_error", sendFailure(&url.Error{Op: "Post", URL: "http://sts.example", Err: errors.New("net/http: HTTP/1.x transport connection broken: something else")}), "loader_error", "unknown"},
		{"untrusted certificate stays loader_error", sendFailure(&url.Error{Op: "Post", URL: "https://sts.example", Err: x509.UnknownAuthorityError{}}), "loader_error", "unknown"},
		{"unsupported scheme stays loader_error", sendFailure(errors.New("unsupported protocol scheme")), "loader_error", "unknown"},
		{"HTTP answer to HTTPS client stays loader_error", sendFailure(&url.Error{Op: "Post", URL: "https://sts.example", Err: errors.New("http: server gave HTTP response to HTTPS client")}), "loader_error", "unknown"},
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

// collectAgainst drives a real SDK client at baseURL through CollectReport
// with two attempts and returns the single iam warning.
func collectAgainst(t *testing.T, baseURL string) collector.WarningObservation {
	t.Helper()
	load := func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
		client := sts.NewFromConfig(cfg, func(o *sts.Options) { o.BaseEndpoint = aws.String(baseURL) })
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
	return onlyWarning(t, outcome, "iam")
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

	got := collectAgainst(t, server.URL)
	if n := hits.Load(); n != 2 {
		t.Fatalf("server hits = %d, want the SDK to spend both attempts", n)
	}
	if got.WarningKind != "loader_failed" || got.ErrorClass != "network_timeout" ||
		got.Attributes["error_code"] != "ConnectionError" || got.Attributes["effect"] != "loader-failed" {
		t.Fatalf("warning = %+v, want loader_failed/network_timeout/ConnectionError with effect loader-failed", got)
	}
}

// TestCollectReportAcceptAndCloseWarnsNetworkTimeout covers a peer that
// accepts the TCP connection and closes it without writing a response. The
// transport reports a bare EOF, which must still be a connection failure.
func TestCollectReportAcceptAndCloseWarnsNetworkTimeout(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			if err := conn.Close(); err != nil {
				t.Errorf("close accepted connection: %v", err)
			}
		}
	}()

	got := collectAgainst(t, "http://"+listener.Addr().String())
	if got.ErrorClass != "network_timeout" || got.Attributes["error_code"] != "ConnectionError" {
		t.Fatalf("warning = %+v, want network_timeout/ConnectionError for a bare EOF", got)
	}
}

// TestCollectReportUntrustedCertificateWarnsLoaderError proves a TLS server
// with an untrusted certificate is a configuration fault, not an outage of the
// path to AWS: the warning is loader_error/unknown, never network_timeout.
func TestCollectReportUntrustedCertificateWarnsLoaderError(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	got := collectAgainst(t, server.URL)
	if got.WarningKind != "loader_failed" || got.ErrorClass != "loader_error" || got.Attributes["error_code"] != "unknown" {
		t.Fatalf("warning = %+v, want loader_failed/loader_error/unknown for an untrusted certificate", got)
	}
}

// TestCollectReportNonHTTPReplyWarnsLoaderError covers a peer that answers
// with bytes that are not HTTP (a TLS alert sent to a plaintext client). The
// transport reports "transport connection broken: malformed HTTP response",
// which names a protocol mismatch, not a dropped connection, so the warning
// is loader_error/unknown and never network_timeout.
func TestCollectReportNonHTTPReplyWarnsLoaderError(t *testing.T) {
	t.Parallel()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close listener: %v", err)
		}
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() {
					if err := conn.Close(); err != nil {
						t.Errorf("close accepted connection: %v", err)
					}
				}()
				// Consume the whole request, body included, before replying.
				// Closing a socket with unread request bytes sends a TCP RST,
				// which the client can see as a connection reset before it
				// parses the non-HTTP reply.
				if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Errorf("set read deadline: %v", err)
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				if _, err := io.Copy(io.Discard, req.Body); err != nil {
					return
				}
				if _, err := conn.Write([]byte("\x15\x03\x01\x00\x02\x02\x50\r\n\r\n")); err != nil {
					return
				}
			}()
		}
	}()

	got := collectAgainst(t, "http://"+listener.Addr().String())
	if got.WarningKind != "loader_failed" || got.ErrorClass != "loader_error" || got.Attributes["error_code"] != "unknown" {
		t.Fatalf("warning = %+v, want loader_failed/loader_error/unknown for a non-HTTP reply", got)
	}
}
