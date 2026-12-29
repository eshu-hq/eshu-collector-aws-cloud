// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// flakyLineWriter fails the failOnCall-th Write (1-based; 0 never fails).
type flakyLineWriter struct {
	buf        bytes.Buffer
	calls      int
	failOnCall int
}

func (w *flakyLineWriter) Write(p []byte) (int, error) {
	w.calls++
	if w.failOnCall > 0 && w.calls == w.failOnCall {
		return 0, errWriteFailed
	}
	return w.buf.Write(p)
}

// inspectorStubTransport answers the Inspector v2 production loader's
// reads with empty streams so the posture tail runs.
type inspectorStubTransport struct{ account string }

func (s inspectorStubTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body := `{"findings":[]}`
	switch {
	case strings.Contains(req.URL.Path, "status"):
		body = `{"accounts":[{"accountId":"` + s.account + `","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`
	case strings.Contains(req.URL.Path, "aggregation"):
		body = `{"aggregationType":"ACCOUNT","responses":[]}`
	case strings.Contains(req.URL.Path, "coverage"):
		body = `{"coveredResources":[]}`
	}
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: req,
	}, nil
}

// collectPostureForTest runs one production-loader inspector2 claim over
// the stub transport so the posture tail records its pages and duration
// onto the caller's bootstrap.
func collectPostureForTest(t *testing.T, ctx context.Context, logger *slog.Logger) {
	t.Helper()
	reader := live.Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			return aws.Config{
				Region: region, BaseEndpoint: aws.String("https://stub.invalid"),
				HTTPClient: &http.Client{Transport: inspectorStubTransport{account: "111122223333"}},
				Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
				}),
			}, nil
		},
		VerifyIdentity: func(context.Context, aws.Config) (live.VerifiedIdentity, error) {
			return live.VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, nil
		},
		Logger: logger,
	}
	_, err := reader.CollectReport(ctx, live.Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"},
		Services: []string{"inspector2"}, Limits: collector.DefaultResourceUse(),
	})
	if err != nil {
		t.Fatalf("posture CollectReport error = %v", err)
	}
}

var errWriteFailed = errors.New("write failed")

// zeroBackoff removes retry sleep delays in live telemetry tests.
var zeroBackoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })

type closedBodyReadCloser struct{}

func (closedBodyReadCloser) Read([]byte) (int, error) { return 0, net.ErrClosed }
func (closedBodyReadCloser) Close() error             { return nil }

// multiClassRetryTransport injects six distinct retryable AWS SDK error
// classes (throttled, transient_5xx, timeout, closed_connection,
// network_error, clock_skew) on consecutive attempts before returning 200 OK
// so real SDK calls exercise the claim-wide retry tally across error classes.
type multiClassRetryTransport struct {
	attempts atomic.Int32
}

func (tr *multiClassRetryTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	isXML := req.Header.Get("Content-Type") == "application/x-www-form-urlencoded"
	switch tr.attempts.Add(1) {
	case 1:
		return retryStubResponse(req, http.StatusTooManyRequests, isXML, "ThrottlingException", "slow down"), nil
	case 2:
		return retryStubResponse(req, http.StatusServiceUnavailable, isXML, "InternalError", "unavailable"), nil
	case 3:
		return retryStubResponse(req, http.StatusRequestTimeout, isXML, "RequestTimeout", "timed out"), nil
	case 4:
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       closedBodyReadCloser{},
			Request:    req,
		}, nil
	case 5:
		return nil, io.ErrUnexpectedEOF
	case 6:
		return retryStubResponse(req, http.StatusForbidden, isXML, "RequestTimeTooSkewed", "clock skew"), nil
	default:
		if isXML {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"text/xml"}},
				Body: io.NopCloser(strings.NewReader(
					`<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><Roles/><IsTruncated>false</IsTruncated></ListRolesResult></ListRolesResponse>`,
				)),
				Request: req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"findings":[]}`)),
			Request:    req,
		}, nil
	}
}

func retryStubResponse(req *http.Request, status int, isXML bool, code, msg string) *http.Response {
	if isXML {
		body := `<ErrorResponse><Error><Code>` + code + `</Code><Message>` + msg + `</Message></Error></ErrorResponse>`
		return &http.Response{
			StatusCode: status,
			Header:     http.Header{"Content-Type": []string{"text/xml"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}
	}
	body := `{"message":"` + msg + `"}`
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}, "x-amzn-errortype": []string{code}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

// mixedOutcomeLoaders builds 30 service loaders that hit every bounded
// service-read outcome (ok, throttled, access_denied, not_found,
// network_timeout, loader_error) plus multi-class SDK retries across the 10
// test regions. Global services (read only in the first region) throttle on
// the initial pass and succeed on the end-of-pass retry so all 30 services
// emit both ok and error call series plus a throttle series.
func mixedOutcomeLoaders() map[string]live.Loader {
	global := map[string]bool{"cloudfront": true, "iam": true, "route53": true, "trustedadvisor": true}
	loaders := make(map[string]live.Loader, len(live.SupportedServices))
	for idx, service := range live.SupportedServices {
		svc := service
		useIAM := idx%2 == 1
		var globalCalls atomic.Int32
		loaders[svc] = func(ctx context.Context, cfg aws.Config, _ live.VerifiedIdentity) ([]collector.Record, error) {
			if global[svc] && globalCalls.Add(1) == 1 {
				return nil, &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}
			}
			switch cfg.Region {
			case "us-east-2":
				return nil, &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}
			case "us-west-1":
				return nil, &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied"}
			case "us-west-2":
				return nil, &smithy.GenericAPIError{Code: "ResourceNotFoundException", Message: "missing"}
			case "eu-west-1":
				return nil, &smithy.GenericAPIError{Code: "RequestTimeout", Message: "timed out"}
			case "eu-west-2":
				return nil, errors.New("synthetic loader failure")
			case "eu-central-1":
				cfg.HTTPClient = &http.Client{Transport: &multiClassRetryTransport{}}
				cfg.BaseEndpoint = aws.String("https://stub.invalid")
				cfg.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
					return aws.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
				})
				var err error
				if useIAM {
					_, err = awsiam.NewFromConfig(cfg).ListRoles(ctx, &awsiam.ListRolesInput{})
				} else {
					_, err = awsinspector2.NewFromConfig(cfg).ListFindings(ctx, &awsinspector2.ListFindingsInput{})
				}
				if err != nil {
					return nil, err
				}
			}
			return []collector.Record{{ID: "arn:aws:" + svc + ":" + cfg.Region + ":111122223333:r1", Name: "r1"}}, nil
		}
	}
	return loaders
}

// assertMixedOutcomeTelemetrySeries verifies that a mixed-outcome worst-case
// run actually populated multiple read outcomes and multiple retry error
// classes while keeping every metric strictly within its cardinality bound.
func assertMixedOutcomeTelemetrySeries(t *testing.T, tel *sdk.Telemetry) {
	t.Helper()
	prefix := collector.MetricsPrefix
	readOutcomes := map[string]bool{}
	retryClasses := map[string]bool{}
	apiCallSeries, throttleSeries := 0, 0
	for _, c := range tel.Counters {
		switch c.Name {
		case prefix + "aws_api_calls_total":
			apiCallSeries++
			if c.Labels["outcome"] != "ok" && c.Labels["outcome"] != "error" {
				t.Errorf("aws_api_calls_total outcome = %q, want ok or error", c.Labels["outcome"])
			}
		case prefix + "aws_api_throttles_total":
			throttleSeries++
			if _, ok := c.Labels["outcome"]; ok {
				t.Errorf("aws_api_throttles_total carries redundant outcome label: %v", c.Labels)
			}
		case prefix + "aws_sdk_retries_total":
			if _, ok := c.Labels["service"]; ok {
				t.Errorf("aws_sdk_retries_total carries unbounded service label: %v", c.Labels)
			}
			retryClasses[c.Labels["error_class"]] = true
		}
	}
	for _, h := range tel.Histograms {
		if h.Name == prefix+"read_duration_seconds" {
			if _, ok := h.Labels["service"]; ok {
				t.Errorf("read_duration_seconds carries service label: %v", h.Labels)
			}
			readOutcomes[h.Labels["outcome"]] = true
		}
	}
	for _, want := range []string{"ok", "throttled", "access_denied", "not_found", "network_timeout", "loader_error"} {
		if !readOutcomes[want] {
			t.Errorf("read_duration_seconds missing outcome %q (got %v)", want, readOutcomes)
		}
	}
	if len(retryClasses) < 5 {
		t.Errorf("aws_sdk_retries_total error_class count = %d (%v), want >= 5 distinct retry classes", len(retryClasses), retryClasses)
	}
	if apiCallSeries != 2*len(live.SupportedServices) {
		t.Errorf("aws_api_calls_total series = %d, want %d (30 services x ok/error)", apiCallSeries, 2*len(live.SupportedServices))
	}
	if throttleSeries != len(live.SupportedServices) {
		t.Errorf("aws_api_throttles_total series = %d, want %d (30 services)", throttleSeries, len(live.SupportedServices))
	}
}

// assertSpanParentage proves a service_read span parents under the
// collect span in the incoming trace.
func assertSpanParentage(t *testing.T, recorder *tracetest.SpanRecorder) {
	t.Helper()
	var collectSpanID, readParentID, readTraceID string
	for _, ended := range recorder.Ended() {
		switch ended.Name() {
		case spanCollect:
			collectSpanID = ended.SpanContext().SpanID().String()
		case "aws_cloud.service_read":
			readParentID = ended.Parent().SpanID().String()
			readTraceID = ended.SpanContext().TraceID().String()
		}
	}
	if collectSpanID == "" || readParentID == "" {
		t.Fatalf("ended spans missing collect or service_read (collect=%q readParent=%q)", collectSpanID, readParentID)
	}
	if readParentID != collectSpanID || readTraceID != testTraceID {
		t.Fatalf("service_read parent = %v trace = %v, want parent %v in trace %s", readParentID, readTraceID, collectSpanID, testTraceID)
	}
}

// assertReadLogsTraced proves service read and posture read stderr lines
// carry both message keys and the incoming trace context.
func assertReadLogsTraced(t *testing.T, stderr string) {
	t.Helper()
	saw := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(stderr), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) != nil {
			continue
		}
		msg, ok := record["msg"].(string)
		if !ok || (msg != "service read" && msg != "posture read") {
			continue
		}
		saw[msg] = true
		if record["message"] != msg || record["trace_id"] != testTraceID {
			t.Fatalf("%s record = %v, want dual keys and trace %s", msg, record, testTraceID)
		}
		if sid, ok := record["span_id"].(string); !ok || sid == "" || sid == "0000000000000000" {
			t.Fatalf("%s span_id = %v, want non-empty", msg, record["span_id"])
		}
	}
	if !saw["service read"] || !saw["posture read"] {
		t.Fatalf("saw = %v, want service read and posture read lines; stderr: %s", saw, stderr)
	}
}
