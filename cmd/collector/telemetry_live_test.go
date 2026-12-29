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
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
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
