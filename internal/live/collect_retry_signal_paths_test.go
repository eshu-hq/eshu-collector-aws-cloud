// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestSDKRetrySignalContainerCredentialEndpoint proves retries against a
// container credentials endpoint (AWS_CONTAINER_CREDENTIALS_FULL_URI) that runs
// lazily inside an IAM service call are labeled service="credential_endpoint"
// (never misattributed as "iam" or "sts"), and do not inflate the calling
// service's "service read" sdk_retries counter.
func TestSDKRetrySignalContainerCredentialEndpoint(t *testing.T) {
	isolateAWSEnv(t)
	for _, key := range []string{
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"AWS_WEB_IDENTITY_TOKEN_FILE",
		"AWS_ROLE_ARN",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	} {
		t.Setenv(key, "")
	}

	var credHits, iamHits atomic.Int32
	credServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/creds" {
			t.Errorf("unexpected credential endpoint path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if credHits.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			if _, err := io.WriteString(w, `{"code":"InternalFailure","message":"temporary fault"}`); err != nil {
				t.Errorf("write credential 500: %v", err)
			}
			return
		}
		if _, err := io.WriteString(w, `{"AccessKeyId":"ASIAEXAMPLE","SecretAccessKey":"secret","Token":"token","Expiration":"2030-01-01T00:00:00Z"}`); err != nil {
			t.Errorf("write credential 200: %v", err)
		}
	}))
	t.Cleanup(credServer.Close)

	iamServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		iamHits.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		if _, err := io.WriteString(w,
			`<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><Roles/><IsTruncated>false</IsTruncated></ListRolesResult></ListRolesResponse>`,
		); err != nil {
			t.Errorf("write iam response: %v", err)
		}
	}))
	t.Cleanup(iamServer.Close)

	t.Setenv("AWS_CONTAINER_CREDENTIALS_FULL_URI", credServer.URL+"/creds")
	t.Setenv("AWS_ENDPOINT_URL_IAM", iamServer.URL)

	var logs bytes.Buffer
	c := Collector{
		Backoff:        zeroBackoff,
		Logger:         slog.New(slog.NewJSONHandler(&logs, nil)),
		VerifyIdentity: verifiedIdentity,
		Loaders: map[string]Loader{
			"iam": func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
				if _, err := awsiam.NewFromConfig(cfg).ListRoles(ctx, &awsiam.ListRolesInput{}); err != nil {
					return nil, err
				}
				return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
			},
		},
	}

	outcome, err := c.CollectReport(context.Background(), Config{
		AccountID: "111122223333",
		Regions:   []string{"us-east-1"},
		Services:  []string{"iam"},
		Retry:     RetryConfig{MaxAttempts: 4},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if credHits.Load() != 2 || iamHits.Load() != 1 {
		t.Fatalf("hits = creds:%d iam:%d, want 2 / 1", credHits.Load(), iamHits.Load())
	}

	want := []SDKRetryCount{
		{Service: retryServiceCredentialEndpoint, Region: "us-east-1", ErrorClass: retryErrorClassTransient5xx, Count: 1},
	}
	if !slices.Equal(outcome.SDKRetries(), want) {
		t.Fatalf("outcome.SDKRetries() = %+v, want %+v", outcome.SDKRetries(), want)
	}

	var sawServiceRead bool
	var retryLines []SDKRetryCount
	for _, line := range logLines(t, &logs) {
		switch line["msg"] {
		case "service read":
			sawServiceRead = true
			if line["service"] != "iam" {
				t.Fatalf("unexpected service read line: %v", line)
			}
			if line["sdk_retries"] != float64(0) {
				t.Fatalf("iam service read sdk_retries = %v, want 0 (credential endpoint retry must not be attributed to iam)", line["sdk_retries"])
			}
		case "aws sdk retries":
			count, ok := line["retried_attempts"].(float64)
			if !ok {
				t.Fatalf("aws sdk retries line missing numeric retried_attempts: %v", line)
			}
			retryLines = append(retryLines, SDKRetryCount{
				Service:    logString(line, "service"),
				Region:     logString(line, "region"),
				ErrorClass: logString(line, "error_class"),
				Count:      int(count),
			})
		}
	}
	if !sawServiceRead {
		t.Fatalf("missing iam service read log line; logs = %s", logs.String())
	}
	if !slices.Equal(retryLines, want) {
		t.Fatalf("logged aws sdk retries = %+v, want %+v", retryLines, want)
	}
}

// TestSDKRetrySignalInspector2PostureTail proves retried SDK attempts during
// the end-of-claim Inspector v2 vulnerability posture read increment the
// "posture read" sdk_retries counter (without leaking onto the earlier
// inspector2 "service read" line) and emit the inspector2 aws sdk retries bucket.
func TestSDKRetrySignalInspector2PostureTail(t *testing.T) {
	t.Parallel()

	stub := newTailStub(t, func(w http.ResponseWriter, _ *http.Request, call tailStubCall) bool {
		if call.kind == "posture" && call.n == 1 {
			serveJSONError(t, w, http.StatusServiceUnavailable, "ServiceUnavailableException")
			return true
		}
		return false
	})

	config := Config{
		AccountID: "123456789012",
		Regions:   []string{"us-east-1"},
		Services:  []string{"inspector2"},
		Limits:    collector.DefaultResourceUse(),
		Retry:     RetryConfig{MaxAttempts: 4},
	}

	var logs bytes.Buffer
	c := findingRetryCollector(stubAWSConfig(t, stub))
	c.Logger = slog.New(slog.NewJSONHandler(&logs, nil))
	c.Loaders = configureInspector2Loader(map[string]Loader{}, config, cfgTimeFixed)

	outcome, err := c.CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if got := stub.saw("us-east-1", "posture"); got != 2 {
		t.Fatalf("inspector2 posture ListFindings hits = %d, want 2 (1 transient 503 + recovery)", got)
	}

	want := []SDKRetryCount{
		{Service: "inspector2", Region: "us-east-1", ErrorClass: retryErrorClassTransient5xx, Count: 1},
	}
	if !slices.Equal(outcome.SDKRetries(), want) {
		t.Fatalf("outcome.SDKRetries() = %+v, want %+v", outcome.SDKRetries(), want)
	}

	var sawServiceRead, sawPostureRead bool
	var retryLines []SDKRetryCount
	for _, line := range logLines(t, &logs) {
		switch line["msg"] {
		case "service read":
			sawServiceRead = true
			if line["sdk_retries"] != float64(0) {
				t.Fatalf("inspector2 service read sdk_retries = %v, want 0", line["sdk_retries"])
			}
		case "posture read":
			sawPostureRead = true
			if line["outcome"] != "ok" {
				t.Fatalf("posture read outcome = %v, want ok", line["outcome"])
			}
			if line["sdk_retries"] != float64(1) {
				t.Fatalf("posture read sdk_retries = %v, want 1", line["sdk_retries"])
			}
		case "aws sdk retries":
			count, ok := line["retried_attempts"].(float64)
			if !ok {
				t.Fatalf("aws sdk retries line missing numeric retried_attempts: %v", line)
			}
			retryLines = append(retryLines, SDKRetryCount{
				Service:    logString(line, "service"),
				Region:     logString(line, "region"),
				ErrorClass: logString(line, "error_class"),
				Count:      int(count),
			})
		}
	}
	if !sawServiceRead || !sawPostureRead {
		t.Fatalf("sawServiceRead=%v sawPostureRead=%v, want both true; logs=%s", sawServiceRead, sawPostureRead, logs.String())
	}
	if !slices.Equal(retryLines, want) {
		t.Fatalf("logged aws sdk retries = %+v, want %+v", retryLines, want)
	}
}

// TestSDKRetrySignalAssumeScopeRoleSTS proves retries during the production
// AssumeScopeRole STS exchange through CollectReport are captured in the "sts"
// bucket of both Outcome.SDKRetries() and the "aws sdk retries" log record.
func TestSDKRetrySignalAssumeScopeRoleSTS(t *testing.T) {
	t.Parallel()

	var stsHits atomic.Int32
	transport := stubRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		bodyBytes, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		form := string(bodyBytes)
		if !strings.Contains(form, "Action=AssumeRole") {
			t.Errorf("unexpected SDK request body: %s", form)
			return nil, io.ErrUnexpectedEOF
		}
		if stsHits.Add(1) == 1 {
			return &http.Response{
				StatusCode: http.StatusBadRequest,
				Header:     http.Header{"Content-Type": []string{"text/xml"}},
				Body:       io.NopCloser(strings.NewReader(stubThrottleResponse)),
				Request:    req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/xml"}},
			Body:       io.NopCloser(strings.NewReader(stubAssumeRoleResponse)),
			Request:    req,
		}, nil
	})

	var logs bytes.Buffer
	c := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			return retrySignalBaseConfig(region, transport), nil
		},
		AssumeRole:     AssumeScopeRole,
		VerifyIdentity: verifiedIdentity,
		Backoff:        zeroBackoff,
		Logger:         slog.New(slog.NewJSONHandler(&logs, nil)),
		Loaders: map[string]Loader{
			"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
			},
		},
	}

	outcome, err := c.CollectReport(context.Background(), Config{
		AccountID:  "111122223333",
		Regions:    []string{"us-east-1"},
		Services:   []string{"iam"},
		RoleARN:    "arn:aws:iam::111122223333:role/irsa-eshu-aws-collector-cross-account-role",
		ExternalID: "ext-id",
		Retry:      RetryConfig{MaxAttempts: 4},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if stsHits.Load() != 2 {
		t.Fatalf("AssumeScopeRole STS hits = %d, want 2 (1 throttle + recovery)", stsHits.Load())
	}

	want := []SDKRetryCount{
		{Service: "sts", Region: "us-east-1", ErrorClass: retryErrorClassThrottled, Count: 1},
	}
	if !slices.Equal(outcome.SDKRetries(), want) {
		t.Fatalf("outcome.SDKRetries() = %+v, want %+v", outcome.SDKRetries(), want)
	}

	var sawServiceRead bool
	var retryLines []SDKRetryCount
	for _, line := range logLines(t, &logs) {
		switch line["msg"] {
		case "service read":
			sawServiceRead = true
			if line["sdk_retries"] != float64(0) {
				t.Fatalf("iam service read sdk_retries = %v, want 0", line["sdk_retries"])
			}
		case "aws sdk retries":
			count, ok := line["retried_attempts"].(float64)
			if !ok {
				t.Fatalf("aws sdk retries line missing numeric retried_attempts: %v", line)
			}
			retryLines = append(retryLines, SDKRetryCount{
				Service:    logString(line, "service"),
				Region:     logString(line, "region"),
				ErrorClass: logString(line, "error_class"),
				Count:      int(count),
			})
		}
	}
	if !sawServiceRead {
		t.Fatalf("missing iam service read log line; logs = %s", logs.String())
	}
	if !slices.Equal(retryLines, want) {
		t.Fatalf("logged aws sdk retries = %+v, want %+v", retryLines, want)
	}
}
