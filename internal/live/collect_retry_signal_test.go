// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsec2 "github.com/aws/aws-sdk-go-v2/service/ec2"
	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestSDKRetrySignalCapturesRecoveredClosedConnectionAndThrottle proves
// retried-and-recovered SDK attempts — previously invisible in service read
// logs — emit exact (service, region, error_class, retried_attempts) counts
// and per-read sdk_retries while zero-retry services report sdk_retries=0,
// under both the shipped default adaptive retry mode and standard retry mode.
func TestSDKRetrySignalCapturesRecoveredClosedConnectionAndThrottle(t *testing.T) {
	t.Parallel()

	modes := []struct {
		name     string
		override aws.RetryMode
		wantMode aws.RetryMode
	}{
		{name: "adaptive default", override: "", wantMode: aws.RetryModeAdaptive},
		{name: "standard", override: aws.RetryModeStandard, wantMode: aws.RetryModeStandard},
	}

	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var inspHits, ec2Hits, iamHits atomic.Int32
			transport := stubRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch {
				case req.URL.Path == "/findings/list":
					if inspHits.Add(1) == 1 {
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
				case req.Header.Get("Content-Type") == "application/x-www-form-urlencoded":
					bodyBytes, err := io.ReadAll(req.Body)
					if err != nil {
						return nil, err
					}
					form := string(bodyBytes)
					if strings.Contains(form, "Action=DescribeRegions") {
						switch ec2Hits.Add(1) {
						case 1:
							return &http.Response{
								StatusCode: http.StatusServiceUnavailable,
								Header:     http.Header{"Content-Type": []string{"text/xml"}},
								Body: io.NopCloser(strings.NewReader(
									`<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>throttled</Message></Error></Errors><RequestID>r1</RequestID></Response>`,
								)),
								Request: req,
							}, nil
						case 2:
							return &http.Response{
								StatusCode: http.StatusServiceUnavailable,
								Header:     http.Header{"Content-Type": []string{"text/xml"}},
								Body: io.NopCloser(strings.NewReader(
									`<Response><Errors><Error><Code>InternalError</Code><Message>server fault</Message></Error></Errors><RequestID>r2</RequestID></Response>`,
								)),
								Request: req,
							}, nil
						default:
							return &http.Response{
								StatusCode: http.StatusOK,
								Header:     http.Header{"Content-Type": []string{"text/xml"}},
								Body: io.NopCloser(strings.NewReader(
									`<DescribeRegionsResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><regionInfo/></DescribeRegionsResponse>`,
								)),
								Request: req,
							}, nil
						}
					}
					if strings.Contains(form, "Action=ListRoles") {
						iamHits.Add(1)
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"text/xml"}},
							Body: io.NopCloser(strings.NewReader(
								`<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><Roles/><IsTruncated>false</IsTruncated></ListRolesResult></ListRolesResponse>`,
							)),
							Request: req,
						}, nil
					}
				}
				t.Errorf("unexpected SDK request: %s %s", req.Method, req.URL.String())
				return nil, fmt.Errorf("unexpected request")
			})

			var logs bytes.Buffer
			var sawMode aws.RetryMode
			c := Collector{
				LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
					cfg := retrySignalBaseConfig(region, transport)
					cfg.RetryMode = tc.override
					return cfg, nil
				},
				VerifyIdentity: verifiedIdentity,
				Backoff:        zeroBackoff,
				Logger:         slog.New(slog.NewJSONHandler(&logs, nil)),
				Loaders: map[string]Loader{
					"inspector2": func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
						sawMode = cfg.RetryMode
						if cfg.Region != "us-east-1" {
							return []collector.Record{{ID: "insp-ok", Name: "insp-ok"}}, nil
						}
						if _, err := awsinspector2.NewFromConfig(cfg).ListFindings(ctx, &awsinspector2.ListFindingsInput{}); err != nil {
							return nil, err
						}
						return []collector.Record{{ID: "insp-1", Name: "insp-1"}}, nil
					},
					"ec2": func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
						if cfg.Region != "us-west-2" {
							return []collector.Record{{ID: "ec2-ok", Name: "ec2-ok"}}, nil
						}
						if _, err := awsec2.NewFromConfig(cfg).DescribeRegions(ctx, &awsec2.DescribeRegionsInput{}); err != nil {
							return nil, err
						}
						return []collector.Record{{ID: "ec2-1", Name: "ec2-1"}}, nil
					},
					"iam": func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
						if _, err := awsiam.NewFromConfig(cfg).ListRoles(ctx, &awsiam.ListRolesInput{}); err != nil {
							return nil, err
						}
						return []collector.Record{{ID: "iam-1", Name: "iam-1"}}, nil
					},
				},
			}

			outcome, err := c.CollectReport(context.Background(), Config{
				AccountID: "111122223333",
				Regions:   []string{"us-east-1", "us-west-2"},
				Services:  []string{"inspector2", "ec2", "iam"},
				Retry:     RetryConfig{MaxAttempts: 5},
			})
			if err != nil {
				t.Fatalf("CollectReport error = %v", err)
			}
			if sawMode != tc.wantMode {
				t.Fatalf("loader saw RetryMode = %q, want %q", sawMode, tc.wantMode)
			}
			if inspHits.Load() != 2 || ec2Hits.Load() != 3 || iamHits.Load() != 1 {
				t.Fatalf("hits = insp:%d ec2:%d iam:%d, want 2 / 3 / 1", inspHits.Load(), ec2Hits.Load(), iamHits.Load())
			}

			wantCounts := []SDKRetryCount{
				{Service: "inspector2", Region: "us-east-1", ErrorClass: retryErrorClassClosedConnection, Count: 1},
				{Service: "ec2", Region: "us-west-2", ErrorClass: retryErrorClassThrottled, Count: 1},
				{Service: "ec2", Region: "us-west-2", ErrorClass: retryErrorClassTransient5xx, Count: 1},
			}
			if !slices.Equal(outcome.SDKRetries(), wantCounts) {
				t.Fatalf("outcome.SDKRetries() = %+v, want %+v", outcome.SDKRetries(), wantCounts)
			}

			serviceReadRetries := map[string]float64{}
			var retryLines []SDKRetryCount
			for _, line := range logLines(t, &logs) {
				switch line["msg"] {
				case "service read":
					key := logString(line, "service") + "/" + logString(line, "region")
					got, ok := line["sdk_retries"].(float64)
					if !ok {
						t.Fatalf("service read line for %s missing numeric sdk_retries: %v", key, line)
					}
					serviceReadRetries[key] = got
				case "aws sdk retries":
					if line["account_id"] != "111122223333" {
						t.Fatalf("aws sdk retries line missing account_id: %v", line)
					}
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

			if !slices.Equal(retryLines, wantCounts) {
				t.Fatalf("logged aws sdk retries = %+v, want %+v", retryLines, wantCounts)
			}
			if serviceReadRetries["inspector2/us-east-1"] != 1 {
				t.Fatalf("inspector2/us-east-1 service read sdk_retries = %v, want 1", serviceReadRetries["inspector2/us-east-1"])
			}
			if serviceReadRetries["ec2/us-west-2"] != 2 {
				t.Fatalf("ec2/us-west-2 service read sdk_retries = %v, want 2", serviceReadRetries["ec2/us-west-2"])
			}
			if serviceReadRetries["iam/us-east-1"] != 0 {
				t.Fatalf("iam/us-east-1 service read sdk_retries = %v, want 0", serviceReadRetries["iam/us-east-1"])
			}
		})
	}
}

// TestSDKRetrySignalCapturesExhaustedRetriesOnFailure proves retries that still
// fail after hitting max_attempts are emitted in both service read and the
// aws sdk retries signal even when CollectReport returns an error.
func TestSDKRetrySignalCapturesExhaustedRetriesOnFailure(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	transport := stubRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		hits.Add(1)
		return &http.Response{
			StatusCode: http.StatusServiceUnavailable,
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"__type":"ServiceUnavailableException","message":"unavailable"}`)),
			Request:    req,
		}, nil
	})

	var logs bytes.Buffer
	c := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			cfg := retrySignalBaseConfig(region, transport)
			cfg.RetryMode = aws.RetryModeStandard
			return cfg, nil
		},
		VerifyIdentity: verifiedIdentity,
		Backoff:        zeroBackoff,
		Logger:         slog.New(slog.NewJSONHandler(&logs, nil)),
		Loaders: map[string]Loader{
			"inspector2": func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
				_, err := awsinspector2.NewFromConfig(cfg).ListFindings(ctx, &awsinspector2.ListFindingsInput{})
				return nil, err
			},
		},
	}

	_, err := c.CollectReport(context.Background(), Config{
		AccountID: "111122223333",
		Regions:   []string{"us-east-1"},
		Services:  []string{"inspector2"},
		Retry:     RetryConfig{MaxAttempts: 3},
	})
	if err == nil {
		t.Fatal("CollectReport error = nil, want failure after exhausting attempts")
	}
	if hits.Load() != 3 {
		t.Fatalf("hits = %d, want 3 (1 initial + 2 retries)", hits.Load())
	}

	var sawServiceRead, sawRetrySignal bool
	for _, line := range logLines(t, &logs) {
		switch line["msg"] {
		case "service read":
			sawServiceRead = true
			if line["sdk_retries"] != float64(2) {
				t.Fatalf("service read sdk_retries = %v, want 2", line["sdk_retries"])
			}
		case "aws sdk retries":
			sawRetrySignal = true
			if line["service"] != "inspector2" || line["region"] != "us-east-1" ||
				line["error_class"] != retryErrorClassTransient5xx || line["retried_attempts"] != float64(2) {
				t.Fatalf("aws sdk retries line = %v, want inspector2/us-east-1/transient_5xx=2", line)
			}
		}
	}
	if !sawServiceRead || !sawRetrySignal {
		t.Fatalf("sawServiceRead=%v sawRetrySignal=%v, want both true", sawServiceRead, sawRetrySignal)
	}
}

// TestSDKRetrySignalZeroRetriesEmitsZeroCounts proves calls with zero retries
// (both clean success and immediate non-retryable failure) emit sdk_retries=0
// and zero aws sdk retries records.
func TestSDKRetrySignalZeroRetriesEmitsZeroCounts(t *testing.T) {
	t.Parallel()

	transport := stubRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/findings/list" {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"__type":"AccessDeniedException","message":"denied"}`)),
				Request:    req,
			}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/xml"}},
			Body: io.NopCloser(strings.NewReader(
				`<ListRolesResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListRolesResult><Roles/><IsTruncated>false</IsTruncated></ListRolesResult></ListRolesResponse>`,
			)),
			Request: req,
		}, nil
	})

	var logs bytes.Buffer
	c := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			cfg := retrySignalBaseConfig(region, transport)
			cfg.RetryMode = aws.RetryModeStandard
			return cfg, nil
		},
		VerifyIdentity: verifiedIdentity,
		Backoff:        zeroBackoff,
		Logger:         slog.New(slog.NewJSONHandler(&logs, nil)),
		Loaders: map[string]Loader{
			"iam": func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
				if _, err := awsiam.NewFromConfig(cfg).ListRoles(ctx, &awsiam.ListRolesInput{}); err != nil {
					return nil, err
				}
				return []collector.Record{{ID: "iam-1", Name: "iam-1"}}, nil
			},
			"inspector2": func(ctx context.Context, cfg aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
				_, err := awsinspector2.NewFromConfig(cfg).ListFindings(ctx, &awsinspector2.ListFindingsInput{})
				return nil, err
			},
		},
	}

	outcome, err := c.CollectReport(context.Background(), Config{
		AccountID: "111122223333",
		Regions:   []string{"us-east-1"},
		Services:  []string{"iam", "inspector2"},
		Retry:     RetryConfig{MaxAttempts: 5},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if len(outcome.SDKRetries()) != 0 {
		t.Fatalf("outcome.SDKRetries() = %+v, want empty", outcome.SDKRetries())
	}
	readCount := 0
	for _, line := range logLines(t, &logs) {
		if line["msg"] == "aws sdk retries" {
			t.Fatalf("unexpected aws sdk retries log line on zero-retry claim: %v", line)
		}
		if line["msg"] == "service read" {
			readCount++
			if line["sdk_retries"] != float64(0) {
				t.Fatalf("service read sdk_retries = %v, want 0 (%v)", line["sdk_retries"], line)
			}
		}
	}
	if readCount != 2 {
		t.Fatalf("service read count = %d, want 2", readCount)
	}
}

// TestSDKRetrySignalPreservesBuildableClientAndReachesAmbientIRSASTS proves
// the retry observer attaches via SDK middleware without replacing
// *awshttp.BuildableClient, and captures retries on the IRSA STS client built
// inside LoadDefaultConfig. Setting AWS_CA_BUNDLE forces LoadDefaultConfig to
// construct a non-nil *awshttp.BuildableClient so the type assertion always runs.
func TestSDKRetrySignalPreservesBuildableClientAndReachesAmbientIRSASTS(t *testing.T) {
	hits := irsaEnv(t, 2)
	t.Setenv("AWS_RETRY_MODE", "standard")

	tlsSrv := httptest.NewTLSServer(http.NewServeMux())
	t.Cleanup(tlsSrv.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write CA bundle: %v", err)
	}
	t.Setenv("AWS_CA_BUNDLE", caPath)

	var logs bytes.Buffer
	var sawClient aws.HTTPClient
	c := Collector{
		Backoff: zeroBackoff,
		Logger:  slog.New(slog.NewJSONHandler(&logs, nil)),
		VerifyIdentity: func(ctx context.Context, cfg aws.Config) (VerifiedIdentity, error) {
			sawClient = cfg.HTTPClient
			if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
				return VerifiedIdentity{}, err
			}
			return verifiedIdentity(ctx, cfg)
		},
		Loaders: map[string]Loader{
			"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
			},
		},
	}

	outcome, err := c.CollectReport(context.Background(), Config{
		AccountID: "111122223333",
		Regions:   []string{"us-east-1"},
		Services:  []string{"iam"},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("IRSA STS hits = %d, want 3 (2 throttles + success)", hits.Load())
	}
	if _, ok := sawClient.(*awshttp.BuildableClient); !ok {
		t.Fatalf("cfg.HTTPClient = %T, want non-nil *awshttp.BuildableClient preserved", sawClient)
	}
	want := []SDKRetryCount{{Service: "sts", Region: "us-east-1", ErrorClass: retryErrorClassThrottled, Count: 2}}
	if !slices.Equal(outcome.SDKRetries(), want) {
		t.Fatalf("outcome.SDKRetries() = %+v, want %+v", outcome.SDKRetries(), want)
	}
	found := false
	for _, line := range logLines(t, &logs) {
		if line["msg"] == "aws sdk retries" {
			found = true
			if line["service"] != "sts" || line["region"] != "us-east-1" ||
				line["error_class"] != retryErrorClassThrottled || line["retried_attempts"] != float64(2) {
				t.Fatalf("IRSA aws sdk retries line = %v, want sts/us-east-1/throttled=2", line)
			}
		}
	}
	if !found {
		t.Fatalf("missing aws sdk retries log line for ambient IRSA STS; logs = %s", logs.String())
	}
}
