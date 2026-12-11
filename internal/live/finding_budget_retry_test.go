// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// findingRetryCollector builds a collector over one stub AWS config whose SDK
// retries are off (one attempt) and whose backoff is zero, so a throttle
// reaches the end-of-pass retry instead of being absorbed inside the SDK.
func findingRetryCollector(cfg aws.Config) Collector {
	return Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now:     cfgTimeFixed,
		Backoff: zeroBackoff,
	}
}

// TestSecurityHubThrottledProductRetryKeepsClaimBudget proves a throttle on
// the last product does not burn the claim-wide finding budget the earlier
// products consumed during the failed attempt: the end-of-pass retry re-reads
// every product and returns the same findings as an unthrottled run, with no
// cap_truncated denial.
func TestSecurityHubThrottledProductRetryKeepsClaimBudget(t *testing.T) {
	t.Parallel()

	products := []string{"GuardDuty", "Security Hub", "Health", "Inspector", "Config"}
	run := func(throttleLast bool) (Outcome, int32) {
		var lastProductCalls atomic.Int32
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/accounts":
				serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
			case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
				serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
			case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
				serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
			case r.Method == http.MethodPost && r.URL.Path == "/findings":
				var body struct {
					Filters struct {
						ProductName []struct {
							Value string `json:"Value"`
						} `json:"ProductName"`
					} `json:"Filters"`
				}
				mustDecodeJSON(t, r, &body)
				product := body.Filters.ProductName[0].Value
				if product != "Config" {
					serveJSON(t, mustSecurityHubFindingsResponse(product, 50, ""))(w, r)
					return
				}
				if lastProductCalls.Add(1) == 1 && throttleLast {
					serveJSONError(t, w, http.StatusTooManyRequests, "ThrottlingException")
					return
				}
				serveJSON(t, `{"Findings":[]}`)(w, r)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		config := Config{
			AccountID: "123456789012", Regions: []string{"us-east-1"}, Services: []string{"securityhub"},
			Limits: collector.DefaultResourceUse(), Retry: RetryConfig{MaxAttempts: 1},
			SecurityHubFindings: SecurityHubFindingsConfig{MaxFindings: 200, MaxFindingsPerProduct: 50, Products: products},
		}
		outcome, err := findingRetryCollector(cfg).CollectReport(context.Background(), config)
		if err != nil {
			t.Fatalf("CollectReport(throttleLast=%v) error = %v", throttleLast, err)
		}
		return outcome, lastProductCalls.Load()
	}
	baseline, _ := run(false)
	got, lastCalls := run(true)
	if lastCalls != 2 {
		t.Fatalf("throttled product reads = %d, want the first attempt plus one end-of-pass retry", lastCalls)
	}
	if len(baseline.SecurityFindings) != 200 {
		t.Fatalf("baseline findings = %d, want 200", len(baseline.SecurityFindings))
	}
	if len(got.SecurityFindings) != len(baseline.SecurityFindings) {
		t.Fatalf("retried findings = %d, want %d (an unthrottled run)", len(got.SecurityFindings), len(baseline.SecurityFindings))
	}
	if len(got.WarningObservations) != 0 {
		t.Fatalf("warnings = %+v, want none after the retry recovered", got.WarningObservations)
	}
}

// TestGuardDutyThrottledDetectorRetryKeepsClaimBudget is the multi-detector
// twin: a throttle on the third detector must not leave the first two
// detectors' findings consumed against the budget the retry starts from.
func TestGuardDutyThrottledDetectorRetryKeepsClaimBudget(t *testing.T) {
	t.Parallel()

	run := func(throttleThird bool) (Outcome, int32) {
		var thirdCalls atomic.Int32
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path := r.URL.Path
			switch {
			case r.Method == http.MethodGet && path == "/detector":
				serveJSON(t, `{"detectorIds":["det-1","det-2","det-3"]}`)(w, r)
			case r.Method == http.MethodGet && path == "/detector/det-3":
				if thirdCalls.Add(1) == 1 && throttleThird {
					serveJSONError(t, w, http.StatusTooManyRequests, "ThrottlingException")
					return
				}
				serveJSON(t, `{"status":"ENABLED"}`)(w, r)
			case r.Method == http.MethodGet && strings.HasSuffix(path, "/publishingDestination"):
				serveJSON(t, `{"destinations":[]}`)(w, r)
			case r.Method == http.MethodGet && strings.HasPrefix(path, "/detector/"):
				serveJSON(t, `{"status":"ENABLED"}`)(w, r)
			case r.Method == http.MethodPost && path == "/detector/det-1/findings":
				serveJSON(t, `{"findingIds":["d1-f1","d1-f2","d1-f3"]}`)(w, r)
			case r.Method == http.MethodPost && path == "/detector/det-2/findings":
				serveJSON(t, `{"findingIds":["d2-f1","d2-f2","d2-f3"]}`)(w, r)
			case r.Method == http.MethodPost && path == "/detector/det-3/findings":
				serveJSON(t, `{"findingIds":[]}`)(w, r)
			case r.Method == http.MethodPost && strings.HasSuffix(path, "/findings/get"):
				var body struct {
					FindingIds []string `json:"findingIds"`
				}
				mustDecodeJSON(t, r, &body)
				serveJSON(t, mustFindingsResponse(body.FindingIds))(w, r)
			case r.Method == http.MethodPost && strings.HasSuffix(path, "/findings/statistics"):
				serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		config := Config{
			AccountID: "123456789012", Regions: []string{"us-east-1"}, Services: []string{"guardduty"},
			Limits: collector.DefaultResourceUse(), Retry: RetryConfig{MaxAttempts: 1},
			GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 6},
		}
		outcome, err := findingRetryCollector(cfg).CollectReport(context.Background(), config)
		if err != nil {
			t.Fatalf("CollectReport(throttleThird=%v) error = %v", throttleThird, err)
		}
		return outcome, thirdCalls.Load()
	}
	baseline, _ := run(false)
	got, thirdCalls := run(true)
	if thirdCalls != 2 {
		t.Fatalf("throttled detector reads = %d, want the first attempt plus one end-of-pass retry", thirdCalls)
	}
	if len(baseline.SecurityFindings) != 6 {
		t.Fatalf("baseline findings = %d, want 6", len(baseline.SecurityFindings))
	}
	if len(got.SecurityFindings) != len(baseline.SecurityFindings) {
		t.Fatalf("retried findings = %d, want %d (an unthrottled run)", len(got.SecurityFindings), len(baseline.SecurityFindings))
	}
	if len(got.WarningObservations) != 0 {
		t.Fatalf("warnings = %+v, want none after the retry recovered", got.WarningObservations)
	}
}
