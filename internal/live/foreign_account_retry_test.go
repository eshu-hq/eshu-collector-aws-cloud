// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// foreignRetryCollector is findingRetryCollector with the skip-record sink
// attached, so a throttle reaches the end-of-pass retry and the test can read
// what the operator would see.
func foreignRetryCollector(sink *syncBuffer, handler http.Handler, t *testing.T) Collector {
	c := findingRetryCollector(stubAWSConfig(t, handler))
	c.Logger = slog.New(slog.NewJSONHandler(sink, nil))
	return c
}

// requireOneSkipRecord fails unless the sink holds exactly one foreign-account
// skip record for the service, carrying want skipped findings.
func requireOneSkipRecord(t *testing.T, sink *syncBuffer, service string, want float64) {
	t.Helper()
	var matched []map[string]any
	for _, rec := range foreignSkipRecords(t, sink) {
		if rec["service"] == service {
			matched = append(matched, rec)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("%s skip records = %d (%v), want exactly 1: a throttled attempt that is re-read must not log or count its skips twice", service, len(matched), matched)
	}
	if got := matched[0]["skipped_foreign_account"]; got != want {
		t.Fatalf("%s skipped_foreign_account = %v, want %v", service, got, want)
	}
}

// TestSecurityHubThrottledRetryCountsForeignSkipsOnce proves a member-account
// finding skipped on a throttled first attempt is not counted again when the
// end-of-pass retry re-reads the product: the claim reports one skip record
// for the service-region, from the attempt whose result was recorded.
func TestSecurityHubThrottledRetryCountsForeignSkipsOnce(t *testing.T) {
	t.Parallel()

	const finding = `{"Id":%q,"AwsAccountId":%q,"GeneratorId":"g","Types":["t"],"Title":"t","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75}}`
	var configCalls atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			if body.Filters.ProductName[0].Value == "GuardDuty" {
				serveJSON(t, `{"Findings":[`+sprintfFinding(t, finding, "own-1", claimAccount)+`,`+sprintfFinding(t, finding, "member-1", memberAccount)+`]}`)(w, r)
				return
			}
			if configCalls.Add(1) == 1 {
				serveJSONError(t, w, http.StatusTooManyRequests, "ThrottlingException")
				return
			}
			serveJSON(t, `{"Findings":[]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	sink := &syncBuffer{}
	config := Config{
		AccountID: claimAccount, Regions: []string{"us-east-1"}, Services: []string{"securityhub"},
		Limits: collector.DefaultResourceUse(), Retry: RetryConfig{MaxAttempts: 1},
		SecurityHubFindings: SecurityHubFindingsConfig{MaxFindings: 200, MaxFindingsPerProduct: 50, Products: []string{"GuardDuty", "Config"}},
	}
	outcome, err := foreignRetryCollector(sink, handler, t).CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if configCalls.Load() != 2 {
		t.Fatalf("throttled product reads = %d, want the first attempt plus one end-of-pass retry", configCalls.Load())
	}
	if len(outcome.SecurityFindings) != 1 || outcome.SecurityFindings[0].FindingID != "own-1" {
		t.Fatalf("findings = %+v, want only the claim-account finding", outcome.SecurityFindings)
	}
	requireOneSkipRecord(t, sink, "securityhub", 1)
}

// TestGuardDutyThrottledRetryCountsForeignSkipsOnce is the GuardDuty twin: the
// archived-findings statistics read throttles after the member finding was
// skipped, and the retry re-reads the detector.
func TestGuardDutyThrottledRetryCountsForeignSkipsOnce(t *testing.T) {
	t.Parallel()

	var statsCalls atomic.Int32
	inner := guardDutyLoaderHandler(t, `{"findings":[`+
		`{"id":"gd-member","accountId":"210987654321","type":"Recon:IAMUser/UserPermissions","title":"member","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}},`+
		`{"id":"gd-own","accountId":"123456789012","type":"Recon:IAMUser/UserPermissions","title":"own","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}}]}`,
		http.StatusOK)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/statistics" && statsCalls.Add(1) == 1 {
			serveJSONError(t, w, http.StatusTooManyRequests, "ThrottlingException")
			return
		}
		inner.ServeHTTP(w, r)
	})
	sink := &syncBuffer{}
	config := guardDutyTestConfig()
	config.Retry = RetryConfig{MaxAttempts: 1}
	outcome, err := foreignRetryCollector(sink, handler, t).CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if statsCalls.Load() != 2 {
		t.Fatalf("statistics reads = %d, want the first attempt plus one end-of-pass retry", statsCalls.Load())
	}
	if len(outcome.SecurityFindings) != 1 || outcome.SecurityFindings[0].FindingID != "gd-own" {
		t.Fatalf("findings = %+v, want only the claim-account finding", outcome.SecurityFindings)
	}
	requireOneSkipRecord(t, sink, "guardduty", 1)
}
