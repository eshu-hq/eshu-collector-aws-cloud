// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

const inspector2EnabledStatus = `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`

func inspector2LoaderHandler(t *testing.T, coverage, findings string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, inspector2EnabledStatus)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, coverage)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, findings)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
}

func collectInspector2(t *testing.T, handler http.Handler, sink *syncBuffer) Outcome {
	t.Helper()
	outcome, err := newForeignTestCollector(stubAWSConfig(t, handler), sink).CollectReport(context.Background(), Config{
		AccountID:          claimAccount,
		Regions:            []string{"us-east-1"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 10},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	return outcome
}

// A finding with no AwsAccountId is stamped by the mapper with the account in
// its ARN. The loader must check that same resolved account, so a foreign ARN
// is skipped and counted at the loader, not left for the fan-out guard.
func TestInspector2LoaderSkipsBlankAccountFindingWithForeignARN(t *testing.T) {
	t.Parallel()

	sink := &syncBuffer{}
	outcome := collectInspector2(t, inspector2LoaderHandler(t, `{"coveredResources":[]}`, `{"findings":[
{"findingArn":"arn:aws:inspector2:us-east-1:210987654321:finding/blank-foreign","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-foreign","region":"us-east-1"}]},
{"findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/blank-own","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-own","region":"us-east-1"}]}]}`), sink)

	if len(outcome.SecurityFindings) != 1 || !strings.HasSuffix(outcome.SecurityFindings[0].FindingID, "blank-own") {
		t.Fatalf("findings = %+v, want only the finding whose ARN names the claim account", outcome.SecurityFindings)
	}
	if outcome.SkippedForeignAccount != 0 {
		t.Fatalf("fan-out skipped = %d, want 0: the loader must catch it first", outcome.SkippedForeignAccount)
	}
	requireSkipRecord(t, sink, "inspector2", 1)
}

// A posture is keyed by its resource's account. One whose account differs from
// the claim account is dropped and counted at the Inspector v2 loader, so the
// fan-out guard stays a backstop that fires only when a loader leaks.
func TestInspector2LoaderDropsForeignAccountPostureAndCountsIt(t *testing.T) {
	t.Parallel()

	sink := &syncBuffer{}
	outcome := collectInspector2(t, inspector2LoaderHandler(t,
		`{"coveredResources":[
{"accountId":"210987654321","resourceId":"i-foreign","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}},
{"accountId":"123456789012","resourceId":"i-own","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}]}`,
		`{"findings":[]}`), sink)

	if len(outcome.VulnerabilityPostures) != 1 || !strings.Contains(outcome.VulnerabilityPostures[0].ResourceID, "i-own") {
		t.Fatalf("postures = %+v, want only the claim-account resource", outcome.VulnerabilityPostures)
	}
	if outcome.SkippedForeignAccount != 0 {
		t.Fatalf("fan-out skipped = %d, want 0: the loader must drop the posture first", outcome.SkippedForeignAccount)
	}
	var found bool
	for _, rec := range foreignSkipRecords(t, sink) {
		if rec["service"] == "inspector2" {
			found = true
			if rec["skipped_foreign_account_postures"] != float64(1) || rec["skipped_foreign_account"] != float64(0) {
				t.Fatalf("inspector2 record = %v, want 1 skipped posture and 0 skipped findings", rec)
			}
		}
	}
	if !found {
		t.Fatal("no inspector2 skip record")
	}
}

func TestSecurityHubKeepsBlankAccountFindingWithClaimFallback(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			serveJSON(t, `{"Findings":[{"Id":"blank-sh","GeneratorId":"g","Types":["t"],"Title":"t","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75}}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	sink := &syncBuffer{}
	outcome, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), Config{
		AccountID: claimAccount, Regions: []string{"us-east-1"}, Services: []string{"securityhub"},
		Limits:              collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{MaxFindings: 10, MaxFindingsPerProduct: 5, Products: []string{"Security Hub"}},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	requireOnlyClaimFinding(t, outcome, "blank-sh")
	requireSkipRecord(t, sink, "securityhub", 0)
}

func TestGuardDutyKeepsBlankAccountFindingWithClaimFallback(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, guardDutyLoaderHandler(t, `{"findings":[{"id":"blank-gd","type":"Recon:IAMUser/UserPermissions","title":"t","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}}]}`, http.StatusOK))
	sink := &syncBuffer{}
	outcome, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), guardDutyTestConfig())
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	requireOnlyClaimFinding(t, outcome, "blank-gd")
	requireSkipRecord(t, sink, "guardduty", 0)
}

// The skip record is deferred at loader entry, so it still reports the count
// when a later call in the same service-region read fails.
func TestGuardDutyLogsSkipCountWhenStatisticsReadFails(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, guardDutyLoaderHandler(t, `{"findings":[{"id":"gd-member","accountId":"210987654321","type":"Recon:IAMUser/UserPermissions","title":"t","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}}]}`, http.StatusInternalServerError))
	sink := &syncBuffer{}
	if _, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), guardDutyTestConfig()); err == nil {
		t.Fatal("CollectReport() error = nil, want the statistics failure to fail the claim")
	}
	requireSkipRecord(t, sink, "guardduty", 1)
}

func TestSecurityHubLogsSkipCountWhenLaterPageFails(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			var body struct{ NextToken string }
			mustDecodeJSON(t, r, &body)
			if body.NextToken == "page-2" {
				serveJSONError(t, w, http.StatusInternalServerError, "InternalFailure")
				return
			}
			serveJSON(t, `{"NextToken":"page-2","Findings":[{"Id":"sh-member","AwsAccountId":"210987654321","GeneratorId":"g","Types":["t"],"Title":"t","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75}}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	sink := &syncBuffer{}
	_, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), Config{
		AccountID: claimAccount, Regions: []string{"us-east-1"}, Services: []string{"securityhub"},
		Limits:              collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{MaxFindings: 10, MaxFindingsPerProduct: 5, Products: []string{"Security Hub"}},
	})
	if err == nil {
		t.Fatal("CollectReport() error = nil, want the page-2 failure to fail the claim")
	}
	requireSkipRecord(t, sink, "securityhub", 1)
}

// A detector-less region still reports one record, so the rule is uniform:
// every GuardDuty, Security Hub, and Inspector v2 service-region read logs one.
func TestGuardDutyLogsZeroSkipRecordWithoutDetectors(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/detector" {
			serveJSON(t, `{"detectorIds":[]}`)(w, r)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	sink := &syncBuffer{}
	if _, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), guardDutyTestConfig()); err != nil {
		t.Logf("CollectReport() error = %v (an empty region may read nothing)", err)
	}
	requireSkipRecord(t, sink, "guardduty", 0)
}

func guardDutyTestConfig() Config {
	return Config{
		AccountID: claimAccount, Regions: []string{"us-east-1"}, Services: []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 10},
	}
}

// guardDutyLoaderHandler serves one detector whose GetFindings returns the
// given body and whose GetFindingsStatistics answers with statsStatus.
func guardDutyLoaderHandler(t *testing.T, getFindings string, statsStatus int) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-1"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings":
			serveJSON(t, `{"findingIds":["gd-1"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/get":
			serveJSON(t, getFindings)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/statistics":
			if statsStatus != http.StatusOK {
				serveJSONError(t, w, statsStatus, "InternalFailure")
				return
			}
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	})
}
