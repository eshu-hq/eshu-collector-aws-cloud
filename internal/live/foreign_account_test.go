// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"reflect"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
)

const (
	claimAccount  = "123456789012"
	memberAccount = "210987654321"
)

// syncBuffer is a goroutine-safe log sink: HTTP stub handlers and the
// collector run on different goroutines.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) lines() [][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Split(bytes.TrimSpace(b.buf.Bytes()), []byte("\n"))
}

// foreignSkipRecords decodes every foreign-account log record the collector
// emitted, failing when a record is not JSON.
func foreignSkipRecords(t *testing.T, sink *syncBuffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range sink.lines() {
		if len(line) == 0 {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func newForeignTestCollector(cfg aws.Config, sink *syncBuffer) Collector {
	return Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: claimAccount, Partition: "aws"}, nil
		},
		Now:    cfgTimeFixed,
		Logger: slog.New(slog.NewJSONHandler(sink, nil)),
	}
}

func requireSkipRecord(t *testing.T, sink *syncBuffer, service string, wantSkipped float64) {
	t.Helper()
	var matched []map[string]any
	for _, rec := range foreignSkipRecords(t, sink) {
		if rec["service"] == service {
			matched = append(matched, rec)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("%s skip records = %d (%v), want exactly 1 per service-region", service, len(matched), matched)
	}
	rec := matched[0]
	if rec["account_id"] != claimAccount || rec["region"] != "us-east-1" || rec["skipped_foreign_account"] != wantSkipped {
		t.Fatalf("%s skip record = %v, want account_id=%s region=us-east-1 skipped_foreign_account=%v", service, rec, claimAccount, wantSkipped)
	}
}

func requireOnlyClaimFinding(t *testing.T, outcome Outcome, wantID string) {
	t.Helper()
	if len(outcome.SecurityFindings) != 1 {
		t.Fatalf("security findings = %d, want 1 (own account only)", len(outcome.SecurityFindings))
	}
	got := outcome.SecurityFindings[0]
	if got.FindingID != wantID || got.Boundary.AccountID != claimAccount {
		t.Fatalf("finding = id %q account %q, want id %q account %q", got.FindingID, got.Boundary.AccountID, wantID, claimAccount)
	}
}

func TestSecurityHubDelegatedAdminKeepsOnlyClaimAccountFindings(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var bodies []map[string]any
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			var body map[string]any
			mustDecodeJSON(t, r, &body)
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()
			serveJSON(t, `{"Findings":[
{"Id":"arn:aws:securityhub:us-east-1:210987654321:finding/member","ProductArn":"arn:aws:securityhub:us-east-1::product/aws/securityhub","AwsAccountId":"210987654321","Region":"us-east-1","GeneratorId":"g","Types":["t"],"Title":"member","CreatedAt":"2026-12-08T16:00:00Z","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75},"Resources":[{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:210987654321:instance/i-member"}]},
{"Id":"arn:aws:securityhub:us-east-1:123456789012:finding/own","ProductArn":"arn:aws:securityhub:us-east-1::product/aws/securityhub","AwsAccountId":"123456789012","Region":"us-east-1","GeneratorId":"g","Types":["t"],"Title":"own","CreatedAt":"2026-12-08T16:00:00Z","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75},"Resources":[{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:123456789012:instance/i-own"}]}]}`)(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	sink := &syncBuffer{}
	outcome, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), Config{
		AccountID: claimAccount,
		Regions:   []string{"us-east-1"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings: 10, MaxFindingsPerProduct: 5, Products: []string{"Security Hub"},
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}

	requireOnlyClaimFinding(t, outcome, "arn:aws:securityhub:us-east-1:123456789012:finding/own")
	requireSkipRecord(t, sink, "securityhub", 1)
	if outcome.SkippedForeignAccount != 0 {
		t.Fatalf("fan-out skipped = %d, want 0 (loader filtered first)", outcome.SkippedForeignAccount)
	}
	if len(bodies) != 1 {
		t.Fatalf("GetFindings requests = %d, want 1", len(bodies))
	}
	filters, ok := bodies[0]["Filters"].(map[string]any)
	if !ok {
		t.Fatalf("GetFindings body has no Filters object: %v", bodies[0])
	}
	want := []any{map[string]any{"Comparison": "EQUALS", "Value": claimAccount}}
	if got := filters["AwsAccountId"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("GetFindings Filters.AwsAccountId = %v, want %v", got, want)
	}
}

func TestSecurityHubForeignFindingsDoNotConsumeProductCap(t *testing.T) {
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
			// A page-size-2 read where the first row is foreign: the cap of 1
			// must still admit the own-account row and report no truncation.
			serveJSON(t, `{"Findings":[
{"Id":"foreign-1","AwsAccountId":"210987654321","GeneratorId":"g","Types":["t"],"Title":"f","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75}},
{"Id":"own-1","AwsAccountId":"123456789012","GeneratorId":"g","Types":["t"],"Title":"o","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75}}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	sink := &syncBuffer{}
	outcome, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), Config{
		AccountID: claimAccount,
		Regions:   []string{"us-east-1"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings: 10, MaxFindingsPerProduct: 1, Products: []string{"Security Hub"},
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	requireOnlyClaimFinding(t, outcome, "own-1")
	for _, w := range outcome.Warnings {
		t.Fatalf("unexpected warning %q: foreign rows must not trip the cap", w)
	}
}

func TestGuardDutyDelegatedAdminKeepsOnlyClaimAccountFindings(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var listBodies []map[string]any
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-1"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings":
			var body map[string]any
			mustDecodeJSON(t, r, &body)
			mu.Lock()
			listBodies = append(listBodies, body)
			mu.Unlock()
			serveJSON(t, `{"findingIds":["gd-member","gd-own"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/get":
			serveJSON(t, `{"findings":[
{"id":"gd-member","arn":"arn:aws:guardduty:us-east-1:210987654321:detector/det-1/finding/gd-member","accountId":"210987654321","region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"member","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}},
{"id":"gd-own","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-own","accountId":"123456789012","region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"own","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	sink := &syncBuffer{}
	outcome, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), Config{
		AccountID:         claimAccount,
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 10},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}

	requireOnlyClaimFinding(t, outcome, "gd-own")
	requireSkipRecord(t, sink, "guardduty", 1)
	if outcome.SkippedForeignAccount != 0 {
		t.Fatalf("fan-out skipped = %d, want 0 (loader filtered first)", outcome.SkippedForeignAccount)
	}
	if len(listBodies) != 1 {
		t.Fatalf("ListFindings requests = %d, want 1", len(listBodies))
	}
	criteria, ok := listBodies[0]["findingCriteria"].(map[string]any)
	if !ok {
		t.Fatalf("ListFindings body has no findingCriteria object: %v", listBodies[0])
	}
	criterion, ok := criteria["criterion"].(map[string]any)
	if !ok {
		t.Fatalf("findingCriteria has no criterion object: %v", criteria)
	}
	want := map[string]any{"equals": []any{claimAccount}}
	if got := criterion["accountId"]; !reflect.DeepEqual(got, want) {
		t.Fatalf("ListFindings accountId criterion = %v, want %v", got, want)
	}
}

func TestInspector2LogsSkippedForeignAccountFindingCount(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, `{"findings":[
{"awsAccountId":"210987654321","findingArn":"arn:aws:inspector2:us-east-1:210987654321:finding/m-1","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-m1","region":"us-east-1"}]},
{"awsAccountId":"210987654321","findingArn":"arn:aws:inspector2:us-east-1:210987654321:finding/m-2","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-m2","region":"us-east-1"}]},
{"awsAccountId":"123456789012","findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/own-1","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-own","region":"us-east-1"}]}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	sink := &syncBuffer{}
	outcome, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), Config{
		AccountID:          claimAccount,
		Regions:            []string{"us-east-1"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 10},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if len(outcome.SecurityFindings) != 1 || outcome.SecurityFindings[0].Boundary.AccountID != claimAccount {
		t.Fatalf("findings = %+v, want exactly the own-account finding", outcome.SecurityFindings)
	}
	requireSkipRecord(t, sink, "inspector2", 2)
}

func TestFanOutRejectsForeignAccountSecurityFindingInsteadOfRewriting(t *testing.T) {
	t.Parallel()

	own := collector.SecurityFindingObservation{FindingID: "own", Boundary: collector.Boundary{AccountID: claimAccount}}
	member := collector.SecurityFindingObservation{FindingID: "member", Boundary: collector.Boundary{AccountID: memberAccount}}
	blank := collector.SecurityFindingObservation{FindingID: "blank"}

	got, skipped := appendRecordSecurityFindings(nil, []collector.SecurityFindingObservation{own, member, blank}, claimAccount)
	if skipped != 1 {
		t.Fatalf("skipped = %d, want 1", skipped)
	}
	if len(got) != 2 || got[0].FindingID != "own" || got[1].FindingID != "blank" {
		t.Fatalf("kept = %+v, want own and blank only", got)
	}
	for _, f := range got {
		if f.Boundary.AccountID != claimAccount {
			t.Fatalf("finding %q account = %q, want claim account", f.FindingID, f.Boundary.AccountID)
		}
	}
	for _, f := range got {
		if f.FindingID == "member" {
			t.Fatal("member-account finding was kept; it must be skipped, not rewritten")
		}
	}
}

func TestFanOutRejectsForeignAccountVulnerabilityPostureInsteadOfRewriting(t *testing.T) {
	t.Parallel()

	own := collector.VulnerabilityPostureObservation{ResourceID: "own", Boundary: collector.Boundary{AccountID: claimAccount}}
	member := collector.VulnerabilityPostureObservation{ResourceID: "member", Boundary: collector.Boundary{AccountID: memberAccount}}
	blank := collector.VulnerabilityPostureObservation{ResourceID: "blank"}

	got, skipped := appendRecordVulnerabilityPostures(nil, []collector.VulnerabilityPostureObservation{own, member, blank}, claimAccount)
	if skipped != 1 {
		t.Fatalf("skipped = %d, want 1", skipped)
	}
	if len(got) != 2 || got[0].ResourceID != "own" || got[1].ResourceID != "blank" {
		t.Fatalf("kept = %+v, want own and blank only", got)
	}
	for _, p := range got {
		if p.Boundary.AccountID != claimAccount {
			t.Fatalf("posture %q account = %q, want claim account", p.ResourceID, p.Boundary.AccountID)
		}
	}
}

func TestCollectReportCountsAndLogsFanOutForeignAccountRejections(t *testing.T) {
	t.Parallel()

	sink := &syncBuffer{}
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return aws.Config{}, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: claimAccount, Partition: "aws"}, nil
		},
		Loaders: map[string]Loader{
			"guardduty": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				row := record("det-1", "guardduty", "us-east-1", "det-1", "detector")
				row.TypedOnly = true
				row.SecurityFindings = []collector.SecurityFindingObservation{
					{FindingID: "own", Boundary: collector.Boundary{AccountID: claimAccount, ServiceKind: catalog.ServiceGuardDuty}},
					{FindingID: "member", Boundary: collector.Boundary{AccountID: memberAccount, ServiceKind: catalog.ServiceGuardDuty}},
				}
				return []collector.Record{row}, nil
			},
		},
		Now:    cfgTimeFixed,
		Logger: slog.New(slog.NewJSONHandler(sink, nil)),
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID: claimAccount,
		Regions:   []string{"us-east-1"},
		Services:  []string{"guardduty"},
		Limits:    collector.DefaultResourceUse(),
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if outcome.SkippedForeignAccount != 1 {
		t.Fatalf("SkippedForeignAccount = %d, want 1", outcome.SkippedForeignAccount)
	}
	if len(outcome.SecurityFindings) != 1 || outcome.SecurityFindings[0].FindingID != "own" {
		t.Fatalf("findings = %+v, want only the own-account finding", outcome.SecurityFindings)
	}
	requireSkipRecord(t, sink, "guardduty", 1)
}
