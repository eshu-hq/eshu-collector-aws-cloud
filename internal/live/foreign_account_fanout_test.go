// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
)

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

// A claim budget of one is spent on the first product, so the second product
// takes the exhausted-budget probe (MaxResults 1). That probe must not report
// "more findings" because of a foreign-account row, or it would raise a false
// cap-truncated warning for a product with no own-account findings left.
func TestSecurityHubAdditionalFindingsProbeIgnoresForeignAccountFinding(t *testing.T) {
	t.Parallel()

	const finding = `{"Id":%q,"AwsAccountId":%q,"GeneratorId":"g","Types":["t"],"Title":"t","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75}}`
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
					ProductName []struct{ Value string }
				}
			}
			mustDecodeJSON(t, r, &body)
			if len(body.Filters.ProductName) == 1 && body.Filters.ProductName[0].Value == "GuardDuty" {
				serveJSON(t, `{"Findings":[`+sprintfFinding(t, finding, "own-1", claimAccount)+`]}`)(w, r)
				return
			}
			serveJSON(t, `{"Findings":[`+sprintfFinding(t, finding, "foreign-1", memberAccount)+`]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
		AccountID: claimAccount,
		Regions:   []string{"us-east-1"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings: 1, MaxFindingsPerProduct: 5, Products: []string{"GuardDuty", "Security Hub"},
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	requireOnlyClaimFinding(t, outcome, "own-1")
	if len(outcome.WarningObservations) != 0 {
		t.Fatalf("warnings = %+v, want none: a foreign-only probe page is not more own-account findings", outcome.WarningObservations)
	}
}

func sprintfFinding(t *testing.T, format, id, account string) string {
	t.Helper()
	return fmt.Sprintf(format, id, account)
}

// A foreign-account posture reaching the fan-out is skipped and counted, and
// the count surfaces in the per-service-region fan-out log record.
func TestCollectReportCountsAndLogsFanOutForeignAccountPostureRejections(t *testing.T) {
	t.Parallel()

	sink := &syncBuffer{}
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return aws.Config{}, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: claimAccount, Partition: "aws"}, nil
		},
		Loaders: map[string]Loader{
			"inspector2": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				row := record("", catalog.ServiceInspector2, "us-east-1", "acct", "account")
				row.TypedOnly = true
				row.VulnerabilityPostures = []collector.VulnerabilityPostureObservation{
					{ResourceID: "own", Boundary: collector.Boundary{AccountID: claimAccount, ServiceKind: catalog.ServiceInspector2}},
					{ResourceID: "other-account", Boundary: collector.Boundary{AccountID: memberAccount, ServiceKind: catalog.ServiceInspector2}},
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
		Services:  []string{"inspector2"},
		Limits:    collector.DefaultResourceUse(),
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if outcome.SkippedForeignAccount != 1 {
		t.Fatalf("SkippedForeignAccount = %d, want 1", outcome.SkippedForeignAccount)
	}
	if len(outcome.VulnerabilityPostures) != 1 || outcome.VulnerabilityPostures[0].ResourceID != "own" {
		t.Fatalf("postures = %+v, want only the claim-account posture", outcome.VulnerabilityPostures)
	}
	requireSkipRecord(t, sink, "inspector2", 1)
}
