// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
)

func daFindingIDs(outcome Outcome) map[string]string {
	ids := make(map[string]string, len(outcome.SecurityFindings))
	for _, f := range outcome.SecurityFindings {
		ids[f.FindingID] = f.Boundary.AccountID
	}
	return ids
}

func requireDelegatedTruncationWarning(t *testing.T, outcome Outcome) {
	t.Helper()
	for _, w := range outcome.WarningObservations {
		if effect, ok := w.Attributes["effect"].(string); ok && strings.Contains(effect, "delegated") {
			return
		}
		if strings.Contains(w.Message, "delegated") {
			return
		}
	}
	t.Fatalf("warnings = %+v, want a delegated-admin truncation warning", outcome.WarningObservations)
}

func securityHubDAStub(t *testing.T, findingsJSON string, bodies *[]map[string]any) aws.Config {
	t.Helper()
	var mu sync.Mutex
	return stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			if bodies != nil {
				var body map[string]any
				mustDecodeJSON(t, r, &body)
				mu.Lock()
				*bodies = append(*bodies, body)
				mu.Unlock()
			}
			serveJSON(t, findingsJSON)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func shFinding(id, account string) string {
	return fmt.Sprintf(`{"Id":%q,"AwsAccountId":%q,"GeneratorId":"g","Types":["t"],"Title":"t","UpdatedAt":"2026-12-08T17:00:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NEW"},"Severity":{"Label":"HIGH","Normalized":75}}`, id, account)
}

func TestSecurityHubDelegatedAdminPerAccountCapsAndAllowlist(t *testing.T) {
	t.Parallel()

	var bodies []map[string]any
	page := `{"Findings":[` +
		shFinding("a-1", daMemberA) + `,` +
		shFinding("a-2", daMemberA) + `,` +
		shFinding("b-1", daMemberB) + `,` +
		shFinding("own-1", claimAccount) + `]}`
	cfg := securityHubDAStub(t, page, &bodies)

	sink := &syncBuffer{}
	outcome, err := newForeignTestCollector(cfg, sink).CollectReport(context.Background(), Config{
		AccountID: claimAccount,
		Regions:   []string{"us-east-1"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings: 1, MaxFindingsPerProduct: 5, Products: []string{"Security Hub"},
		},
		DelegatedAdminFindings: DelegatedAdminFindingsConfig{
			Enabled: true, MemberAccountIDs: []string{daMemberA},
			MaxMemberAccounts: 5, MaxFindingsPerMemberAccount: 1,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	got := daFindingIDs(outcome)
	want := map[string]string{"a-1": daMemberA, "own-1": claimAccount}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v (claim cap unspent by members, member cap 1, B not allowlisted)", got, want)
	}
	if outcome.AdmittedMemberFindings != 1 {
		t.Fatalf("AdmittedMemberFindings = %d, want 1", outcome.AdmittedMemberFindings)
	}
	if outcome.SkippedForeignFindings != 1 {
		t.Fatalf("SkippedForeignFindings = %d, want 1 (non-allowlisted B)", outcome.SkippedForeignFindings)
	}
	if outcome.DroppedMemberFindingsCap != 1 {
		t.Fatalf("DroppedMemberFindingsCap = %d, want 1 (a-2 over per-member cap)", outcome.DroppedMemberFindingsCap)
	}
	requireDelegatedTruncationWarning(t, outcome)
	if len(bodies) != 1 {
		t.Fatalf("GetFindings requests = %d, want 1", len(bodies))
	}
	filters, ok := bodies[0]["Filters"].(map[string]any)
	if !ok {
		t.Fatalf("GetFindings body has no Filters: %v", bodies[0])
	}
	wantFilters := []any{
		map[string]any{"Comparison": "EQUALS", "Value": claimAccount},
		map[string]any{"Comparison": "EQUALS", "Value": daMemberA},
	}
	if gotF := filters["AwsAccountId"]; !reflect.DeepEqual(gotF, wantFilters) {
		t.Fatalf("AwsAccountId filters = %v, want %v", gotF, wantFilters)
	}
}

func TestSecurityHubDelegatedAdminExcessAccountsAndZeroMemberCap(t *testing.T) {
	t.Parallel()

	page := `{"Findings":[` +
		shFinding("a-1", daMemberA) + `,` +
		shFinding("b-1", daMemberB) + `,` +
		shFinding("own-1", claimAccount) + `]}`

	t.Run("excess accounts", func(t *testing.T) {
		t.Parallel()
		cfg := securityHubDAStub(t, page, nil)
		outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
			AccountID: claimAccount,
			Regions:   []string{"us-east-1"},
			Services:  []string{"securityhub"},
			Limits:    collector.DefaultResourceUse(),
			SecurityHubFindings: SecurityHubFindingsConfig{
				MaxFindings: 5, MaxFindingsPerProduct: 5, Products: []string{"Security Hub"},
			},
			DelegatedAdminFindings: DelegatedAdminFindingsConfig{
				Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 5,
			},
		})
		if err != nil {
			t.Fatalf("CollectReport() error = %v", err)
		}
		got := daFindingIDs(outcome)
		want := map[string]string{"a-1": daMemberA, "own-1": claimAccount}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("findings = %v, want %v (B excess over MaxMemberAccounts)", got, want)
		}
		if outcome.DroppedExcessAccountFindings != 1 {
			t.Fatalf("DroppedExcessAccountFindings = %d, want 1", outcome.DroppedExcessAccountFindings)
		}
		requireDelegatedTruncationWarning(t, outcome)
	})

	t.Run("explicit zero per-member cap", func(t *testing.T) {
		t.Parallel()
		cfg := securityHubDAStub(t, page, nil)
		outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
			AccountID: claimAccount,
			Regions:   []string{"us-east-1"},
			Services:  []string{"securityhub"},
			Limits:    collector.DefaultResourceUse(),
			SecurityHubFindings: SecurityHubFindingsConfig{
				MaxFindings: 5, MaxFindingsPerProduct: 5, Products: []string{"Security Hub"},
			},
			DelegatedAdminFindings: DelegatedAdminFindingsConfig{
				Enabled: true, MaxMemberAccounts: 5, MemberFindingsDisabled: true,
			},
		})
		if err != nil {
			t.Fatalf("CollectReport() error = %v", err)
		}
		got := daFindingIDs(outcome)
		want := map[string]string{"own-1": claimAccount}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("findings = %v, want %v (explicit 0 admits no member findings)", got, want)
		}
		if outcome.AdmittedMemberFindings != 0 || outcome.DroppedMemberFindingsCap != 2 {
			t.Fatalf("admitted=%d capDropped=%d, want 0 and 2", outcome.AdmittedMemberFindings, outcome.DroppedMemberFindingsCap)
		}
		requireDelegatedTruncationWarning(t, outcome)
	})
}

func TestGuardDutyDelegatedAdminKeepsMemberBoundaryAndClaimScopedStats(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var listBodies, statsBodies []map[string]any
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
			serveJSON(t, `{"findingIds":["gd-a","gd-b","gd-own"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/get":
			serveJSON(t, `{"findings":[
{"id":"gd-a","arn":"arn:aws:guardduty:us-east-1:111111111111:detector/det-1/finding/gd-a","accountId":"111111111111","region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"a","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}},
{"id":"gd-b","arn":"arn:aws:guardduty:us-east-1:222222222222:detector/det-1/finding/gd-b","accountId":"222222222222","region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"b","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}},
{"id":"gd-own","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/gd-own","accountId":"123456789012","region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"own","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/statistics":
			var body map[string]any
			mustDecodeJSON(t, r, &body)
			mu.Lock()
			statsBodies = append(statsBodies, body)
			mu.Unlock()
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
		AccountID:         claimAccount,
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 1},
		DelegatedAdminFindings: DelegatedAdminFindingsConfig{
			Enabled: true, MemberAccountIDs: []string{daMemberA},
			MaxMemberAccounts: 5, MaxFindingsPerMemberAccount: 5,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	got := daFindingIDs(outcome)
	want := map[string]string{"gd-a": daMemberA, "gd-own": claimAccount}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v (member boundary preserved, claim cap unspent)", got, want)
	}
	if outcome.SkippedForeignFindings != 1 {
		t.Fatalf("SkippedForeignFindings = %d, want 1 (non-allowlisted B)", outcome.SkippedForeignFindings)
	}
	if len(listBodies) != 1 || len(statsBodies) != 1 {
		t.Fatalf("list=%d stats=%d, want 1 and 1", len(listBodies), len(statsBodies))
	}
	listCriteria, ok := listBodies[0]["findingCriteria"].(map[string]any)
	if !ok {
		t.Fatalf("ListFindings body = %v, want findingCriteria", listBodies[0])
	}
	listCriterion, ok := listCriteria["criterion"].(map[string]any)
	if !ok {
		t.Fatalf("ListFindings criteria = %v, want criterion", listCriteria)
	}
	wantList := map[string]any{"equals": []any{claimAccount, daMemberA}}
	if gotC := listCriterion["accountId"]; !reflect.DeepEqual(gotC, wantList) {
		t.Fatalf("ListFindings accountId = %v, want %v", gotC, wantList)
	}
	statsCriteria, ok := statsBodies[0]["findingCriteria"].(map[string]any)
	if !ok {
		t.Fatalf("statistics body = %v, want findingCriteria", statsBodies[0])
	}
	statsCriterion, ok := statsCriteria["criterion"].(map[string]any)
	if !ok {
		t.Fatalf("statistics criteria = %v, want criterion", statsCriteria)
	}
	wantStats := map[string]any{"equals": []any{claimAccount}}
	if gotC := statsCriterion["accountId"]; !reflect.DeepEqual(gotC, wantStats) {
		t.Fatalf("archived statistics accountId = %v, want claim-only %v", gotC, wantStats)
	}
}

func TestInspector2DelegatedAdminCapsAndPostureStaysClaimScoped(t *testing.T) {
	t.Parallel()

	insp := func(arn, account, resource string) string {
		return fmt.Sprintf(`{"awsAccountId":%q,"findingArn":%q,"type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":%q,"region":"us-east-1"}]}`, account, arn, resource)
	}
	page := `{"findings":[` +
		insp("arn:aws:inspector2:us-east-1:111111111111:finding/a-1", daMemberA, "i-a1") + `,` +
		insp("arn:aws:inspector2:us-east-1:111111111111:finding/a-2", daMemberA, "i-a2") + `,` +
		insp("arn:aws:inspector2:us-east-1:123456789012:finding/own-1", claimAccount, "i-own") + `,` +
		insp("arn:aws:inspector2:us-east-1:222222222222:finding/b-1", daMemberB, "i-b1") + `]}`
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, page)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
		AccountID:          claimAccount,
		Regions:            []string{"us-east-1"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 1},
		DelegatedAdminFindings: DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 1,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if len(outcome.SecurityFindings) != 2 {
		t.Fatalf("findings = %+v, want 2 (one claim, one member)", outcome.SecurityFindings)
	}
	accounts := map[string]int{}
	for _, f := range outcome.SecurityFindings {
		accounts[f.Boundary.AccountID]++
	}
	if accounts[claimAccount] != 1 || accounts[daMemberA] != 1 {
		t.Fatalf("finding accounts = %v, want one claim and one member A (B excess, a-2 capped)", accounts)
	}
	if outcome.DroppedMemberFindingsCap < 1 {
		t.Fatalf("DroppedMemberFindingsCap = %d, want >= 1", outcome.DroppedMemberFindingsCap)
	}
	if outcome.DroppedExcessAccountFindings < 1 {
		t.Fatalf("DroppedExcessAccountFindings = %d, want >= 1", outcome.DroppedExcessAccountFindings)
	}
	requireDelegatedTruncationWarning(t, outcome)
	for _, posture := range outcome.VulnerabilityPostures {
		if posture.Boundary.AccountID != claimAccount {
			t.Fatalf("posture account = %q, want claim only (posture is out of delegated scope)", posture.Boundary.AccountID)
		}
		if strings.Contains(posture.ResourceID, "i-a") || strings.Contains(posture.ResourceID, "i-b") {
			t.Fatalf("member posture leaked: %q", posture.ResourceID)
		}
	}
}

func TestDelegatedAdminMemberPosturesStillDropped(t *testing.T) {
	t.Parallel()

	tally := &foreignAccountTally{}
	postures := []collector.VulnerabilityPostureObservation{
		{ResourceID: "own", Boundary: collector.Boundary{AccountID: claimAccount}},
		{ResourceID: "member", Boundary: collector.Boundary{AccountID: daMemberA}},
	}
	kept := dropForeignAccountPostures(postures, claimAccount, tally)
	if len(kept) != 1 || kept[0].ResourceID != "own" {
		t.Fatalf("kept = %+v, want only the claim posture", kept)
	}
	if tally.postureCount() != 1 {
		t.Fatalf("skipped postures = %d, want 1", tally.postureCount())
	}
}

func TestFanOutDelegatedAdminPreservesAdmittedMemberBoundary(t *testing.T) {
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
					{FindingID: "member-a", Boundary: collector.Boundary{AccountID: daMemberA, ServiceKind: catalog.ServiceGuardDuty}},
					{FindingID: "member-b", Boundary: collector.Boundary{AccountID: daMemberB, ServiceKind: catalog.ServiceGuardDuty}},
					{FindingID: "blank", Boundary: collector.Boundary{ServiceKind: catalog.ServiceGuardDuty}},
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
		DelegatedAdminFindings: DelegatedAdminFindingsConfig{
			Enabled: true, MemberAccountIDs: []string{daMemberA}, MaxMemberAccounts: 5,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	got := daFindingIDs(outcome)
	want := map[string]string{"own": claimAccount, "member-a": daMemberA, "blank": claimAccount}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v (member A preserved verbatim, B skipped)", got, want)
	}
	if outcome.SkippedForeignAccount != 1 {
		t.Fatalf("SkippedForeignAccount = %d, want 1 (member B)", outcome.SkippedForeignAccount)
	}
}

// Inspector v2 never sends a multi-value criterion list: AWS does not
// document how values within one field combine, so a delegated read
// over several accounts omits the awsAccountId criterion and admits
// client side instead of risking an ANDed, always-empty result.
func TestInspector2DelegatedFilterNeverSendsMultiValueAccountList(t *testing.T) {
	t.Parallel()

	da := DelegatedAdminFindingsConfig{
		Enabled: true, MemberAccountIDs: []string{daMemberA}, MaxMemberAccounts: 5,
	}
	criteria := inspector2EmissionFiltersDelegated(claimAccount, da, "", "CRITICAL")
	if len(criteria.AwsAccountId) != 0 {
		t.Fatalf("AwsAccountId = %+v, want no criterion for a multi-account delegated read", criteria.AwsAccountId)
	}

	claimOnly := DelegatedAdminFindingsConfig{
		Enabled: true, MemberAccountIDs: []string{claimAccount}, MaxMemberAccounts: 5,
	}
	single := inspector2EmissionFiltersDelegated(claimAccount, claimOnly, "", "CRITICAL")
	if len(single.AwsAccountId) != 1 || aws.ToString(single.AwsAccountId[0].Value) != claimAccount {
		t.Fatalf("AwsAccountId = %+v, want the single claim-account criterion", single.AwsAccountId)
	}
}

// The first product spends the one-finding claim budget. On the second
// product the claim cap is already at zero while member room remains:
// the member finding is admitted, the claim finding is dropped, and a
// cap-truncated warning must still surface even though the product
// kept no claim finding at all.
func TestSecurityHubDelegatedAdminClaimCapWarnsWhenNothingKeptForProduct(t *testing.T) {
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
			var body struct {
				Filters struct {
					ProductName []struct{ Value string }
				}
			}
			mustDecodeJSON(t, r, &body)
			if len(body.Filters.ProductName) == 1 && body.Filters.ProductName[0].Value == "GuardDuty" {
				serveJSON(t, `{"Findings":[`+shFinding("own-1", claimAccount)+`]}`)(w, r)
				return
			}
			serveJSON(t, `{"Findings":[`+shFinding("own-2", claimAccount)+`,`+shFinding("a-1", daMemberA)+`]}`)(w, r)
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
		DelegatedAdminFindings: DelegatedAdminFindingsConfig{
			Enabled: true, MemberAccountIDs: []string{daMemberA},
			MaxMemberAccounts: 5, MaxFindingsPerMemberAccount: 5,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	got := daFindingIDs(outcome)
	want := map[string]string{"own-1": claimAccount, "a-1": daMemberA}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v (own-2 dropped to the spent claim cap)", got, want)
	}
	for _, effect := range warningEffects(outcome) {
		if effect == "securityhub-findings-cap-truncated" {
			return
		}
	}
	t.Fatalf("warning effects = %v, want securityhub-findings-cap-truncated for the claim finding dropped at a zero kept count", warningEffects(outcome))
}
