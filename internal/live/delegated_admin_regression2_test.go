// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

func inspDAFinding(name, account, resource string) string {
	return fmt.Sprintf(`{"awsAccountId":%q,"findingArn":"arn:aws:inspector2:us-east-1:%s:finding/%s","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":%q,"region":"us-east-1"}]}`,
		account, account, name, resource)
}

func inspDAPagedStub(t *testing.T, firstPage, secondPage string) aws.Config {
	t.Helper()
	return stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			var body struct {
				NextToken string `json:"nextToken"`
			}
			mustDecodeJSON(t, r, &body)
			if body.NextToken == "p2" {
				serveJSON(t, secondPage)(w, r)
				return
			}
			serveJSON(t, firstPage)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func inspDACollect(t *testing.T, cfg aws.Config, da DelegatedAdminFindingsConfig) Outcome {
	t.Helper()
	outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
		AccountID:              claimAccount,
		Regions:                []string{"us-east-1"},
		Services:               []string{"inspector2"},
		Limits:                 collector.DefaultResourceUse(),
		Inspector2Findings:     Inspector2FindingsConfig{MaxFindings: 2},
		DelegatedAdminFindings: da,
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	return outcome
}

func inspAccounts(outcome Outcome) map[string]int {
	accounts := map[string]int{}
	for _, f := range outcome.SecurityFindings {
		accounts[f.Boundary.AccountID]++
	}
	return accounts
}

func TestInspector2DelegatedNoisyMemberDoesNotStarveClaim(t *testing.T) {
	t.Parallel()
	var members []string
	for i := 1; i <= 5; i++ {
		members = append(members, inspDAFinding(fmt.Sprintf("a-%d", i), daMemberA, fmt.Sprintf("i-a%d", i)))
	}
	first := `{"findings":[` + strings.Join(members, ",") + `],"nextToken":"p2"}`
	second := `{"findings":[` +
		inspDAFinding("own-1", claimAccount, "i-own1") + `,` +
		inspDAFinding("own-2", claimAccount, "i-own2") + `]}`

	t.Run("member cap spent first", func(t *testing.T) {
		t.Parallel()
		outcome := inspDACollect(t, inspDAPagedStub(t, first, second), DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 1,
		})
		accounts := inspAccounts(outcome)
		if accounts[claimAccount] != 2 || accounts[daMemberA] != 1 {
			t.Fatalf("accounts = %v, want claim 2 and member 1 (claim not starved by page-1 members)", accounts)
		}
	})

	t.Run("member findings disabled", func(t *testing.T) {
		t.Parallel()
		outcome := inspDACollect(t, inspDAPagedStub(t, first, second), DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 5, MemberFindingsDisabled: true,
		})
		accounts := inspAccounts(outcome)
		if accounts[claimAccount] != 2 || accounts[daMemberA] != 0 {
			t.Fatalf("accounts = %v, want claim 2 and member 0", accounts)
		}
		if outcome.DroppedMemberFindingsCap < 1 {
			t.Fatalf("DroppedMemberFindingsCap = %d, want >= 1 (sentinel must reach the merge tally)", outcome.DroppedMemberFindingsCap)
		}
		requireDelegatedTruncationWarning(t, outcome)
	})
}

func TestInspector2DelegatedForeignCountsOnce(t *testing.T) {
	t.Parallel()
	page := `{"findings":[` +
		inspDAFinding("a-1", daMemberA, "i-a1") + `,` +
		inspDAFinding("own-1", claimAccount, "i-own") + `,` +
		inspDAFinding("b-1", daMemberB, "i-b1") + `]}`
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
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 5},
		DelegatedAdminFindings: DelegatedAdminFindingsConfig{
			Enabled: true, MemberAccountIDs: []string{daMemberA},
			MaxMemberAccounts: 5, MaxFindingsPerMemberAccount: 5,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if outcome.SkippedForeignFindings != 1 {
		t.Fatalf("SkippedForeignFindings = %d, want 1 (only non-allowlisted B; admitted A is not foreign)", outcome.SkippedForeignFindings)
	}
}

func TestSecurityHubDelegatedPerRegionProductCap(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		west := strings.Contains(r.Header.Get("Authorization"), "/us-west-2/")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			if west {
				serveJSON(t, `{"Findings":[`+shFinding("a-west", daMemberA)+`,`+shFinding("own-west", claimAccount)+`]}`)(w, r)
				return
			}
			serveJSON(t, `{"Findings":[`+shFinding("a-east", daMemberA)+`,`+shFinding("own-east", claimAccount)+`]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
		AccountID: claimAccount,
		Regions:   []string{"us-east-1", "us-west-2"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings: 10, MaxFindingsPerProduct: 1, Products: []string{"Security Hub"},
		},
		DelegatedAdminFindings: DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 5, MaxFindingsPerMemberAccount: 5,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	got := daFindingIDs(outcome)
	if got["a-east"] != daMemberA || got["a-west"] != daMemberA {
		t.Fatalf("findings = %v, want member A admitted once per region (per-region product cap)", got)
	}
	if got["own-east"] != claimAccount || got["own-west"] != claimAccount {
		t.Fatalf("findings = %v, want claim findings in both regions", got)
	}
	if outcome.AdmittedMemberFindings != 2 {
		t.Fatalf("AdmittedMemberFindings = %d, want 2 within the claim-wide member cap", outcome.AdmittedMemberFindings)
	}
}

// Region 1 admits member A. In region 2, a noisy excess account B
// fills page 1 alongside claim findings; B must not saturate the
// member slots, so A's page-2 finding in region 2 is still read.
func TestInspector2DelegatedExcessDoesNotSaturateMemberSlots(t *testing.T) {
	t.Parallel()
	east := `{"findings":[` +
		inspDAFinding("own-e1", claimAccount, "i-eown") + `,` +
		inspDAFinding("a-east", daMemberA, "i-aeast") + `]}`
	westFirst := `{"findings":[` +
		inspDAFinding("own-w1", claimAccount, "i-wown1") + `,` +
		inspDAFinding("own-w2", claimAccount, "i-wown2") + `,` +
		inspDAFinding("b-1", daMemberB, "i-b1") + `,` +
		inspDAFinding("b-2", daMemberB, "i-b2") + `,` +
		inspDAFinding("b-3", daMemberB, "i-b3") + `],"nextToken":"p2"}`
	westSecond := `{"findings":[` + inspDAFinding("a-west", daMemberA, "i-awest") + `]}`
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		west := strings.Contains(r.Header.Get("Authorization"), "/us-west-2/")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			if !west {
				serveJSON(t, east)(w, r)
				return
			}
			var body struct {
				NextToken string `json:"nextToken"`
			}
			mustDecodeJSON(t, r, &body)
			if body.NextToken == "p2" {
				serveJSON(t, westSecond)(w, r)
				return
			}
			serveJSON(t, westFirst)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
		AccountID:          claimAccount,
		Regions:            []string{"us-east-1", "us-west-2"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 2},
		DelegatedAdminFindings: DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 2,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	accounts := inspAccounts(outcome)
	if accounts[daMemberA] != 2 {
		t.Fatalf("accounts = %v, want member A 2 (east plus west page 2; excess B must not saturate member slots)", accounts)
	}
	if accounts[claimAccount] != 2 || accounts[daMemberB] != 0 {
		t.Fatalf("accounts = %v, want claim 2 and excess B 0", accounts)
	}
	if outcome.DroppedExcessAccountFindings < 1 {
		t.Fatalf("DroppedExcessAccountFindings = %d, want >= 1 for excess sentinel", outcome.DroppedExcessAccountFindings)
	}
}
