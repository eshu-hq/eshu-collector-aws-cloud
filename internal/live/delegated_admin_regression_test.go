// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func gdDAFindingJSON(id, account string, sample bool) string {
	svc := `"service":{"archived":false}`
	if sample {
		svc = `"service":{"archived":false,"additionalInfo":{"type":"default","value":"{\"sample\":true}"}}`
	}
	return fmt.Sprintf(`{"id":%q,"arn":"arn:aws:guardduty:us-east-1:%s:detector/det-1/finding/%s","accountId":%q,"region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"t","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z",%s}`,
		id, account, id, account, svc)
}

// gdDAPagedStub serves GuardDuty ListFindings pages keyed by next token:
// page "" returns firstIDs plus token "p2" (when secondIDs is non-empty),
// page "p2" returns secondIDs. accounts maps a finding ID to its account;
// samples marks IDs served as sample findings.
func gdDAPagedStub(t *testing.T, firstIDs, secondIDs []string, accounts map[string]string, samples map[string]bool) aws.Config {
	t.Helper()
	idsJSON := func(ids []string, token string) string {
		quoted := make([]string, len(ids))
		for i, id := range ids {
			quoted[i] = fmt.Sprintf("%q", id)
		}
		body := `{"findingIds":[` + strings.Join(quoted, ",") + `]`
		if token != "" {
			body += fmt.Sprintf(`,"nextToken":%q`, token)
		}
		return body + `}`
	}
	return stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-1"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings":
			var body struct {
				NextToken string `json:"nextToken"`
			}
			mustDecodeJSON(t, r, &body)
			if body.NextToken == "p2" {
				serveJSON(t, idsJSON(secondIDs, ""))(w, r)
				return
			}
			token := ""
			if len(secondIDs) > 0 {
				token = "p2"
			}
			serveJSON(t, idsJSON(firstIDs, token))(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/get":
			var body struct {
				FindingIds []string `json:"findingIds"`
			}
			mustDecodeJSON(t, r, &body)
			items := make([]string, 0, len(body.FindingIds))
			for _, id := range body.FindingIds {
				items = append(items, gdDAFindingJSON(id, accounts[id], samples[id]))
			}
			serveJSON(t, `{"findings":[`+strings.Join(items, ",")+`]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func gdDACollect(t *testing.T, cfg aws.Config, da DelegatedAdminFindingsConfig) Outcome {
	t.Helper()
	return gdDACollectCaps(t, cfg, da, 2)
}

func gdDACollectCaps(t *testing.T, cfg aws.Config, da DelegatedAdminFindingsConfig, maxFindings int) Outcome {
	t.Helper()
	outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
		AccountID:              claimAccount,
		Regions:                []string{"us-east-1"},
		Services:               []string{"guardduty"},
		Limits:                 collector.DefaultResourceUse(),
		GuardDutyFindings:      GuardDutyFindingsConfig{MaxFindings: maxFindings},
		DelegatedAdminFindings: da,
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	return outcome
}

func TestGuardDutyDelegatedNoisyMemberDoesNotStarveClaim(t *testing.T) {
	t.Parallel()
	accounts := map[string]string{}
	var memberIDs []string
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("m-%d", i)
		memberIDs = append(memberIDs, id)
		accounts[id] = daMemberA
	}
	accounts["own-1"] = claimAccount
	accounts["own-2"] = claimAccount

	t.Run("member cap spent first", func(t *testing.T) {
		t.Parallel()
		cfg := gdDAPagedStub(t, memberIDs, []string{"own-1", "own-2"}, accounts, nil)
		outcome := gdDACollect(t, cfg, DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 1,
		})
		got := daFindingIDs(outcome)
		if got["own-1"] != claimAccount || got["own-2"] != claimAccount {
			t.Fatalf("findings = %v, want claim account to keep its full cap past noisy members", got)
		}
		if got["m-1"] != daMemberA || len(got) != 3 {
			t.Fatalf("findings = %v, want exactly m-1 plus both claim findings", got)
		}
	})

	t.Run("member findings disabled", func(t *testing.T) {
		t.Parallel()
		cfg := gdDAPagedStub(t, memberIDs, []string{"own-1", "own-2"}, accounts, nil)
		outcome := gdDACollect(t, cfg, DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 5, MemberFindingsDisabled: true,
		})
		got := daFindingIDs(outcome)
		want := map[string]string{"own-1": claimAccount, "own-2": claimAccount}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("findings = %v, want %v (disabled members must not starve the claim)", got, want)
		}
	})
}

func TestGuardDutyDelegatedExcessSampleDoesNotTruncate(t *testing.T) {
	t.Parallel()
	accounts := map[string]string{"a-1": daMemberA, "s-c": daMemberC, "own-1": claimAccount}
	cfg := gdDAPagedStub(t, []string{"a-1", "s-c", "own-1"}, nil, accounts, map[string]bool{"s-c": true})
	outcome := gdDACollect(t, cfg, DelegatedAdminFindingsConfig{
		Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 5,
	})
	got := daFindingIDs(outcome)
	want := map[string]string{"a-1": daMemberA, "own-1": claimAccount}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings = %v, want %v", got, want)
	}
	if outcome.DroppedExcessAccountFindings != 0 {
		t.Fatalf("DroppedExcessAccountFindings = %d, want 0 (sample dropped before classify)", outcome.DroppedExcessAccountFindings)
	}
	for _, effect := range warningEffects(outcome) {
		if effect == "delegated-admin-findings-truncated" {
			t.Fatalf("effects = %v, want no delegated truncation for a dropped sample", warningEffects(outcome))
		}
	}
}

func TestDelegatedClassifyRejectsMalformedAccounts(t *testing.T) {
	t.Parallel()
	admission := newDelegatedAdmission(DelegatedAdminFindingsConfig{Enabled: true, MaxMemberAccounts: 5}, 5)
	admission.bindClaim(claimAccount)
	for _, bad := range []string{"12345", "not-an-account", "11111111111a"} {
		if got := admission.classify(bad); got != daForeign {
			t.Fatalf("classify(%q) = %v, want daForeign", bad, got)
		}
		if admission.allowlisted(bad) {
			t.Fatalf("allowlisted(%q) = true, want false", bad)
		}
	}
	if got := admission.classify("  " + daMemberA + "  "); got != daMember {
		t.Fatalf("classify(padded valid) = %v, want daMember", got)
	}
	manual := DelegatedAdminFindingsConfig{Enabled: true, MemberAccountIDs: []string{"12345", daMemberA}}
	allow := manual.allowlist()
	if _, ok := allow["12345"]; ok {
		t.Fatalf("allowlist = %v, want malformed entry ignored", allow)
	}
	if _, ok := allow[daMemberA]; !ok {
		t.Fatalf("allowlist = %v, want valid entry kept", allow)
	}

	src := []collector.SecurityFindingObservation{
		{FindingID: "bad", Boundary: collector.Boundary{AccountID: "not-an-account"}},
		{FindingID: "padded", Boundary: collector.Boundary{AccountID: "  " + daMemberA + " "}},
		{FindingID: "own", Boundary: collector.Boundary{AccountID: claimAccount}},
	}
	dst, skipped := appendRecordSecurityFindingsDelegated(nil, src, claimAccount, DelegatedAdminFindingsConfig{Enabled: true})
	if skipped != 1 || len(dst) != 2 {
		t.Fatalf("fan-out kept %d skipped %d, want 2 kept 1 skipped: %+v", len(dst), skipped, dst)
	}
	for _, f := range dst {
		if f.FindingID == "padded" && f.Boundary.AccountID != daMemberA {
			t.Fatalf("padded boundary = %q, want trimmed %q", f.Boundary.AccountID, daMemberA)
		}
	}

	tally := &foreignAccountTally{}
	item := inspectortypes.Finding{
		FindingArn: aws.String("arn:aws:inspector2:us-east-1:not-an-account:finding/x-1"),
	}
	if !inspector2SkipEmissionFinding(item, VerifiedIdentity{AccountID: claimAccount}, admission, tally) {
		t.Fatal("malformed Inspector2 ARN account must be skipped under an empty allowlist")
	}
}

func TestTotalCapSaturatesOnOverflow(t *testing.T) {
	t.Parallel()
	admission := &delegatedAdmission{maxMembers: 250, memberCap: 1 << 60}
	if got := admission.totalCap(10); got != math.MaxInt {
		t.Fatalf("totalCap(10) = %d, want saturated MaxInt", got)
	}
	small := &delegatedAdmission{maxMembers: 2, memberCap: 3}
	if got := small.totalCap(4); got != 10 {
		t.Fatalf("totalCap(4) = %d, want 10", got)
	}
	if got := saturatingMemberCapSum(5, 250, 1<<60); got != math.MaxInt {
		t.Fatalf("saturatingMemberCapSum(productCap shape) = %d, want MaxInt", got)
	}
	if got := saturatingMemberCapSum(5, 250, 0); got != 5 {
		t.Fatalf("saturatingMemberCapSum(zero per-member) = %d, want 5", got)
	}
}

func TestCloudTrailEnrichSkipsMemberFindings(t *testing.T) {
	t.Parallel()
	fake := &fakeLookupClient{}
	c := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return aws.Config{}, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: claimAccount, Partition: "aws"}, nil
		},
		CloudTrailLookupFactory: func(context.Context, aws.Config, string, string) ActivityLookupClient {
			return fake
		},
		Now:    cfgTimeFixed,
		Logger: slog.New(slog.NewJSONHandler(&syncBuffer{}, nil)),
	}
	member := gdFinding("member-1", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIAMEMBER")})
	member.Boundary.AccountID = daMemberA
	outcome := &Outcome{SecurityFindings: []collector.SecurityFindingObservation{member}}
	config := Config{
		AccountID:        claimAccount,
		Regions:          []string{"us-east-1"},
		CloudTrailLookup: CloudTrailLookupConfig{Enabled: true},
	}
	if err := c.enrichCloudTrailActivity(context.Background(), outcome, config, true); err != nil {
		t.Fatalf("enrichCloudTrailActivity() error = %v", err)
	}
	if fake.count() != 0 {
		t.Fatalf("LookupActivity calls = %d, want 0 for member findings", fake.count())
	}
	if len(outcome.CloudTrailActivitySummaries) != 0 {
		t.Fatalf("summaries = %+v, want none for member findings", outcome.CloudTrailActivitySummaries)
	}
}

func TestSecurityHubDelegatedSaturationRecordsMemberDrop(t *testing.T) {
	t.Parallel()
	shDA := func(t *testing.T, cfg aws.Config, da DelegatedAdminFindingsConfig, products []string, maxFindings, perProduct int) Outcome {
		t.Helper()
		outcome, err := newForeignTestCollector(cfg, &syncBuffer{}).CollectReport(context.Background(), Config{
			AccountID: claimAccount, Regions: []string{"us-east-1"}, Services: []string{"securityhub"},
			Limits: collector.DefaultResourceUse(),
			SecurityHubFindings: SecurityHubFindingsConfig{
				MaxFindings: maxFindings, MaxFindingsPerProduct: perProduct, Products: products,
			},
			DelegatedAdminFindings: da,
		})
		if err != nil {
			t.Fatalf("CollectReport() error = %v", err)
		}
		return outcome
	}

	t.Run("extra member at exact product cap", func(t *testing.T) {
		t.Parallel()
		page := `{"Findings":[` + shFinding("own-1", claimAccount) + `,` + shFinding("a-1", daMemberA) + `,` + shFinding("a-2", daMemberA) + `]}`
		outcome := shDA(t, securityHubDAStub(t, page, nil), DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 1,
		}, []string{"Security Hub"}, 10, 1)
		if outcome.DroppedMemberFindingsCap != 1 {
			t.Fatalf("DroppedMemberFindingsCap = %d, want 1 (a-2 recorded, not silently capped)", outcome.DroppedMemberFindingsCap)
		}
		requireDelegatedTruncationWarning(t, outcome)
		for _, effect := range warningEffects(outcome) {
			if effect == "securityhub-findings-cap-truncated" {
				t.Fatalf("effects = %v, want no claim cap warning when only a member dropped", warningEffects(outcome))
			}
		}
	})

	t.Run("unread token with member slots full", func(t *testing.T) {
		t.Parallel()
		page := `{"Findings":[` + shFinding("own-1", claimAccount) + `,` + shFinding("a-1", daMemberA) + `],"NextToken":"more"}`
		outcome := shDA(t, securityHubDAStub(t, page, nil), DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 1,
		}, []string{"Security Hub"}, 10, 1)
		if outcome.DroppedMemberFindingsCap < 1 {
			t.Fatalf("DroppedMemberFindingsCap = %d, want >= 1 for unread member findings", outcome.DroppedMemberFindingsCap)
		}
		requireDelegatedTruncationWarning(t, outcome)
	})

	t.Run("zero caps probe attributes member finding to delegated truncation", func(t *testing.T) {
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
				serveJSON(t, `{"Findings":[`+shFinding("a-1", daMemberA)+`]}`)(w, r)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		outcome := shDA(t, cfg, DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 5, MemberFindingsDisabled: true,
		}, []string{"GuardDuty", "Security Hub"}, 1, 5)
		if outcome.DroppedMemberFindingsCap < 1 {
			t.Fatalf("DroppedMemberFindingsCap = %d, want >= 1 from the exhausted-budget probe", outcome.DroppedMemberFindingsCap)
		}
		requireDelegatedTruncationWarning(t, outcome)
		for _, effect := range warningEffects(outcome) {
			if effect == "securityhub-findings-cap-truncated" {
				t.Fatalf("effects = %v, want no claim cap warning for a member-only probe hit", warningEffects(outcome))
			}
		}
	})
}

func TestGuardDutyDelegatedR1CapAccounting(t *testing.T) {
	t.Parallel()

	t.Run("over-cap claim findings do not starve members", func(t *testing.T) {
		t.Parallel()
		accounts := map[string]string{
			"own-1": claimAccount, "own-2": claimAccount, "own-3": claimAccount,
			"a-1": daMemberA, "a-2": daMemberA,
		}
		cfg := gdDAPagedStub(t, []string{"own-1", "own-2", "own-3", "a-1", "a-2"}, nil, accounts, nil)
		outcome := gdDACollectCaps(t, cfg, DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 2,
		}, 1)
		got := daFindingIDs(outcome)
		want := map[string]string{"own-1": claimAccount, "a-1": daMemberA, "a-2": daMemberA}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("findings = %v, want %v (over-cap claim findings must not spend member budget)", got, want)
		}
	})

	t.Run("exact fit emits no truncation warning", func(t *testing.T) {
		t.Parallel()
		accounts := map[string]string{"own-1": claimAccount, "a-1": daMemberA}
		cfg := gdDAPagedStub(t, []string{"own-1", "a-1"}, nil, accounts, nil)
		outcome := gdDACollectCaps(t, cfg, DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 1,
		}, 1)
		got := daFindingIDs(outcome)
		want := map[string]string{"own-1": claimAccount, "a-1": daMemberA}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("findings = %v, want %v", got, want)
		}
		if effects := warningEffects(outcome); len(effects) != 0 {
			t.Fatalf("effects = %v, want 0 truncation warnings on exact fit", effects)
		}
		if outcome.DroppedMemberFindingsCap != 0 || outcome.DroppedExcessAccountFindings != 0 {
			t.Fatalf("dropped member=%d excess=%d, want 0/0 on exact fit", outcome.DroppedMemberFindingsCap, outcome.DroppedExcessAccountFindings)
		}
	})

	t.Run("unread member at exact total saturation", func(t *testing.T) {
		t.Parallel()
		accounts := map[string]string{"own-1": claimAccount, "a-1": daMemberA, "a-2": daMemberA}
		cfg := gdDAPagedStub(t, []string{"own-1", "a-1", "a-2"}, nil, accounts, nil)
		outcome := gdDACollectCaps(t, cfg, DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 1,
		}, 1)
		got := daFindingIDs(outcome)
		want := map[string]string{"own-1": claimAccount, "a-1": daMemberA}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("findings = %v, want %v", got, want)
		}
		if outcome.DroppedMemberFindingsCap < 1 {
			t.Fatalf("DroppedMemberFindingsCap = %d, want >= 1 for unread a-2", outcome.DroppedMemberFindingsCap)
		}
		requireDelegatedTruncationWarning(t, outcome)
		for _, effect := range warningEffects(outcome) {
			if effect == "guardduty-findings-cap-truncated" {
				t.Fatalf("effects = %v, want no false claim cap warning when only a member dropped", warningEffects(outcome))
			}
		}
	})

	t.Run("unread member on next page at saturation", func(t *testing.T) {
		t.Parallel()
		accounts := map[string]string{"own-1": claimAccount, "a-1": daMemberA, "a-2": daMemberA}
		cfg := gdDAPagedStub(t, []string{"own-1", "a-1"}, []string{"a-2"}, accounts, nil)
		outcome := gdDACollectCaps(t, cfg, DelegatedAdminFindingsConfig{
			Enabled: true, MaxMemberAccounts: 1, MaxFindingsPerMemberAccount: 1,
		}, 1)
		if outcome.DroppedMemberFindingsCap < 1 {
			t.Fatalf("DroppedMemberFindingsCap = %d, want >= 1 for next-page a-2", outcome.DroppedMemberFindingsCap)
		}
		requireDelegatedTruncationWarning(t, outcome)
		for _, effect := range warningEffects(outcome) {
			if effect == "guardduty-findings-cap-truncated" {
				t.Fatalf("effects = %v, want no false claim cap warning for next-page member", warningEffects(outcome))
			}
		}
	})
}
