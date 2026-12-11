// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestInspector2MaxFindingsZeroDisablesListingButKeepsAggregations(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"123456789012","severityCounts":{"all":2100000,"critical":12,"high":450,"medium":3000}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[{"accountId":"123456789012","resourceId":"i-0zero","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, `{"findings":[{"awsAccountId":"123456789012","findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-zero-1","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","fixAvailable":"YES","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0zero","region":"us-east-1"}]}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	parsed, err := ParseConfig(map[string]any{
		"target_scopes":    map[string]any{"account_id": "123456789012"},
		"allowed_regions":  []any{"us-east-1"},
		"allowed_services": []any{"inspector2"},
		"inspector2":       map[string]any{"findings": map[string]any{"max_findings": 0.0}},
	})
	if err != nil {
		t.Fatalf("ParseConfig error = %v", err)
	}
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: cfgTimeFixed,
	}
	outcome, err := reader.CollectReport(context.Background(), parsed)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if res.State != sdk.ResultComplete {
		t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultComplete)
	}
	facts := findResourceFactsByType(res.Facts, catalog.ResourceTypeInspector2Account)
	if len(facts) != 1 {
		t.Fatalf("got %d aws_inspector2_account facts, want 1", len(facts))
	}
	attrs := nestedAttributesFromFact(t, facts[0])
	if attrs["finding_counts_all"] != float64(2100000) || attrs["finding_counts_critical"] != float64(12) {
		t.Fatalf("expected fleet totals when max_findings=0, got %+v", attrs)
	}
	var postureCount int
	for _, f := range res.Facts {
		if f.Kind == collector.CloudKindSecurityFinding {
			t.Fatal("unexpected cloud_security_finding fact when max_findings=0")
		}
		if f.Kind == collector.CloudKindResourceVulnerabilityPosture {
			postureCount++
		}
	}
	if postureCount != 1 {
		t.Fatalf("postureCount = %d, want 1 (posture rollups still emitted when max_findings=0)", postureCount)
	}
}

func TestInspector2ClaimWideCapAcrossRegionsAndAccessDeniedDoesNotEmitCapWarning(t *testing.T) {
	t.Parallel()

	eastCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, mustInspector2FindingsResponse("us-east-1", 3, ""))(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	westCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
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
				serveJSON(t, `{"findings":[]}`)(w, r)
				return
			}
			serveJSON(t, mustInspector2FindingsResponse("us-west-2", 3, "p2"))(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	// Direct *optionalReadDenied exact field assertions.
	directWestCfg := westCfg
	directWestCfg.Region = "us-west-2"
	directRows, directErr := listInspector2WithConfig(context.Background(), directWestCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, Inspector2FindingsConfig{
		MaxFindings: 2,
	}, cfgTimeFixed())
	var denied *optionalReadDenied
	if !errors.As(directErr, &denied) || len(denied.denials) != 1 {
		t.Fatalf("directErr = %v, want *optionalReadDenied with 1 denial", directErr)
	}
	gotD := denied.denials[0]
	if gotD.operation != "ListFindings" || gotD.resource != "region:us-west-2" ||
		gotD.effect != "inspector2-findings-cap-truncated" ||
		gotD.attributes["finding_limit"] != 2 ||
		gotD.warningKind != awsv1.WarningKindLoaderFailed ||
		gotD.errorClass != awsv1.ErrorClassLoaderError {
		t.Fatalf("unexpected *optionalReadDenied = %+v", gotD)
	}
	if len(directRows) != 1 || len(directRows[0].SecurityFindings) != 2 {
		t.Fatalf("directRows findings = %d, want 2", len(directRows[0].SecurityFindings))
	}

	// Claim-wide cap across two regions (budget=4: east takes 3, west takes 1 + emits cap warning).
	reader := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			if region == "us-east-1" {
				return eastCfg, nil
			}
			return westCfg, nil
		},
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: cfgTimeFixed,
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:          "123456789012",
		Regions:            []string{"us-east-1", "us-west-2"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 4},
	})
	if err != nil {
		t.Fatalf("CollectReport(multi-region) error = %v", err)
	}
	if len(outcome.SecurityFindings) != 4 {
		t.Fatalf("SecurityFindings = %d, want 4", len(outcome.SecurityFindings))
	}
	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if len(findWarningFacts(res.Facts)) != 1 {
		t.Fatalf("expected 1 cap warning in us-west-2, got %d", len(findWarningFacts(res.Facts)))
	}

	// Exhausted budget probe when east consumes 3/3 and west has additional findings.
	exhaustedOutcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:          "123456789012",
		Regions:            []string{"us-east-1", "us-west-2"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 3},
	})
	if err != nil {
		t.Fatalf("CollectReport(exhausted probe) error = %v", err)
	}
	if len(exhaustedOutcome.SecurityFindings) != 3 || len(exhaustedOutcome.WarningObservations) != 1 {
		t.Fatalf("exhausted findings=%d warnings=%d, want 3 and 1", len(exhaustedOutcome.SecurityFindings), len(exhaustedOutcome.WarningObservations))
	}

	// Denied ListFindings must NOT emit a cap-truncation warning.
	deniedFindingsCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	deniedReader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return deniedFindingsCfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
	}
	deniedOutcome, err := deniedReader.CollectReport(context.Background(), Config{
		AccountID:          "123456789012",
		Regions:            []string{"us-east-1"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 2},
	})
	if err != nil {
		t.Fatalf("CollectReport(denied) error = %v", err)
	}
	requireFindingsDeniedWarnings(t, deniedOutcome.WarningObservations)

	// Multi-page pagination + dedup + fix_available=false filter + exhausted-budget AccessDenied probe.
	var pageCalls atomic.Int32
	pagedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case "/findings/list":
			if pageCalls.Add(1) == 1 {
				serveJSON(t, `{"findings":[{"findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-p1","type":"PACKAGE_VULNERABILITY","severity":"HIGH","status":"ACTIVE","fixAvailable":"NO"},{"findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-skip-fix","type":"PACKAGE_VULNERABILITY","severity":"HIGH","status":"ACTIVE","fixAvailable":"YES"}],"nextToken":"p2"}`)(w, r)
				return
			}
			serveJSON(t, `{"findings":[{"findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-p1","type":"PACKAGE_VULNERABILITY","severity":"HIGH","status":"ACTIVE","fixAvailable":"NO"},{"findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-p2","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","fixAvailable":"NO"}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	fixFalse := false
	pagedRows, err := listInspector2WithConfig(context.Background(), pagedCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, Inspector2FindingsConfig{
		MaxFindings:  10,
		FixAvailable: &fixFalse,
	}, cfgTimeFixed())
	if err != nil || len(pagedRows) != 1 || len(pagedRows[0].SecurityFindings) != 2 {
		t.Fatalf("pagedRows = (%+v, %v), want 2 deduplicated fix_available=NO findings", pagedRows, err)
	}

	// Exhausted budget probe returning AccessDenied emits permission_denied, not cap-truncated.
	exhaustedDeniedReader := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			if region == "us-east-1" {
				return eastCfg, nil
			}
			return deniedFindingsCfg, nil
		},
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
	}
	exDeniedOut, err := exhaustedDeniedReader.CollectReport(context.Background(), Config{
		AccountID:          "123456789012",
		Regions:            []string{"us-east-1", "us-west-2"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 3},
	})
	if err != nil {
		t.Fatalf("CollectReport(exhausted denied) error = %v", err)
	}
	requireFindingsDeniedWarnings(t, exDeniedOut.WarningObservations)
}

// requireFindingsDeniedWarnings asserts that a denied ListFindings raised one
// warning for the emission streams and one for the posture fold, and no
// cap-truncation warning.
func requireFindingsDeniedWarnings(t *testing.T, warnings []collector.WarningObservation) {
	t.Helper()
	var streams []any
	for _, warning := range warnings {
		if warning.Attributes["effect"] != "inspector2-findings-unavailable" {
			t.Fatalf("expected only inspector2-findings-unavailable warnings, got %+v", warnings)
		}
		streams = append(streams, warning.Attributes["stream"])
	}
	if len(streams) != 2 || streams[0] != "emission" || streams[1] != nil {
		t.Fatalf("warning streams = %v, want the emission stream then the posture fold", streams)
	}
}

func TestInspector2ListFindingsAccountFilterAndCrossAccountSkip(t *testing.T) {
	t.Parallel()

	var capturedBody map[string]any
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
		case "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case "/findings/list":
			mustDecodeJSON(t, r, &capturedBody)
			serveJSON(t, `{"findings":[
				{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-mine","type":"PACKAGE_VULNERABILITY","severity":"HIGH","status":"ACTIVE","fixAvailable":"YES","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0mine","region":"us-east-1"}]},
				{"awsAccountId":"999988887777","findingArn":"arn:aws:inspector2:us-east-1:999988887777:finding/f-foreign","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","fixAvailable":"YES","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0foreign","region":"us-east-1"}]}
			]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	rows, err := listInspector2WithPosture(context.Background(), cfg, VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, defaultInspector2FindingsConfig(), cfgTimeFixed())
	if err != nil {
		t.Fatalf("listInspector2WithPosture() error = %v", err)
	}
	rawReq, err := json.Marshal(capturedBody)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"awsAccountId":[{"comparison":"EQUALS","value":"111122223333"}]`; !strings.Contains(string(rawReq), want) {
		t.Fatalf("ListFindings request missing awsAccountId filter %s: %s", want, rawReq)
	}
	if len(rows) != 1 || len(rows[0].SecurityFindings) != 1 || rows[0].SecurityFindings[0].FindingID != "arn:aws:inspector2:us-east-1:111122223333:finding/f-mine" {
		t.Fatalf("SecurityFindings leaked foreign account: %+v", rows[0].SecurityFindings)
	}
	if len(rows[0].VulnerabilityPostures) != 1 || rows[0].VulnerabilityPostures[0].ResourceID != "i-0mine" {
		t.Fatalf("VulnerabilityPostures leaked foreign account: %+v", rows[0].VulnerabilityPostures)
	}
}

func TestInspector2FixAvailableFilterFailsClosedOnEmpty(t *testing.T) {
	t.Parallel()

	for _, wantFix := range []bool{true, false} {
		wantFix := wantFix
		t.Run(fmt.Sprintf("fix_available=%t", wantFix), func(t *testing.T) {
			t.Parallel()
			cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/status/batch/get":
					serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
				case "/findings/aggregation/list":
					serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
				case "/coverage/list":
					serveJSON(t, `{"coveredResources":[]}`)(w, r)
				case "/findings/list":
					serveJSON(t, `{"findings":[
						{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-empty-fix","type":"PACKAGE_VULNERABILITY","severity":"CRITICAL","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0fixfilter","region":"us-east-1"}]},
						{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-yes-fix","type":"PACKAGE_VULNERABILITY","severity":"HIGH","status":"ACTIVE","fixAvailable":"YES","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0fixfilter","region":"us-east-1"}]},
						{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-no-fix","type":"PACKAGE_VULNERABILITY","severity":"HIGH","status":"ACTIVE","fixAvailable":"NO","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0fixfilter","region":"us-east-1"}]}
					]}`)(w, r)
				default:
					w.WriteHeader(http.StatusBadRequest)
				}
			}))

			fix := wantFix
			rows, err := listInspector2WithPosture(context.Background(), cfg, VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, Inspector2FindingsConfig{
				MaxFindings:  10,
				FixAvailable: &fix,
			}, cfgTimeFixed())
			if err != nil {
				t.Fatalf("listInspector2WithPosture() error = %v", err)
			}
			wantID := "arn:aws:inspector2:us-east-1:111122223333:finding/f-no-fix"
			if wantFix {
				wantID = "arn:aws:inspector2:us-east-1:111122223333:finding/f-yes-fix"
			}
			if len(rows) != 1 || len(rows[0].SecurityFindings) != 1 || rows[0].SecurityFindings[0].FindingID != wantID {
				t.Fatalf("SecurityFindings = %+v, want only %s (empty FixAvailable must fail closed)", rows[0].SecurityFindings, wantID)
			}
			if len(rows[0].VulnerabilityPostures) != 1 || rows[0].VulnerabilityPostures[0].TotalFindingsCount != 3 || rows[0].VulnerabilityPostures[0].CriticalCount != 1 {
				t.Fatalf("VulnerabilityPostures = %+v, want all 3 active findings folded into posture rollup", rows[0].VulnerabilityPostures)
			}
		})
	}
}

func mustInspector2FindingsResponse(region string, count int, nextToken string) string {
	items := make([]map[string]any, 0, count)
	for i := 1; i <= count; i++ {
		items = append(items, map[string]any{
			"awsAccountId":    "123456789012",
			"findingArn":      fmt.Sprintf("arn:aws:inspector2:%s:123456789012:finding/f-%s-%03d", region, region, i),
			"type":            "PACKAGE_VULNERABILITY",
			"title":           fmt.Sprintf("CVE finding %d", i),
			"description":     "MUST_NOT_LEAK",
			"severity":        "HIGH",
			"status":          "ACTIVE",
			"inspectorScore":  7.5,
			"firstObservedAt": 1765213200,
			"lastObservedAt":  1765213800,
		})
	}
	out := map[string]any{"findings": items}
	if nextToken != "" {
		out["nextToken"] = nextToken
	}
	raw, err := json.Marshal(out)
	if err != nil {
		panic(err)
	}
	return string(raw)
}
