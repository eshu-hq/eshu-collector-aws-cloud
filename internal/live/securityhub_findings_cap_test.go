// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestSecurityHubMaxFindingsZeroDisablesFindingCollection(t *testing.T) {
	t.Parallel()

	var getFindingsCalls atomic.Int32
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			getFindingsCalls.Add(1)
			t.Errorf("GetFindings called when max_findings=0")
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	parsed, err := ParseConfig(map[string]any{
		"target_scopes":    map[string]any{"account_id": "123456789012"},
		"allowed_regions":  []any{"us-east-1"},
		"allowed_services": []any{"securityhub"},
		"securityhub":      map[string]any{"findings": map[string]any{"max_findings": 0.0}},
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
	if getFindingsCalls.Load() != 0 {
		t.Fatalf("GetFindings calls = %d, want 0", getFindingsCalls.Load())
	}
	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if res.State != sdk.ResultComplete {
		t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultComplete)
	}
	if len(findResourceFactsByType(res.Facts, catalog.ResourceTypeSecurityHubHub)) != 1 {
		t.Fatal("expected aws_securityhub_hub fact when findings are disabled")
	}
	for _, f := range res.Facts {
		if f.Kind == collector.CloudKindSecurityFinding {
			t.Fatal("unexpected cloud_security_finding fact when max_findings=0")
		}
	}
}

func TestSecurityHubPerProductCapFairnessPreventsStarvation(t *testing.T) {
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
					ProductName []struct {
						Value string `json:"Value"`
					} `json:"ProductName"`
				} `json:"Filters"`
			}
			mustDecodeJSON(t, r, &body)
			product := body.Filters.ProductName[0].Value
			switch product {
			case "Inspector":
				serveJSON(t, mustSecurityHubFindingsResponse(product, 10, "insp-next"))(w, r)
			case "GuardDuty":
				serveJSON(t, mustSecurityHubFindingsResponse(product, 2, ""))(w, r)
			case "Health":
				serveJSON(t, mustSecurityHubFindingsResponse(product, 2, ""))(w, r)
			default:
				serveJSON(t, `{"Findings":[]}`)(w, r)
			}
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: cfgTimeFixed,
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID: "123456789012",
		Regions:   []string{"us-east-1"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings:           10,
			MaxFindingsPerProduct: 3,
			Products:              []string{"Inspector", "GuardDuty", "Health"},
		},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	countsByProduct := map[string]int{}
	for _, f := range outcome.SecurityFindings {
		countsByProduct[f.ProductName]++
	}
	if countsByProduct["Inspector"] != 3 || countsByProduct["GuardDuty"] != 2 || countsByProduct["Health"] != 2 {
		t.Fatalf("per-product counts = %+v, want Inspector=3 GuardDuty=2 Health=2", countsByProduct)
	}
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("warnings = %+v, want 1 cap warning for Inspector", outcome.WarningObservations)
	}
	w := outcome.WarningObservations[0]
	if w.Attributes["operation"] != "GetFindings" ||
		w.Attributes["resource"] != "product:Inspector" ||
		w.Attributes["effect"] != "securityhub-findings-cap-truncated" ||
		w.Attributes["finding_limit"] != 3 {
		t.Fatalf("unexpected cap warning attrs: %+v", w.Attributes)
	}
}

func TestSecurityHubClaimWideCapAcrossRegionsAndAccessDeniedDoesNotEmitCapWarning(t *testing.T) {
	t.Parallel()

	eastCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			serveJSON(t, mustSecurityHubFindingsResponse("GuardDuty", 3, ""))(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	westCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-west-2:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			var body struct {
				MaxResults int32 `json:"MaxResults"`
				Filters    struct {
					ProductName []struct {
						Value string `json:"Value"`
					} `json:"ProductName"`
				} `json:"Filters"`
			}
			mustDecodeJSON(t, r, &body)
			if body.Filters.ProductName[0].Value == "GuardDuty" {
				serveJSON(t, mustSecurityHubFindingsResponse("GuardDuty", 3, "more"))(w, r)
				return
			}
			// Health hits exhausted claim budget (MaxResults=1 probe).
			if body.MaxResults != 1 {
				t.Errorf("exhausted probe MaxResults = %d, want 1", body.MaxResults)
			}
			serveJSON(t, mustSecurityHubFindingsResponse("Health", 1, ""))(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	// Verify direct *optionalReadDenied exact field assertions.
	directRows, directErr := listSecurityHubWithConfig(context.Background(), westCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, SecurityHubFindingsConfig{
		MaxFindings:           2,
		MaxFindingsPerProduct: 2,
		Products:              []string{"GuardDuty"},
	}, cfgTimeFixed())
	var denied *optionalReadDenied
	if !errors.As(directErr, &denied) || len(denied.denials) != 1 {
		t.Fatalf("directErr = %v, want *optionalReadDenied with 1 denial", directErr)
	}
	gotD := denied.denials[0]
	if gotD.operation != "GetFindings" || gotD.resource != "product:GuardDuty" ||
		gotD.effect != "securityhub-findings-cap-truncated" ||
		gotD.attributes["finding_limit"] != 2 ||
		gotD.warningKind != awsv1.WarningKindLoaderFailed ||
		gotD.errorClass != awsv1.ErrorClassLoaderError {
		t.Fatalf("unexpected *optionalReadDenied = %+v", gotD)
	}
	if len(directRows) != 1 || len(directRows[0].SecurityFindings) != 2 {
		t.Fatalf("directRows findings = %d, want 2", len(directRows[0].SecurityFindings))
	}

	// Claim-wide cap across two regions (budget=4: east takes 3, west GuardDuty takes 1 + capped, west Health probes 0 budget + capped).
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
		AccountID: "123456789012",
		Regions:   []string{"us-east-1", "us-west-2"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings:           4,
			MaxFindingsPerProduct: 3,
			Products:              []string{"GuardDuty", "Health"},
		},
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
	if len(findWarningFacts(res.Facts)) != 2 {
		t.Fatalf("expected 2 cap warnings in us-west-2 (GuardDuty and Health), got %d", len(findWarningFacts(res.Facts)))
	}

	// Denied GetFindings must NOT emit a cap-truncation warning.
	deniedFindingsCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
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
		AccountID: "123456789012",
		Regions:   []string{"us-east-1"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings: 2,
			Products:    []string{"GuardDuty"},
		},
	})
	if err != nil {
		t.Fatalf("CollectReport(denied) error = %v", err)
	}
	if len(deniedOutcome.WarningObservations) != 1 || deniedOutcome.WarningObservations[0].Attributes["effect"] != "securityhub-findings-unavailable" {
		t.Fatalf("expected only securityhub-findings-unavailable warning, got %+v", deniedOutcome.WarningObservations)
	}

	// Default product list order protects GuardDuty, Security Hub, and Health from Inspector/Config overflow.
	defaultOrderCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			switch product {
			case "GuardDuty", "Security Hub", "Health":
				serveJSON(t, mustSecurityHubFindingsResponse(product, 2, ""))(w, r)
			case "Inspector", "Config":
				serveJSON(t, mustSecurityHubFindingsResponse(product, 10, "more"))(w, r)
			default:
				serveJSON(t, `{"Findings":[]}`)(w, r)
			}
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defaultReader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return defaultOrderCfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: cfgTimeFixed,
	}
	defaultOutcome, err := defaultReader.CollectReport(context.Background(), Config{
		AccountID: "123456789012",
		Regions:   []string{"us-east-1"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings:           12,
			MaxFindingsPerProduct: 3,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport(default order) error = %v", err)
	}
	defCounts := map[string]int{}
	for _, f := range defaultOutcome.SecurityFindings {
		defCounts[f.ProductName]++
	}
	if defCounts["GuardDuty"] != 2 || defCounts["Security Hub"] != 2 || defCounts["Health"] != 2 || defCounts["Inspector"] != 3 || defCounts["Config"] != 3 {
		t.Fatalf("default product counts = %+v, want GD=2 SH=2 Health=2 Insp=3 Config=3", defCounts)
	}
}

func mustSecurityHubFindingsResponse(product string, count int, nextToken string) string {
	items := make([]map[string]any, 0, count)
	for i := 1; i <= count; i++ {
		items = append(items, map[string]any{
			"Id":           fmt.Sprintf("arn:aws:securityhub:us-east-1:123456789012:finding/%s-%03d", product, i),
			"ProductArn":   fmt.Sprintf("arn:aws:securityhub:us-east-1::product/aws/%s", product),
			"ProductName":  product,
			"AwsAccountId": "123456789012",
			"Region":       "us-east-1",
			"GeneratorId":  "gen-1",
			"Types":        []string{"Software and Configuration Checks/Check"},
			"Title":        fmt.Sprintf("%s finding %d", product, i),
			"Description":  "MUST_NOT_LEAK",
			"CreatedAt":    "2026-12-08T17:00:00Z",
			"UpdatedAt":    "2026-12-08T17:10:00Z",
			"RecordState":  "ACTIVE",
			"Workflow":     map[string]any{"Status": "NEW"},
			"Severity":     map[string]any{"Label": "HIGH", "Normalized": 70},
		})
	}
	out := map[string]any{"Findings": items}
	if nextToken != "" {
		out["NextToken"] = nextToken
	}
	raw, err := json.Marshal(out)
	if err != nil {
		panic(err)
	}
	return string(raw)
}
