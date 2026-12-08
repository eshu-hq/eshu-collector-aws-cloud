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
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestSecurityHubHubStandardsAndProductsWithEmptyFindings(t *testing.T) {
	t.Parallel()

	standardsCalls := 0
	productsCalls := 0
	var queriedProducts []string
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default","SubscribedAt":"2025-01-15T10:20:30Z","AutoEnableControls":true,"ControlFindingGenerator":"SECURITY_CONTROL"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			standardsCalls++
			if standardsCalls == 1 {
				serveJSON(t, `{"StandardsSubscriptions":[{"StandardsArn":"arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0","StandardsSubscriptionArn":"arn:aws:securityhub:us-east-1:123456789012:subscription/aws-foundational-security-best-practices/v/1.0.0","StandardsStatus":"READY","StandardsInput":{}}],"NextToken":"std-p2"}`)(w, r)
				return
			}
			serveJSON(t, `{"StandardsSubscriptions":[{"StandardsArn":"arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.2.0","StandardsSubscriptionArn":"arn:aws:securityhub:us-east-1:123456789012:subscription/cis-aws-foundations-benchmark/v/1.2.0","StandardsStatus":"READY","StandardsInput":{}}]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			productsCalls++
			if r.URL.Query().Get("NextToken") == "" {
				serveJSON(t, `{"ProductSubscriptions":["arn:aws:securityhub:us-east-1:123456789012:product-subscription/aws/guardduty"],"NextToken":"prod-p2"}`)(w, r)
				return
			}
			serveJSON(t, `{"ProductSubscriptions":["arn:aws:securityhub:us-east-1:123456789012:product-subscription/aws/inspector"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			var body struct {
				Filters struct {
					ProductName []struct {
						Value string `json:"Value"`
					} `json:"ProductName"`
				} `json:"Filters"`
			}
			mustDecodeJSON(t, r, &body)
			if len(body.Filters.ProductName) == 1 {
				queriedProducts = append(queriedProducts, body.Filters.ProductName[0].Value)
			}
			serveJSON(t, `{"Findings":[]}`)(w, r)
		default:
			t.Errorf("unexpected securityhub request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	outcome, res := collectSingleServiceOutcome(t, "securityhub", "us-east-1", cfg, listSecurityHub)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if len(outcome.Report.Records) != 0 {
		t.Fatalf("expected TypedOnly hub record, got %d transitional records", len(outcome.Report.Records))
	}
	if standardsCalls != 2 || productsCalls != 2 {
		t.Fatalf("pagination calls standards=%d products=%d, want 2 each", standardsCalls, productsCalls)
	}
	wantProducts := []string{"GuardDuty", "Security Hub", "Health", "Inspector", "Config"}
	if strings.Join(queriedProducts, ",") != strings.Join(wantProducts, ",") {
		t.Fatalf("queried products = %v, want %v", queriedProducts, wantProducts)
	}
	facts := findResourceFactsByType(res.Facts, catalog.ResourceTypeSecurityHubHub)
	if len(facts) != 1 {
		t.Fatalf("got %d aws_securityhub_hub facts, want 1", len(facts))
	}
	attrs := nestedAttributesFromFact(t, facts[0])
	if attrs["hub_arn"] != "arn:aws:securityhub:us-east-1:123456789012:hub/default" ||
		attrs["subscribed_at"] != "2025-01-15T10:20:30Z" ||
		attrs["auto_enable_controls"] != true ||
		attrs["control_finding_generator"] != "SECURITY_CONTROL" {
		t.Fatalf("unexpected hub attrs: %+v", attrs)
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"aws-foundational-security-best-practices/v/1.0.0",
		"cis-aws-foundations-benchmark/v/1.2.0",
		"product-subscription/aws/guardduty",
		"product-subscription/aws/inspector",
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("hub attrs missing %q: %s", want, raw)
		}
	}
}

func TestSecurityHubUnsubscribedAccountDegradesCleanly(t *testing.T) {
	t.Parallel()

	unsubscribedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/accounts" {
			serveJSONError(t, w, http.StatusBadRequest, "InvalidAccessException")
			return
		}
		t.Errorf("unexpected request after InvalidAccessException: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	subscribedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default","AutoEnableControls":false}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			serveJSON(t, `{"Findings":[]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	// Single-service, single-region unsubscribed account must not fail the claim.
	_, singleRes := collectSingleServiceOutcome(t, "securityhub", "us-west-2", unsubscribedCfg, listSecurityHub)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(singleRes); err != nil {
		t.Fatalf("ValidateResult(single unsubscribed) = %v", err)
	}
	if singleRes.State != sdk.ResultPartial {
		t.Fatalf("singleRes.State = %q, want %q", singleRes.State, sdk.ResultPartial)
	}
	singleWarnings := findWarningFacts(singleRes.Facts)
	if len(singleWarnings) != 1 {
		t.Fatalf("got %d warnings, want 1", len(singleWarnings))
	}
	if singleWarnings[0].Payload["warning_kind"] != awsv1.WarningKindServiceSkipped ||
		singleWarnings[0].Payload["error_class"] != awsv1.ErrorClassNotFound {
		t.Fatalf("unexpected unsubscribed warning taxonomy: %+v", singleWarnings[0].Payload)
	}
	singleAttrs := nestedAttributesFromFact(t, singleWarnings[0])
	if singleAttrs["operation"] != "DescribeHub" ||
		singleAttrs["resource"] != "region:us-west-2" ||
		singleAttrs["effect"] != "securityhub-not-subscribed" ||
		singleAttrs["error_code"] != "InvalidAccessException" {
		t.Fatalf("unexpected unsubscribed warning attrs: %+v", singleAttrs)
	}

	// Multi-region claim keeps subscribed regions healthy alongside skipped regions.
	reader := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			if region == "us-east-1" {
				return subscribedCfg, nil
			}
			return unsubscribedCfg, nil
		},
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
	}
	multiOutcome, err := reader.CollectReport(context.Background(), Config{
		AccountID: "123456789012",
		Regions:   []string{"us-east-1", "us-west-2"},
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
	})
	if err != nil {
		t.Fatalf("CollectReport(multi-region) = %v", err)
	}
	multiRes := appendOutcomeToSDKResult(t, "123456789012", multiOutcome)
	if len(findResourceFactsByType(multiRes.Facts, catalog.ResourceTypeSecurityHubHub)) != 1 {
		t.Fatal("expected 1 aws_securityhub_hub fact from subscribed region")
	}
	if len(findWarningFacts(multiRes.Facts)) != 1 {
		t.Fatalf("expected 1 skipped warning from unsubscribed region, got %d", len(findWarningFacts(multiRes.Facts)))
	}
}

func TestSecurityHubOptionalDenialsDegradeCleanly(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			t.Errorf("unexpected securityhub request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "securityhub", "us-east-1", cfg, listSecurityHub)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if len(findResourceFactsByType(res.Facts, catalog.ResourceTypeSecurityHubHub)) != 1 {
		t.Fatal("expected aws_securityhub_hub fact despite optional denials")
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 3 {
		t.Fatalf("got %d warnings, want 3 (GetEnabledStandards, ListEnabledProductsForImport, GetFindings)", len(warnings))
	}
	for _, wf := range warnings {
		if wf.Payload["warning_kind"] != awsv1.WarningKindPermissionDenied || wf.Payload["error_class"] != awsv1.ErrorClassAccessDenied {
			t.Fatalf("unexpected denial taxonomy: %+v", wf.Payload)
		}
	}
}

func TestSecurityHubFatalErrorsAndDuplicatePaginationTokens(t *testing.T) {
	t.Parallel()

	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	deniedHubCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
	}))
	rows, err := listSecurityHub(context.Background(), deniedHubCfg, id)
	if err == nil || len(rows) != 0 {
		t.Fatalf("DescribeHub AccessDenied = (%d, %v), want core error", len(rows), err)
	}
	var opt *optionalReadDenied
	if errors.As(err, &opt) {
		t.Fatalf("DescribeHub AccessDenied must not degrade to *optionalReadDenied: %v", err)
	}

	errHubCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusInternalServerError, "InternalErrorException")
	}))
	if _, err := listSecurityHub(context.Background(), errHubCfg, id); err == nil {
		t.Fatal("expected fatal error on DescribeHub 500")
	}

	stdErrCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/accounts" {
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
			return
		}
		serveJSONError(t, w, http.StatusInternalServerError, "InternalErrorException")
	}))
	if _, err := listSecurityHub(context.Background(), stdErrCfg, id); err == nil {
		t.Fatal("expected fatal error on GetEnabledStandards 500")
	}

	dupCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[],"NextToken":"dup-std"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[],"NextToken":"dup-prod"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			serveJSON(t, `{"Findings":[],"NextToken":"dup-find"}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	_, res := collectSingleServiceOutcome(t, "securityhub", "us-east-1", dupCfg, func(ctx context.Context, cfg aws.Config, id VerifiedIdentity) ([]collector.Record, error) {
		fCfg := defaultSecurityHubFindingsConfig()
		fCfg.Products = []string{"GuardDuty"}
		return listSecurityHubWithConfig(ctx, cfg, id, fCfg, cfgTimeFixed())
	})
	warnings := findWarningFacts(res.Facts)
	gotOps := make(map[string]string, len(warnings))
	for _, wf := range warnings {
		if wf.Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || wf.Payload["error_class"] != awsv1.ErrorClassLoaderError {
			t.Fatalf("unexpected duplicate-token warning taxonomy: %+v", wf.Payload)
		}
		attrs := nestedAttributesFromFact(t, wf)
		gotOps[fmt.Sprint(attrs["operation"])] = fmt.Sprint(attrs["effect"])
	}
	for _, op := range []string{"GetEnabledStandards", "ListEnabledProductsForImport", "GetFindings"} {
		if gotOps[op] != "pagination-token-cycle" {
			t.Errorf("operation %s effect = %q, want pagination-token-cycle (all=%v)", op, gotOps[op], gotOps)
		}
	}

	// ResourceNotFoundException on DescribeHub also skips cleanly.
	notFoundHubCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusNotFound, "ResourceNotFoundException")
	}))
	_, nfRes := collectSingleServiceOutcome(t, "securityhub", "us-east-1", notFoundHubCfg, listSecurityHub)
	if len(findWarningFacts(nfRes.Facts)) != 1 || findWarningFacts(nfRes.Facts)[0].Payload["warning_kind"] != awsv1.WarningKindServiceSkipped {
		t.Fatalf("ResourceNotFoundException warnings = %+v", findWarningFacts(nfRes.Facts))
	}

	// Empty HubArn fallback and fatal errors on ListEnabledProductsForImport / GetFindings.
	emptyHubCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"SubscribedAt":"not-rfc3339"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			serveJSON(t, `{"Findings":[]}`)(w, r)
		}
	}))
	emptyRows, emptyErr := listSecurityHub(context.Background(), emptyHubCfg, id)
	if emptyErr != nil || len(emptyRows) != 1 || emptyRows[0].Resource.ResourceID != "securityhub/us-east-1/hub" {
		t.Fatalf("empty hub rows=%+v err=%v", emptyRows, emptyErr)
	}

	prodErrCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		default:
			serveJSONError(t, w, http.StatusInternalServerError, "InternalErrorException")
		}
	}))
	if _, err := listSecurityHub(context.Background(), prodErrCfg, id); err == nil {
		t.Fatal("expected fatal error on ListEnabledProductsForImport 500")
	}

	findingsErrCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		default:
			serveJSONError(t, w, http.StatusInternalServerError, "InternalErrorException")
		}
	}))
	if _, err := listSecurityHub(context.Background(), findingsErrCfg, id); err == nil {
		t.Fatal("expected fatal error on GetFindings 500")
	}
}
