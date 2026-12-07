// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestOpenSearchDomainsChunkedSecurityPostureAndSecretExclusion(t *testing.T) {
	t.Parallel()

	var describeBatchSizes []int
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2021-01-01/domain":
			serveJSON(t, `{"DomainNames":[
				{"DomainName":"d1"},{"DomainName":"d2"},{"DomainName":"d3"},
				{"DomainName":"d4"},{"DomainName":"d5"},{"DomainName":"d6"}
			]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/2021-01-01/opensearch/domain-info":
			var req struct {
				DomainNames []string `json:"DomainNames"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				return
			}
			describeBatchSizes = append(describeBatchSizes, len(req.DomainNames))
			var statuses []map[string]any
			for _, name := range req.DomainNames {
				entry := map[string]any{
					"DomainId":                    "123456789012/" + name,
					"DomainName":                  name,
					"ARN":                         "arn:aws:es:us-east-1:123456789012:domain/" + name,
					"EngineVersion":               "OpenSearch_2.11",
					"AccessPolicies":              `{"Statement":[{"Effect":"Allow","Principal":"*"}]}`,
					"Endpoint":                    "search-" + name + ".us-east-1.es.amazonaws.com",
					"DomainEndpointOptions":       map[string]any{"EnforceHTTPS": name == "d1"},
					"AdvancedSecurityOptions":     map[string]any{"Enabled": name == "d1", "InternalUserDatabaseEnabled": true},
					"NodeToNodeEncryptionOptions": map[string]any{"Enabled": name == "d1"},
					"EncryptionAtRestOptions":     map[string]any{"Enabled": true},
				}
				if name == "d1" {
					entry["VPCOptions"] = map[string]any{
						"VPCId":            "vpc-os-1",
						"SubnetIds":        []string{"subnet-os-1"},
						"SecurityGroupIds": []string{"sg-os-1"},
					}
				}
				statuses = append(statuses, entry)
			}
			raw := mustMarshalJSON(t, map[string]any{"DomainStatusList": statuses})
			serveJSON(t, string(raw))(w, r)
		default:
			t.Errorf("unexpected opensearch request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "opensearch", "us-east-1", cfg, listOpenSearch)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if len(describeBatchSizes) != 2 || describeBatchSizes[0] != 5 || describeBatchSizes[1] != 1 {
		t.Fatalf("DescribeDomains batch sizes = %v, want [5 1]", describeBatchSizes)
	}

	facts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeOpenSearchDomain)
	if len(facts) != 6 {
		t.Fatalf("got %d opensearch facts, want 6", len(facts))
	}
	raw := mustMarshalJSON(t, facts)
	lower := strings.ToLower(string(raw))
	for _, forbidden := range []string{"accesspolicies", "access_policies", "masteruser", "master_user", "internaluserdatabase", "statement", "search-d1"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("forbidden field %q leaked into opensearch facts: %s", forbidden, string(raw))
		}
	}

	vpcDom, err := awsv1.DecodeResourceOpenSearchDomainAttributes(decodeFactResource(t, facts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceOpenSearchDomainAttributes(d1) = %v", err)
	}
	if vpcDom.EndpointType != "vpc" || vpcDom.VPCID != "vpc-os-1" || aws.ToBool(vpcDom.PublicAccessPossible) {
		t.Fatalf("vpc domain posture = %+v", vpcDom)
	}
	if !aws.ToBool(vpcDom.FineGrainedAccessControlEnabled) || !aws.ToBool(vpcDom.EnforceHTTPS) ||
		!aws.ToBool(vpcDom.NodeToNodeEncryptionEnabled) || !aws.ToBool(vpcDom.EncryptionAtRestEnabled) {
		t.Fatalf("vpc domain security toggles = %+v", vpcDom)
	}

	pubDom, err := awsv1.DecodeResourceOpenSearchDomainAttributes(decodeFactResource(t, facts[5]))
	if err != nil {
		t.Fatalf("DecodeResourceOpenSearchDomainAttributes(d6) = %v", err)
	}
	if pubDom.EndpointType != "public" || !aws.ToBool(pubDom.PublicAccessPossible) || aws.ToBool(pubDom.EnforceHTTPS) {
		t.Fatalf("public domain posture = %+v", pubDom)
	}
}

func TestOpenSearchDescribeDomainsDenialDegradesCleanly(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2021-01-01/domain":
			serveJSON(t, `{"DomainNames":[
				{"DomainName":"d1"},{"DomainName":"d2"},{"DomainName":"d3"},
				{"DomainName":"d4"},{"DomainName":"d5"},{"DomainName":"d6"}
			]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/2021-01-01/opensearch/domain-info":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	rows, err := listOpenSearch(context.Background(), cfg, identity)
	if len(rows) != 6 {
		t.Fatalf("got %d bare rows across 2 denied batches, want 6", len(rows))
	}
	var denied *optionalReadDenied
	if !errors.As(err, &denied) || len(denied.denials) != 1 {
		t.Fatalf("expected exactly 1 deduplicated optionalDenial across 2 batches, got err=%v denials=%+v", err, denied)
	}
	_, res := collectSingleServiceOutcome(t, "opensearch", "us-east-1", cfg, listOpenSearch)
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeOpenSearchDomain)) != 6 {
		t.Fatal("expected 6 bare opensearch domain facts on DescribeDomains denial")
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 || warnings[0].Payload["warning_kind"] != awsv1.WarningKindPermissionDenied {
		t.Fatalf("warnings = %+v", warnings)
	}
}

func TestOpenSearchEmptyStatesAndFatalErrors(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	emptyCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSON(t, `{"DomainNames":[]}`)(w, r)
	}))
	rows, err := listOpenSearch(context.Background(), emptyCfg, identity)
	if err != nil || len(rows) != 0 {
		t.Fatalf("empty ListDomainNames = (%v, %v)", rows, err)
	}

	fatalListCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusInternalServerError, "InternalException")
	}))
	if _, err := listOpenSearch(context.Background(), fatalListCfg, identity); err == nil {
		t.Fatal("expected fatal ListDomainNames error")
	}

	statesCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			serveJSON(t, `{"DomainNames":[{"DomainName":"del"},{"DomainName":"proc"}]}`)(w, r)
			return
		}
		serveJSON(t, `{"DomainStatusList":[
			{"DomainName":"del","ARN":"arn:aws:es:us-east-1:123456789012:domain/del","Deleted":true},
			{"DomainName":"proc","ARN":"arn:aws:es:us-east-1:123456789012:domain/proc","Processing":true}
		]}`)(w, r)
	}))
	stateRows, err := listOpenSearch(context.Background(), statesCfg, identity)
	if err != nil || len(stateRows) != 2 || stateRows[0].Resource.State != "deleted" || stateRows[1].Resource.State != "processing" {
		t.Fatalf("state rows = %+v, err=%v", stateRows, err)
	}
}

func TestOpenSearchDomainStableKeyMatchesAcrossDeniedAndEnrichedPaths(t *testing.T) {
	t.Parallel()

	const (
		domainName  = "orders-search"
		expectedARN = "arn:aws:es:us-east-1:123456789012:domain/orders-search"
	)

	enrichedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2021-01-01/domain":
			serveJSON(t, `{"DomainNames":[{"DomainName":"`+domainName+`"}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/2021-01-01/opensearch/domain-info":
			serveJSON(t, `{"DomainStatusList":[{"DomainId":"123456789012/`+domainName+`","DomainName":"`+domainName+`","ARN":"`+expectedARN+`","EngineVersion":"OpenSearch_2.11"}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	deniedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/2021-01-01/domain":
			serveJSON(t, `{"DomainNames":[{"DomainName":"`+domainName+`"}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/2021-01-01/opensearch/domain-info":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, enrichedRes := collectSingleServiceOutcome(t, "opensearch", "us-east-1", enrichedCfg, listOpenSearch)
	_, deniedRes := collectSingleServiceOutcome(t, "opensearch", "us-east-1", deniedCfg, listOpenSearch)

	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(enrichedRes); err != nil {
		t.Fatalf("ValidateResult(enriched) = %v", err)
	}
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(deniedRes); err != nil {
		t.Fatalf("ValidateResult(denied) = %v", err)
	}

	enrichedFacts := findResourceFactsByType(enrichedRes.Facts, awsv1.ResourceTypeOpenSearchDomain)
	deniedFacts := findResourceFactsByType(deniedRes.Facts, awsv1.ResourceTypeOpenSearchDomain)
	if len(enrichedFacts) != 1 || len(deniedFacts) != 1 {
		t.Fatalf("got enriched=%d denied=%d opensearch facts, want 1 each", len(enrichedFacts), len(deniedFacts))
	}

	enrichedResource := decodeFactResource(t, enrichedFacts[0])
	deniedResource := decodeFactResource(t, deniedFacts[0])

	if deniedResource.ResourceID != expectedARN {
		t.Fatalf("denied ResourceID = %q, want %q", deniedResource.ResourceID, expectedARN)
	}
	if aws.ToString(deniedResource.ARN) != expectedARN {
		t.Fatalf("denied ARN = %q, want %q", aws.ToString(deniedResource.ARN), expectedARN)
	}
	if aws.ToString(enrichedResource.ARN) != expectedARN {
		t.Fatalf("enriched ARN = %q, want %q", aws.ToString(enrichedResource.ARN), expectedARN)
	}
	if aws.ToString(deniedResource.ARN) != aws.ToString(enrichedResource.ARN) {
		t.Fatalf("ARN mismatch: denied=%q enriched=%q", aws.ToString(deniedResource.ARN), aws.ToString(enrichedResource.ARN))
	}
	if deniedResource.ResourceID != enrichedResource.ResourceID {
		t.Fatalf("ResourceID mismatch: denied=%q enriched=%q", deniedResource.ResourceID, enrichedResource.ResourceID)
	}
	if deniedFacts[0].StableKey != enrichedFacts[0].StableKey {
		t.Fatalf("StableKey mismatch: denied=%q enriched=%q", deniedFacts[0].StableKey, enrichedFacts[0].StableKey)
	}

	if got := openSearchDomainARN(VerifiedIdentity{AccountID: "123456789012"}, "us-gov-west-1", domainName); got != "arn:aws-us-gov:es:us-gov-west-1:123456789012:domain/orders-search" {
		t.Fatalf("govcloud synthesized ARN = %q", got)
	}
	if got := bareOpenSearchDomainRecord(domainName, "us-east-1", VerifiedIdentity{}).Resource.ResourceID; got != domainName {
		t.Fatalf("empty identity fallback ResourceID = %q, want %q", got, domainName)
	}
}
