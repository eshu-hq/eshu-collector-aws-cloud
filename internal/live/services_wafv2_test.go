// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestWAFv2RegionalAndCloudFrontScopesLoggingAndProtectedResources(t *testing.T) {
	t.Parallel()

	const regionalARN = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/edge-acl/1111"
	const cfARN = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/cf-acl/2222"
	const albARN = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/9999"

	var listScopes []string
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, "ListWebACLs"):
			var req struct {
				Scope      string `json:"Scope"`
				NextMarker string `json:"NextMarker"`
			}
			mustDecodeJSON(t, r, &req)
			listScopes = append(listScopes, req.Scope)
			if req.Scope == "REGIONAL" {
				serveJSON(t, `{"WebACLs":[{"ARN":"`+regionalARN+`","Id":"1111","Name":"edge-acl"}]}`)(w, r)
				return
			}
			serveJSON(t, `{"WebACLs":[{"ARN":"`+cfARN+`","Id":"2222","Name":"cf-acl"}]}`)(w, r)
		case strings.HasSuffix(target, "GetWebACL"):
			var req struct {
				Scope string `json:"Scope"`
			}
			mustDecodeJSON(t, r, &req)
			if req.Scope == "REGIONAL" {
				serveJSON(t, `{"WebACL":{"ARN":"`+regionalARN+`","Id":"1111","Name":"edge-acl","DefaultAction":{"Allow":{}},"VisibilityConfig":{"SampledRequestsEnabled":true,"CloudWatchMetricsEnabled":true,"MetricName":"edge"},"Rules":[
					{"Name":"aws-common","Priority":1,"Statement":{"ManagedRuleGroupStatement":{"VendorName":"AWS","Name":"AWSManagedRulesCommonRuleSet"}}},
					{"Name":"rate-limit","Priority":2,"Statement":{"RateBasedStatement":{"Limit":1000,"AggregateKeyType":"IP","ScopeDownStatement":{"ByteMatchStatement":{"SearchString":"YWRtaW4=","FieldToMatch":{"UriPath":{}},"PositionalConstraint":"STARTS_WITH"}}}}},
					{"Name":"allowlist-ip","Priority":3,"Statement":{"IPSetReferenceStatement":{"ARN":"arn:aws:wafv2:us-east-1:123456789012:regional/ipset/office/abc"}}}
				]}}`)(w, r)
				return
			}
			serveJSON(t, `{"WebACL":{"ARN":"`+cfARN+`","Id":"2222","Name":"cf-acl","DefaultAction":{"Block":{}},"VisibilityConfig":{"SampledRequestsEnabled":true,"CloudWatchMetricsEnabled":true,"MetricName":"cf"},"Rules":[
				{"Name":"ip-rep","Priority":1,"Statement":{"ManagedRuleGroupStatement":{"VendorName":"AWS","Name":"AWSManagedRulesAmazonIpReputationList"}}}
			]}}`)(w, r)
		case strings.HasSuffix(target, "GetLoggingConfiguration"):
			var req struct {
				ResourceArn string `json:"ResourceArn"`
			}
			mustDecodeJSON(t, r, &req)
			if req.ResourceArn == regionalARN {
				serveJSON(t, `{"LoggingConfiguration":{"ResourceArn":"`+regionalARN+`","LogDestinationConfigs":["arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-edge"]}}`)(w, r)
				return
			}
			serveJSONError(t, w, http.StatusBadRequest, "WAFNonexistentItemException")
		case strings.HasSuffix(target, "ListResourcesForWebACL"):
			var req struct {
				ResourceType string `json:"ResourceType"`
			}
			mustDecodeJSON(t, r, &req)
			if req.ResourceType == "APPLICATION_LOAD_BALANCER" {
				serveJSON(t, `{"ResourceArns":["`+albARN+`"]}`)(w, r)
				return
			}
			if req.ResourceType == "AMPLIFY" {
				serveJSONError(t, w, http.StatusBadRequest, "WAFInvalidParameterException")
				return
			}
			serveJSON(t, `{"ResourceArns":[]}`)(w, r)
		default:
			t.Errorf("unexpected wafv2 target %q", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "wafv2", "us-east-1", cfg, withoutIdentity(listWAFv2))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if len(listScopes) != 2 || listScopes[0] != "REGIONAL" || listScopes[1] != "CLOUDFRONT" {
		t.Fatalf("us-east-1 scanned scopes = %v, want [REGIONAL CLOUDFRONT]", listScopes)
	}

	facts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeWAFv2WebACL)
	if len(facts) != 2 {
		t.Fatalf("got %d wafv2 web acl facts, want 2", len(facts))
	}
	raw := mustMarshalJSON(t, facts)
	if strings.Contains(string(raw), "YWRtaW4=") || strings.Contains(string(raw), "ipset/office") {
		t.Fatalf("raw rule statement/IP-set internals leaked into facts: %s", string(raw))
	}

	regACL, err := awsv1.DecodeResourceWAFv2WebACLAttributes(decodeFactResource(t, facts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceWAFv2WebACLAttributes(regional) = %v", err)
	}
	if regACL.Scope != "REGIONAL" || regACL.DefaultAction != "allow" || aws.ToInt64(regACL.RuleCount) != 3 {
		t.Fatalf("regional ACL base = %+v", regACL)
	}
	if !aws.ToBool(regACL.HasL7ManagedRules) || !aws.ToBool(regACL.HasRateLimitRule) ||
		aws.ToInt64(regACL.CustomRuleCount) != 1 || aws.ToInt64(regACL.IPSetRuleCount) != 1 {
		t.Fatalf("regional ACL rule breakdown = %+v", regACL)
	}
	if !aws.ToBool(regACL.LoggingEnabled) || len(regACL.LogDestinationARNs) != 1 {
		t.Fatalf("regional ACL logging = %+v", regACL)
	}

	cfACL, err := awsv1.DecodeResourceWAFv2WebACLAttributes(decodeFactResource(t, facts[1]))
	if err != nil {
		t.Fatalf("DecodeResourceWAFv2WebACLAttributes(cf) = %v", err)
	}
	if cfACL.Scope != "CLOUDFRONT" || cfACL.DefaultAction != "block" || aws.ToBool(cfACL.HasL7ManagedRules) || aws.ToBool(cfACL.LoggingEnabled) {
		t.Fatalf("cloudfront ACL = %+v", cfACL)
	}

	protEdges := findRelationshipFactsByType(res.Facts, catalog.RelationshipWAFv2WebACLProtectsResource)
	if len(protEdges) != 1 {
		t.Fatalf("got %d protects edges, want 1", len(protEdges))
	}
	if len(findWarningFacts(res.Facts)) != 0 {
		t.Fatalf("WAFNonexistentItemException on logging config must not emit a warning")
	}
}

func TestWAFv2NonUSEast1SkipsCloudFrontAndToleratesPartialDenials(t *testing.T) {
	t.Parallel()

	const regionalARN = "arn:aws:wafv2:us-west-2:123456789012:regional/webacl/west-acl/3333"
	var scopes []string
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, "ListWebACLs"):
			var req struct {
				Scope string `json:"Scope"`
			}
			mustDecodeJSON(t, r, &req)
			scopes = append(scopes, req.Scope)
			serveJSON(t, `{"WebACLs":[{"ARN":"`+regionalARN+`","Id":"3333","Name":"west-acl"}]}`)(w, r)
		case strings.HasSuffix(target, "GetWebACL"),
			strings.HasSuffix(target, "GetLoggingConfiguration"),
			strings.HasSuffix(target, "ListResourcesForWebACL"):
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "wafv2", "us-west-2", cfg, withoutIdentity(listWAFv2))
	if len(scopes) != 1 || scopes[0] != "REGIONAL" {
		t.Fatalf("us-west-2 scanned scopes = %v, want only [REGIONAL]", scopes)
	}
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeWAFv2WebACL)) != 1 {
		t.Fatal("expected bare web acl fact despite optional denials")
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 3 {
		t.Fatalf("got %d warnings (GetWebACL, GetLoggingConfiguration, ListResourcesForWebACL), want 3", len(warnings))
	}
}

func TestWAFv2CloudFrontAccessDeniedAndNestedStatements(t *testing.T) {
	t.Parallel()

	const regionalARN = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/edge/4444"
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, "ListWebACLs"):
			var req struct {
				Scope      string `json:"Scope"`
				NextMarker string `json:"NextMarker"`
			}
			mustDecodeJSON(t, r, &req)
			if req.Scope == "CLOUDFRONT" {
				serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
				return
			}
			if req.NextMarker == "" {
				serveJSON(t, `{"NextMarker":"m2","WebACLs":[]}`)(w, r)
				return
			}
			serveJSON(t, `{"WebACLs":[{"ARN":"`+regionalARN+`","Id":"4444","Name":"edge"}]}`)(w, r)
		case strings.HasSuffix(target, "GetWebACL"):
			serveJSON(t, `{"WebACL":{"ARN":"`+regionalARN+`","Id":"4444","Name":"edge","DefaultAction":{"Allow":{}},"VisibilityConfig":{"SampledRequestsEnabled":false,"CloudWatchMetricsEnabled":false,"MetricName":"e"},"Rules":[
				{"Name":"and-rule","Priority":1,"Statement":{"AndStatement":{"Statements":[{"ManagedRuleGroupStatement":{"VendorName":"AWS","Name":"AWSManagedRulesSQLiRuleSet"}},{"NotStatement":{"Statement":{"IPSetReferenceStatement":{"ARN":"arn:ipset"}}}}]}}},
				{"Name":"or-rule","Priority":2,"Statement":{"OrStatement":{"Statements":[{"RuleGroupReferenceStatement":{"ARN":"arn:rg"}}]}}}]}}`)(w, r)
		case strings.HasSuffix(target, "GetLoggingConfiguration"):
			serveJSONError(t, w, http.StatusBadRequest, "WAFNonexistentItemException")
		case strings.HasSuffix(target, "ListResourcesForWebACL"):
			var req struct {
				ResourceType string `json:"ResourceType"`
			}
			mustDecodeJSON(t, r, &req)
			switch req.ResourceType {
			case "APPLICATION_LOAD_BALANCER":
				serveJSON(t, `{"ResourceArns":["arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/9999"]}`)(w, r)
			case "API_GATEWAY":
				serveJSON(t, `{"ResourceArns":["arn:aws:apigateway:us-east-1::/apis/a1","arn:aws:apigateway:us-east-1::/restapis/r1/stages/prod"]}`)(w, r)
			case "APPSYNC":
				serveJSON(t, `{"ResourceArns":["arn:aws:appsync:us-east-1:123456789012:apis/g1"]}`)(w, r)
			case "COGNITO_USER_POOL":
				serveJSON(t, `{"ResourceArns":["arn:aws:cognito-idp:us-east-1:123456789012:userpool/up1"]}`)(w, r)
			case "APP_RUNNER_SERVICE":
				serveJSON(t, `{"ResourceArns":["arn:aws:apprunner:us-east-1:123456789012:service/s1/id"]}`)(w, r)
			case "VERIFIED_ACCESS_INSTANCE":
				serveJSON(t, `{"ResourceArns":["arn:aws:ec2:us-east-1:123456789012:verified-access-instance/vai-0123456789abcdef0"]}`)(w, r)
			case "AMPLIFY":
				serveJSON(t, `{"ResourceArns":["arn:aws:amplify:us-east-1:123456789012:apps/app1"]}`)(w, r)
			default:
				serveJSON(t, `{"ResourceArns":[]}`)(w, r)
			}
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "wafv2", "us-east-1", cfg, withoutIdentity(listWAFv2))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	facts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeWAFv2WebACL)
	if len(facts) != 1 {
		t.Fatalf("got %d regional ACLs, want 1", len(facts))
	}
	decoded, err := awsv1.DecodeResourceWAFv2WebACLAttributes(decodeFactResource(t, facts[0]))
	if err != nil {
		t.Fatal(err)
	}
	if !aws.ToBool(decoded.HasL7ManagedRules) || aws.ToInt64(decoded.IPSetRuleCount) != 1 {
		t.Fatalf("nested rule metadata = %+v", decoded)
	}
	protEdges := findRelationshipFactsByType(res.Facts, catalog.RelationshipWAFv2WebACLProtectsResource)
	wantTargets := map[string]string{
		"arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/alb1/9999":    catalog.ResourceTypeELBv2LoadBalancer,
		"arn:aws:apigateway:us-east-1::/apis/a1":                                            catalog.ResourceTypeAPIGatewayV2API,
		"arn:aws:apigateway:us-east-1::/restapis/r1/stages/prod":                            catalog.ResourceTypeAPIGatewayRESTAPI,
		"arn:aws:appsync:us-east-1:123456789012:apis/g1":                                    catalog.ResourceTypeAppSyncGraphQLAPI,
		"arn:aws:cognito-idp:us-east-1:123456789012:userpool/up1":                           catalog.ResourceTypeCognitoUserPool,
		"arn:aws:apprunner:us-east-1:123456789012:service/s1/id":                            catalog.ResourceTypeAppRunnerService,
		"arn:aws:ec2:us-east-1:123456789012:verified-access-instance/vai-0123456789abcdef0": catalog.ResourceTypeVerifiedAccessInstance,
		"arn:aws:amplify:us-east-1:123456789012:apps/app1":                                  catalog.ResourceTypeAmplifyApp,
	}
	if len(protEdges) != len(wantTargets) {
		t.Fatalf("got %d protected resources, want %d", len(protEdges), len(wantTargets))
	}
	for _, edgeFact := range protEdges {
		rel := decodeFactRelationship(t, edgeFact)
		wantType, ok := wantTargets[rel.TargetResourceID]
		if !ok {
			t.Fatalf("unexpected protected target %q", rel.TargetResourceID)
		}
		if aws.ToString(rel.TargetType) != wantType {
			t.Errorf("target %s TargetType = %q, want %q", rel.TargetResourceID, aws.ToString(rel.TargetType), wantType)
		}
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 || nestedAttributesFromFact(t, warnings[0])["resource"] != "scope:CLOUDFRONT" {
		t.Fatalf("expected 1 CLOUDFRONT scope warning, got %+v", warnings)
	}
}

func TestWAFv2DuplicateMarkerWarningAndBlankARNSkipsLogging(t *testing.T) {
	t.Parallel()

	listCalls := 0
	loggingCalled := false
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, "ListWebACLs"):
			listCalls++
			if listCalls == 1 {
				serveJSON(t, `{"NextMarker":"dup-m","WebACLs":[{"ARN":"","Id":"no-arn","Name":"bare-acl"}]}`)(w, r)
				return
			}
			serveJSON(t, `{"NextMarker":"dup-m","WebACLs":[]}`)(w, r)
		case strings.HasSuffix(target, "GetWebACL"):
			serveJSON(t, `{"WebACL":{"Id":"no-arn","Name":"bare-acl","DefaultAction":{"Allow":{}},"VisibilityConfig":{"SampledRequestsEnabled":false,"CloudWatchMetricsEnabled":false,"MetricName":"b"},"Rules":[]}}`)(w, r)
		case strings.HasSuffix(target, "GetLoggingConfiguration"):
			loggingCalled = true
			t.Error("GetLoggingConfiguration must not be called when summary ARN is empty")
			serveJSONError(t, w, http.StatusBadRequest, "WAFInvalidParameterException")
		default:
			t.Errorf("unexpected wafv2 target %q", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "wafv2", "us-west-2", cfg, withoutIdentity(listWAFv2))
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if loggingCalled {
		t.Fatal("expected GetLoggingConfiguration to be skipped for empty ARN")
	}
	if listCalls != 2 {
		t.Fatalf("ListWebACLs calls = %d, want 2", listCalls)
	}
	if res.State != sdk.ResultPartial {
		t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultPartial)
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 {
		t.Fatalf("got %d warnings, want 1", len(warnings))
	}
	if warnings[0].Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || warnings[0].Payload["error_class"] != awsv1.ErrorClassLoaderError {
		t.Fatalf("warning taxonomy = %+v", warnings[0].Payload)
	}
	nested := nestedAttributesFromFact(t, warnings[0])
	if nested["operation"] != "ListWebACLs" || nested["effect"] != "pagination-token-cycle" {
		t.Fatalf("nested warning = %+v", nested)
	}
}

func TestWAFv2FatalErrors(t *testing.T) {
	t.Parallel()

	fatalCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusInternalServerError, "WAFInternalErrorException")
	}))
	if _, err := listWAFv2(context.Background(), fatalCfg); err == nil {
		t.Fatal("expected fatal WAFv2 ListWebACLs error")
	}

	fatalGetCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), "ListWebACLs") {
			serveJSON(t, `{"WebACLs":[{"ARN":"arn:a","Id":"1","Name":"n"}]}`)(w, r)
			return
		}
		serveJSONError(t, w, http.StatusInternalServerError, "WAFInternalErrorException")
	}))
	if _, err := listWAFv2(context.Background(), fatalGetCfg); err == nil {
		t.Fatal("expected fatal WAFv2 GetWebACL error")
	}
}
