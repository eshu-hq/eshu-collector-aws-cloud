// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func TestTrustedAdvisorMultiSourcePaginationAndConformance(t *testing.T) {
	t.Parallel()

	var recPages atomic.Int32
	var resCalls atomic.Int32

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/recommendations":
			token := r.URL.Query().Get("nextToken")
			recPages.Add(1)
			if token == "" {
				serveJSON(t, `{
					"nextToken": "rec-page-2",
					"recommendationSummaries": [
						{
							"id": "rec-r53-01",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-r53-01",
							"checkArn": "arn:aws:trustedadvisor:::check/check-r53-mx",
							"name": "Amazon Route 53 Alias Resource Record Sets",
							"source": "ta_check",
							"status": "warning",
							"type": "standard",
							"pillars": ["fault_tolerance"],
							"awsServices": ["route53"],
							"lastUpdatedAt": "2026-12-10T09:00:00Z",
							"resourcesAggregates": {"errorCount": 0, "warningCount": 1, "okCount": 1, "excludedCount": 0}
						},
						{
							"id": "rec-sh-sg",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-sh-sg",
							"checkArn": "arn:aws:trustedadvisor:::check/security-hub-EC2.19",
							"name": "[EC2.19] Security groups should not allow unrestricted access to ports with high risk",
							"source": "security_hub",
							"status": "error",
							"type": "standard",
							"pillars": ["security"],
							"awsServices": ["ec2"],
							"lastUpdatedAt": "2026-12-10T09:10:00Z",
							"resourcesAggregates": {"errorCount": 1, "warningCount": 0, "okCount": 0, "excludedCount": 0}
						}
					]
				}`)(w, r)
				return
			}
			serveJSON(t, `{
				"recommendationSummaries": [
					{
						"id": "rec-rds-01",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-rds-01",
						"checkArn": "arn:aws:trustedadvisor:::check/rds-multi-az",
						"name": "Amazon RDS Multi-AZ",
						"source": "rds",
						"status": "warning",
						"type": "standard",
						"pillars": ["fault_tolerance"],
						"awsServices": ["rds"],
						"lastUpdatedAt": "2026-12-10T09:20:00Z",
						"resourcesAggregates": {"errorCount": 0, "warningCount": 1, "okCount": 0, "excludedCount": 0}
					},
					{
						"id": "rec-wa-ecs-ecr",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-wa-ecs-ecr",
						"name": "Well-Architected Container & Secrets Hygiene",
						"source": "well_architected",
						"status": "error",
						"type": "standard",
						"pillars": ["security", "operational_excellence"],
						"awsServices": ["ecr", "ecs", "secretsmanager", "s3"],
						"lastUpdatedAt": "2026-12-10T09:30:00Z",
						"resourcesAggregates": {"errorCount": 4, "warningCount": 0, "okCount": 0, "excludedCount": 1}
					}
				]
			}`)(w, r)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/recommendations/") && strings.HasSuffix(r.URL.Path, "/resources"):
			resCalls.Add(1)
			token := r.URL.Query().Get("nextToken")
			switch {
			case strings.Contains(r.URL.Path, "rec-r53-01"):
				if token == "" {
					serveJSON(t, `{
						"nextToken": "r53-page-2",
						"recommendationResourceSummaries": [{
							"id": "res-r53-warn",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-r53-01/res-r53-warn",
							"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-r53-01",
							"awsResourceId": "/hostedzone/Z0123456789ABCDEF",
							"regionCode": "us-east-1",
							"status": "warning",
							"exclusionStatus": "included",
							"lastUpdatedAt": "2026-12-10T09:05:00Z",
							"metadata": {"zone_name": "example.com.", "record_type": "A", "email": "ops@example.com", "owner_name": "Internal Owner"}
						}]
					}`)(w, r)
					return
				}
				serveJSON(t, `{
					"recommendationResourceSummaries": [{
						"id": "res-r53-ok",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-r53-01/res-r53-ok",
						"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-r53-01",
						"awsResourceId": "/hostedzone/Z0987654321FEDCBA",
						"regionCode": "us-east-1",
						"status": "ok",
						"exclusionStatus": "included",
						"lastUpdatedAt": "2026-12-10T09:05:00Z",
						"metadata": {"zone_name": "ok.example.com.", "record_type": "AAAA"}
					}]
				}`)(w, r)
			case strings.Contains(r.URL.Path, "rec-sh-sg"):
				serveJSON(t, `{
					"recommendationResourceSummaries": [{
						"id": "res-sg-1",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-sh-sg/res-sg-1",
						"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-sh-sg",
						"awsResourceId": "sg-0123456789abcdef0",
						"regionCode": "us-west-2",
						"status": "error",
						"exclusionStatus": "included",
						"lastUpdatedAt": "2026-12-10T09:12:00Z",
						"metadata": {"port": "22", "cidr": "0.0.0.0/0", "protocol": "tcp", "phone": "+1-555-0100"}
					}]
				}`)(w, r)
			case strings.Contains(r.URL.Path, "rec-rds-01"):
				serveJSON(t, `{
					"recommendationResourceSummaries": [{
						"id": "res-rds-1",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-rds-01/res-rds-1",
						"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-rds-01",
						"awsResourceId": "orders-primary-db",
						"regionCode": "us-east-1",
						"status": "warning",
						"exclusionStatus": "included",
						"lastUpdatedAt": "2026-12-10T09:22:00Z",
						"metadata": {"multi_az": "false", "engine": "postgres"}
					}]
				}`)(w, r)
			case strings.Contains(r.URL.Path, "rec-wa-ecs-ecr"):
				serveJSON(t, `{
					"recommendationResourceSummaries": [
						{
							"id": "res-s3-1",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-wa-ecs-ecr/res-s3-1",
							"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-wa-ecs-ecr",
							"awsResourceId": "arn:aws:s3:::example-data-bucket",
							"regionCode": "us-east-1",
							"status": "error",
							"exclusionStatus": "included",
							"lastUpdatedAt": "2026-12-10T09:31:00Z",
							"metadata": {"encryption_status": "DISABLED", "email": "leak@example.com"}
						},
						{
							"id": "res-sec-1",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-wa-ecs-ecr/res-sec-1",
							"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-wa-ecs-ecr",
							"awsResourceId": "arn:aws:secretsmanager:us-east-1:123456789012:secret:app/api-token-AbCdEf",
							"regionCode": "us-east-1",
							"status": "error",
							"exclusionStatus": "included",
							"lastUpdatedAt": "2026-12-10T09:31:00Z",
							"metadata": {"rotation_enabled": "false"}
						},
						{
							"id": "res-ecs-1",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-wa-ecs-ecr/res-ecs-1",
							"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-wa-ecs-ecr",
							"awsResourceId": "arn:aws:ecs:us-east-1:123456789012:task-definition/orders-api:9",
							"regionCode": "us-east-1",
							"status": "error",
							"exclusionStatus": "included",
							"lastUpdatedAt": "2026-12-10T09:31:00Z",
							"metadata": {"network_mode": "awsvpc"}
						},
						{
							"id": "res-ecr-1",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-wa-ecs-ecr/res-ecr-1",
							"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-wa-ecs-ecr",
							"awsResourceId": "arn:aws:ecr:us-east-1:123456789012:repository/orders-api",
							"regionCode": "us-east-1",
							"status": "error",
							"exclusionStatus": "excluded",
							"lastUpdatedAt": "2026-12-10T09:31:00Z",
							"metadata": {"tag_immutability": "MUTABLE"}
						}
					]
				}`)(w, r)
			default:
				t.Errorf("unexpected resource path %s", r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			t.Errorf("unexpected trustedadvisor request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	outcome, res := collectSingleServiceOutcome(t, "trustedadvisor", "us-east-1", cfg, listTrustedAdvisor)
	if res.State != sdk.ResultComplete {
		t.Fatalf("res.State = %q, want %q (warnings=%v)", res.State, sdk.ResultComplete, outcome.Warnings)
	}
	if len(outcome.Report.Records) != 0 {
		t.Fatalf("expected TypedOnly rows, got %d transitional records", len(outcome.Report.Records))
	}
	if recPages.Load() != 2 {
		t.Fatalf("ListRecommendations pages = %d, want 2", recPages.Load())
	}
	if resCalls.Load() != 5 {
		t.Fatalf("ListRecommendationResources calls = %d, want 5 (including r53 page 2)", resCalls.Load())
	}

	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}

	var checks []securityfindingv1.CloudTrustedAdvisorCheck
	var resources []securityfindingv1.CloudTrustedAdvisorResource
	for _, f := range res.Facts {
		switch f.Kind {
		case collector.CloudKindTrustedAdvisorCheck:
			c, err := factschema.DecodeCloudTrustedAdvisorCheck(factschema.Envelope{FactKind: f.Kind, SchemaVersion: f.SchemaVersion, Payload: f.Payload})
			if err != nil {
				t.Fatalf("decode check: %v", err)
			}
			checks = append(checks, c)
		case collector.CloudKindTrustedAdvisorResource:
			r, err := factschema.DecodeCloudTrustedAdvisorResource(factschema.Envelope{FactKind: f.Kind, SchemaVersion: f.SchemaVersion, Payload: f.Payload})
			if err != nil {
				t.Fatalf("decode resource: %v", err)
			}
			resources = append(resources, r)
		}
	}

	if len(checks) != 4 {
		t.Fatalf("got %d cloud_trusted_advisor_check facts, want 4", len(checks))
	}
	if len(resources) != 8 {
		t.Fatalf("got %d cloud_trusted_advisor_resource facts, want 8", len(resources))
	}

	seenSources := map[string]bool{}
	for _, c := range checks {
		seenSources[c.Source] = true
	}
	for _, wantSrc := range []string{
		securityfindingv1.TrustedAdvisorSourceTACheck,
		securityfindingv1.TrustedAdvisorSourceSecurityHub,
		securityfindingv1.TrustedAdvisorSourceRDS,
		securityfindingv1.TrustedAdvisorSourceWellArchitected,
	} {
		if !seenSources[wantSrc] {
			t.Errorf("missing expected check source %q in %v", wantSrc, seenSources)
		}
	}

	seenTypes := map[string]bool{}
	seenStatuses := map[string]bool{}
	for _, r := range resources {
		if r.ResourceType != nil {
			seenTypes[*r.ResourceType] = true
		}
		seenStatuses[r.Status] = true
		for _, forbidden := range []string{"email", "phone", "owner_name"} {
			if _, leaked := r.Metadata[forbidden]; leaked {
				t.Fatalf("PII key %q leaked on resource %s: %+v", forbidden, r.ResourceID, r.Metadata)
			}
		}
	}
	for _, wantType := range []string{
		"aws_route53_hosted_zone",
		"aws_ec2_security_group",
		"aws_rds_db_instance",
		"aws_s3_bucket",
		"aws_secretsmanager_secret",
		"aws_ecs_task_definition",
		"aws_ecr_repository",
	} {
		if !seenTypes[wantType] {
			t.Errorf("missing normalized resource type %q in %v", wantType, seenTypes)
		}
	}
	for _, wantStatus := range []string{
		securityfindingv1.TrustedAdvisorStatusError,
		securityfindingv1.TrustedAdvisorStatusWarning,
		securityfindingv1.TrustedAdvisorStatusOK,
	} {
		if !seenStatuses[wantStatus] {
			t.Errorf("missing resource status %q in %v", wantStatus, seenStatuses)
		}
	}
}

func TestTrustedAdvisorRunsOnceGloballyInControlPlaneRegionAcrossMultiRegionClaim(t *testing.T) {
	t.Parallel()

	var listCalls atomic.Int32
	var seenRegions []string
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		listCalls.Add(1)
		if auth := r.Header.Get("Authorization"); strings.Contains(auth, "/us-east-1/") {
			seenRegions = append(seenRegions, "us-east-1")
		} else {
			seenRegions = append(seenRegions, auth)
		}
		serveJSON(t, `{"recommendationSummaries":[]}`)(w, r)
	}))

	reader := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			copyCfg := cfg.Copy()
			copyCfg.Region = region
			return copyCfg, nil
		},
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
	}

	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:      "123456789012",
		Regions:        []string{"us-west-2", "eu-west-1"},
		Services:       []string{"trustedadvisor"},
		Limits:         collector.DefaultResourceUse(),
		TrustedAdvisor: defaultTrustedAdvisorConfig(),
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if len(outcome.Warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", outcome.Warnings)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("ListRecommendations calls = %d, want 1 (global single-run)", listCalls.Load())
	}
	if !slices.Equal(seenRegions, []string{"us-east-1"}) {
		t.Fatalf("signing region = %v, want [us-east-1]", seenRegions)
	}
}

func TestTrustedAdvisorGracefulDegradationOnSupportPlanAndAccessDenied(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name            string
		statusCode      int
		errorCode       string
		wantWarningKind string
		wantErrorClass  string
	}{
		{
			name:            "SubscriptionRequiredException",
			statusCode:      http.StatusForbidden,
			errorCode:       "SubscriptionRequiredException",
			wantWarningKind: awsv1.WarningKindServiceSkipped,
			wantErrorClass:  awsv1.ErrorClassNotFound,
		},
		{
			name:            "OptInRequired",
			statusCode:      http.StatusForbidden,
			errorCode:       "OptInRequired",
			wantWarningKind: awsv1.WarningKindServiceSkipped,
			wantErrorClass:  awsv1.ErrorClassNotFound,
		},
		{
			name:            "AccessDeniedException",
			statusCode:      http.StatusForbidden,
			errorCode:       "AccessDeniedException",
			wantWarningKind: awsv1.WarningKindPermissionDenied,
			wantErrorClass:  awsv1.ErrorClassAccessDenied,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				serveJSONError(t, w, tc.statusCode, tc.errorCode)
			}))
			_, res := collectSingleServiceOutcome(t, "trustedadvisor", "us-east-1", cfg, listTrustedAdvisor)
			if res.State != sdk.ResultPartial {
				t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultPartial)
			}
			if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
				t.Fatalf("ValidateResult = %v", err)
			}
			warnings := findWarningFacts(res.Facts)
			if len(warnings) != 1 {
				t.Fatalf("got %d warnings, want 1", len(warnings))
			}
			if warnings[0].Payload["warning_kind"] != tc.wantWarningKind || warnings[0].Payload["error_class"] != tc.wantErrorClass {
				t.Fatalf("warning taxonomy = %+v, want (%s, %s)", warnings[0].Payload, tc.wantWarningKind, tc.wantErrorClass)
			}
		})
	}

	// AccessDenied on ListRecommendationResources preserves emitted cloud_trusted_advisor_check facts.
	partialCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/recommendations" {
			serveJSON(t, `{
				"recommendationSummaries": [{
					"id": "rec-keep",
					"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-keep",
					"name": "Keep Check",
					"source": "ta_check",
					"status": "error",
					"type": "standard",
					"pillars": ["security"],
					"awsServices": ["s3"],
					"resourcesAggregates": {"errorCount": 2, "warningCount": 0, "okCount": 0}
				}]
			}`)(w, r)
			return
		}
		serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
	}))
	_, partialRes := collectSingleServiceOutcome(t, "trustedadvisor", "us-east-1", partialCfg, listTrustedAdvisor)
	if partialRes.State != sdk.ResultPartial {
		t.Fatalf("partialRes.State = %q, want %q", partialRes.State, sdk.ResultPartial)
	}
	var checkCount int
	for _, f := range partialRes.Facts {
		if f.Kind == collector.CloudKindTrustedAdvisorCheck {
			checkCount++
		}
	}
	if checkCount != 1 {
		t.Fatalf("preserved checks = %d, want 1", checkCount)
	}
	if len(findWarningFacts(partialRes.Facts)) != 1 {
		t.Fatalf("warnings = %d, want 1", len(findWarningFacts(partialRes.Facts)))
	}

	// Fatal 500 on ListRecommendations must not degrade to *optionalReadDenied.
	errCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
	}))
	_, err := listTrustedAdvisor(context.Background(), errCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err == nil {
		t.Fatal("expected fatal error on 500 InternalServerException")
	}
	var opt *optionalReadDenied
	if errors.As(err, &opt) {
		t.Fatalf("500 InternalServerException must not degrade to *optionalReadDenied: %v", err)
	}
}
