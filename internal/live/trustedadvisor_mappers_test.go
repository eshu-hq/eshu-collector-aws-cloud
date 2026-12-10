// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	tatypes "github.com/aws/aws-sdk-go-v2/service/trustedadvisor/types"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func TestTrustedAdvisorSourceAndStatusNormalization(t *testing.T) {
	t.Parallel()

	sourceCases := map[tatypes.RecommendationSource]string{
		tatypes.RecommendationSourceTaCheck:             securityfindingv1.TrustedAdvisorSourceTACheck,
		tatypes.RecommendationSourceSecurityHub:         securityfindingv1.TrustedAdvisorSourceSecurityHub,
		tatypes.RecommendationSourceRds:                 securityfindingv1.TrustedAdvisorSourceRDS,
		tatypes.RecommendationSourceWellArchitected:     securityfindingv1.TrustedAdvisorSourceWellArchitected,
		tatypes.RecommendationSourceComputeOptimizer:    securityfindingv1.TrustedAdvisorSourceComputeOptimizer,
		tatypes.RecommendationSourceCostOptimizationHub: securityfindingv1.TrustedAdvisorSourceCostOptimizationHub,
		tatypes.RecommendationSourceAwsConfig:           securityfindingv1.TrustedAdvisorSourceOther,
		tatypes.RecommendationSourceResilienceHub:       securityfindingv1.TrustedAdvisorSourceOther,
		tatypes.RecommendationSourceManual:              securityfindingv1.TrustedAdvisorSourceOther,
		tatypes.RecommendationSource(""):                securityfindingv1.TrustedAdvisorSourceOther,
	}
	for raw, want := range sourceCases {
		if got := normalizeTrustedAdvisorSource(raw); got != want {
			t.Errorf("normalizeTrustedAdvisorSource(%q) = %q, want %q", raw, got, want)
		}
	}

	if got := normalizeTrustedAdvisorCheckStatus(tatypes.RecommendationStatusError, 0, 0); got != securityfindingv1.TrustedAdvisorStatusError {
		t.Fatalf("status error = %q", got)
	}
	if got := normalizeTrustedAdvisorCheckStatus(tatypes.RecommendationStatusWarning, 0, 0); got != securityfindingv1.TrustedAdvisorStatusWarning {
		t.Fatalf("status warning = %q", got)
	}
	if got := normalizeTrustedAdvisorCheckStatus(tatypes.RecommendationStatusOk, 0, 0); got != securityfindingv1.TrustedAdvisorStatusOK {
		t.Fatalf("status ok = %q", got)
	}
	if got := normalizeTrustedAdvisorResourceStatus(tatypes.ResourceStatusError); got != securityfindingv1.TrustedAdvisorStatusError {
		t.Fatalf("resource status error = %q", got)
	}
	if got := normalizeTrustedAdvisorResourceStatus(tatypes.ResourceStatusWarning); got != securityfindingv1.TrustedAdvisorStatusWarning {
		t.Fatalf("resource status warning = %q", got)
	}
	if got := normalizeTrustedAdvisorResourceStatus(tatypes.ResourceStatusOk); got != securityfindingv1.TrustedAdvisorStatusOK {
		t.Fatalf("resource status ok = %q", got)
	}
}

func TestTrustedAdvisorResourceNormalizationAcrossAWSServices(t *testing.T) {
	t.Parallel()

	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}

	cases := []struct {
		name           string
		awsService     string
		region         string
		rawResourceID  string
		wantType       string
		wantARN        string
		wantTargetID   string
		wantAnchorHits []string
	}{
		{
			name:           "route53 hosted zone bare id",
			awsService:     "route53",
			region:         "us-east-1",
			rawResourceID:  "/hostedzone/Z0123456789ABCDEF",
			wantType:       catalog.ResourceTypeRoute53HostedZone,
			wantARN:        "arn:aws:route53:::hostedzone/Z0123456789ABCDEF",
			wantTargetID:   "Z0123456789ABCDEF",
			wantAnchorHits: []string{"Z0123456789ABCDEF", "/hostedzone/Z0123456789ABCDEF", "arn:aws:route53:::hostedzone/Z0123456789ABCDEF"},
		},
		{
			name:           "ec2 security group bare id",
			awsService:     "ec2",
			region:         "us-west-2",
			rawResourceID:  "sg-0123456789abcdef0",
			wantType:       catalog.ResourceTypeEC2SecurityGroup,
			wantARN:        "arn:aws:ec2:us-west-2:123456789012:security-group/sg-0123456789abcdef0",
			wantTargetID:   "sg-0123456789abcdef0",
			wantAnchorHits: []string{"sg-0123456789abcdef0", "arn:aws:ec2:us-west-2:123456789012:security-group/sg-0123456789abcdef0"},
		},
		{
			name:           "s3 bucket bare name",
			awsService:     "s3",
			region:         "us-east-1",
			rawResourceID:  "example-audit-bucket",
			wantType:       catalog.ResourceTypeS3Bucket,
			wantARN:        "arn:aws:s3:::example-audit-bucket",
			wantTargetID:   "example-audit-bucket",
			wantAnchorHits: []string{"arn:aws:s3:::example-audit-bucket", "example-audit-bucket", "s3://example-audit-bucket"},
		},
		{
			name:           "secrets manager secret arn",
			awsService:     "secretsmanager",
			region:         "us-east-1",
			rawResourceID:  "arn:aws:secretsmanager:us-east-1:123456789012:secret:app/db-password-AbCdEf",
			wantType:       catalog.ResourceTypeSecretsManagerSecret,
			wantARN:        "arn:aws:secretsmanager:us-east-1:123456789012:secret:app/db-password-AbCdEf",
			wantTargetID:   "app/db-password-AbCdEf",
			wantAnchorHits: []string{"arn:aws:secretsmanager:us-east-1:123456789012:secret:app/db-password-AbCdEf", "app/db-password-AbCdEf"},
		},
		{
			name:           "ecs task definition arn",
			awsService:     "ecs",
			region:         "us-east-1",
			rawResourceID:  "arn:aws:ecs:us-east-1:123456789012:task-definition/orders-api:12",
			wantType:       catalog.ResourceTypeECSTaskDefinition,
			wantARN:        "arn:aws:ecs:us-east-1:123456789012:task-definition/orders-api:12",
			wantTargetID:   "orders-api:12",
			wantAnchorHits: []string{"arn:aws:ecs:us-east-1:123456789012:task-definition/orders-api:12", "orders-api:12"},
		},
		{
			name:           "ecs service arn",
			awsService:     "ecs",
			region:         "us-east-1",
			rawResourceID:  "arn:aws:ecs:us-east-1:123456789012:service/prod-cluster/orders-api",
			wantType:       catalog.ResourceTypeECSService,
			wantARN:        "arn:aws:ecs:us-east-1:123456789012:service/prod-cluster/orders-api",
			wantTargetID:   "prod-cluster/orders-api",
			wantAnchorHits: []string{"arn:aws:ecs:us-east-1:123456789012:service/prod-cluster/orders-api", "prod-cluster/orders-api"},
		},
		{
			name:           "ecr repository bare name",
			awsService:     "ecr",
			region:         "us-east-1",
			rawResourceID:  "platform/orders-api",
			wantType:       catalog.ResourceTypeECRRepository,
			wantARN:        "arn:aws:ecr:us-east-1:123456789012:repository/platform/orders-api",
			wantTargetID:   "platform/orders-api",
			wantAnchorHits: []string{"arn:aws:ecr:us-east-1:123456789012:repository/platform/orders-api", "platform/orders-api"},
		},
		{
			name:           "rds db instance bare id",
			awsService:     "rds",
			region:         "us-west-2",
			rawResourceID:  "orders-prod-db",
			wantType:       catalog.ResourceTypeRDSDBInstance,
			wantARN:        "arn:aws:rds:us-west-2:123456789012:db:orders-prod-db",
			wantTargetID:   "orders-prod-db",
			wantAnchorHits: []string{"arn:aws:rds:us-west-2:123456789012:db:orders-prod-db", "orders-prod-db"},
		},
		{
			name:           "alb target group arn",
			awsService:     "elasticloadbalancing",
			region:         "us-east-1",
			rawResourceID:  "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/orders-tg/1234567890abcdef",
			wantType:       catalog.ResourceTypeELBv2TargetGroup,
			wantARN:        "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/orders-tg/1234567890abcdef",
			wantTargetID:   "orders-tg/1234567890abcdef",
			wantAnchorHits: []string{"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/orders-tg/1234567890abcdef", "orders-tg"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			norm := normalizeTrustedAdvisorTargetResource(tc.rawResourceID, tc.awsService, tc.region, id)
			if norm.resourceType != tc.wantType {
				t.Errorf("resourceType = %q, want %q", norm.resourceType, tc.wantType)
			}
			if norm.resourceARN != tc.wantARN {
				t.Errorf("resourceARN = %q, want %q", norm.resourceARN, tc.wantARN)
			}
			if norm.targetResourceID != tc.wantTargetID {
				t.Errorf("targetResourceID = %q, want %q", norm.targetResourceID, tc.wantTargetID)
			}
			for _, anchor := range tc.wantAnchorHits {
				if !slices.Contains(norm.anchors, anchor) {
					t.Errorf("anchors %v missing %q", norm.anchors, anchor)
				}
			}
		})
	}
}

func TestTrustedAdvisorSecurityHubDedupKeyParityAndMetadataSanitization(t *testing.T) {
	t.Parallel()

	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	updatedAt := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	rec := tatypes.RecommendationSummary{
		Id:            aws.String("rec-sh-s3-8"),
		Arn:           aws.String("arn:aws:trustedadvisor::123456789012:recommendation/rec-sh-s3-8"),
		CheckArn:      aws.String("arn:aws:trustedadvisor:::check/security-hub-S3.8"),
		Name:          aws.String("[S3.8] S3 Block Public Access setting should be enabled at the bucket level"),
		Source:        tatypes.RecommendationSourceSecurityHub,
		Status:        tatypes.RecommendationStatusError,
		Pillars:       []tatypes.RecommendationPillar{tatypes.RecommendationPillarSecurity},
		AwsServices:   []string{"s3"},
		LastUpdatedAt: &updatedAt,
		ResourcesAggregates: &tatypes.RecommendationResourcesAggregates{
			ErrorCount:    aws.Int64(1),
			WarningCount:  aws.Int64(0),
			OkCount:       aws.Int64(5),
			ExcludedCount: aws.Int64(0),
		},
	}

	checkObs := mapTrustedAdvisorCheck(rec, "us-east-1", id)
	if checkObs.DedupKey != "aws:securityhub:123456789012:control:S3.8" {
		t.Fatalf("security_hub check DedupKey = %q, want canonical control dedup key", checkObs.DedupKey)
	}

	// Case 1: TA resource metadata carries the Security Hub finding ARN -> exact parity with CloudSecurityFinding.DedupKey,
	// while finding_arn and PII keys are stripped from sanitized Metadata.
	const shFindingARN = "arn:aws:securityhub:us-east-1:123456789012:security-control/S3.8/finding/11111111-2222-3333-4444-555555555555"
	resWithFindingARN := tatypes.RecommendationResourceSummary{
		Id:                aws.String("ta-res-1"),
		Arn:               aws.String("arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-sh-s3-8/ta-res-1"),
		RecommendationArn: rec.Arn,
		AwsResourceId:     aws.String("arn:aws:s3:::public-bucket-1"),
		RegionCode:        aws.String("us-east-1"),
		Status:            tatypes.ResourceStatusError,
		ExclusionStatus:   tatypes.ExclusionStatusIncluded,
		LastUpdatedAt:     &updatedAt,
		Metadata: map[string]string{
			"finding_arn":         shFindingARN,
			"public_access_block": "false",
			"email":               "owner@example.com",
			"phone":               "+1-555-0199",
			"owner_name":          "Alice Example",
		},
	}
	mappedWithARN := mapTrustedAdvisorResource(resWithFindingARN, checkObs, "us-east-1", id)
	if mappedWithARN.DedupKey != shFindingARN {
		t.Fatalf("resource DedupKey with finding ARN = %q, want %q", mappedWithARN.DedupKey, shFindingARN)
	}
	if mappedWithARN.Metadata["public_access_block"] != "false" {
		t.Fatalf("allowlisted metadata missing: %+v", mappedWithARN.Metadata)
	}
	for _, forbidden := range []string{"finding_arn", "email", "phone", "owner_name"} {
		if _, leaked := mappedWithARN.Metadata[forbidden]; leaked {
			t.Fatalf("forbidden metadata key %q leaked: %+v", forbidden, mappedWithARN.Metadata)
		}
	}
	if mappedWithARN.ExclusionStatus != "INCLUDED" || mappedWithARN.IsExcluded == nil || *mappedWithARN.IsExcluded {
		t.Fatalf("exclusion fields = (%q, %v), want (INCLUDED, false)", mappedWithARN.ExclusionStatus, mappedWithARN.IsExcluded)
	}

	// Case 2: No finding ARN -> canonical control + target resource dedup key.
	resNoFindingARN := resWithFindingARN
	resNoFindingARN.Id = aws.String("ta-res-2")
	resNoFindingARN.ExclusionStatus = tatypes.ExclusionStatusExcluded
	resNoFindingARN.Metadata = map[string]string{"encryption_status": "DISABLED", "email": "drop@example.com"}
	mappedCanonical := mapTrustedAdvisorResource(resNoFindingARN, checkObs, "us-east-1", id)
	wantCanonical := "aws:securityhub:123456789012:us-east-1:control:S3.8:arn:aws:s3:::public-bucket-1"
	if mappedCanonical.DedupKey != wantCanonical {
		t.Fatalf("canonical security_hub resource DedupKey = %q, want %q", mappedCanonical.DedupKey, wantCanonical)
	}
	if mappedCanonical.ExclusionStatus != "EXCLUDED" || mappedCanonical.IsExcluded == nil || !*mappedCanonical.IsExcluded {
		t.Fatalf("excluded fields = (%q, %v), want (EXCLUDED, true)", mappedCanonical.ExclusionStatus, mappedCanonical.IsExcluded)
	}
}
