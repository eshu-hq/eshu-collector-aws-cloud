// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	securityhubtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	tatypes "github.com/aws/aws-sdk-go-v2/service/trustedadvisor/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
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
	mappedWithARN, ok := mapTrustedAdvisorResource(resWithFindingARN, checkObs, "us-east-1", id)
	if !ok {
		t.Fatal("mapTrustedAdvisorResource(resWithFindingARN) returned ok=false")
	}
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
	mappedCanonical, ok := mapTrustedAdvisorResource(resNoFindingARN, checkObs, "us-east-1", id)
	if !ok {
		t.Fatal("mapTrustedAdvisorResource(resNoFindingARN) returned ok=false")
	}
	wantCanonical := "aws:securityhub:123456789012:us-east-1:control:S3.8:arn:aws:s3:::public-bucket-1"
	if mappedCanonical.DedupKey != wantCanonical {
		t.Fatalf("canonical security_hub resource DedupKey = %q, want %q", mappedCanonical.DedupKey, wantCanonical)
	}
	if mappedCanonical.ExclusionStatus != "EXCLUDED" || mappedCanonical.IsExcluded == nil || !*mappedCanonical.IsExcluded {
		t.Fatalf("excluded fields = (%q, %v), want (EXCLUDED, true)", mappedCanonical.ExclusionStatus, mappedCanonical.IsExcluded)
	}
}

func TestTrustedAdvisorMapperControlCharsAndSecurityHubCrossMapperParity(t *testing.T) {
	t.Parallel()

	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	updatedAt := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1) Control-char-only rec.Name must fall back to checkID instead of producing empty Name.
	ctrlNameRec := tatypes.RecommendationSummary{
		Id:       aws.String("rec-ctrl-name"),
		Arn:      aws.String("arn:aws:trustedadvisor::123456789012:recommendation/rec-ctrl-name"),
		CheckArn: aws.String("arn:aws:trustedadvisor:::check/check-ctrl-1"),
		Name:     aws.String("\x00\x01\t"),
		Source:   tatypes.RecommendationSourceTaCheck,
		Status:   tatypes.RecommendationStatusWarning,
	}
	ctrlCheckObs := mapTrustedAdvisorCheck(ctrlNameRec, "us-east-1", id)
	if ctrlCheckObs.Name != "check-ctrl-1" {
		t.Fatalf("control-char-only rec.Name mapped to %q, want fallback checkID %q", ctrlCheckObs.Name, "check-ctrl-1")
	}
	ctrlCheckObs.Boundary.ScopeID = "scope-1"
	ctrlCheckObs.Boundary.GenerationID = "gen-1"
	ctrlCheckObs.Boundary.CollectorInstanceID = "inst-1"
	ctrlCheckObs.Boundary.ClaimToken = "fence-1"
	ctrlCheckObs.Boundary.ObservedAt = updatedAt
	ctrlCheckObs.SourceURI = "aws://123456789012"
	if _, err := collector.NewTrustedAdvisorCheckFact(ctrlCheckObs); err != nil {
		t.Fatalf("NewTrustedAdvisorCheckFact(control-char rec.Name fallback) error = %v", err)
	}

	// 2) Real cross-mapper parity: invoke BOTH mapSecurityHubFinding AND mapTrustedAdvisorResource
	// with both named "finding_arn" and positional "0"/"1" TA metadata.
	const shFindingARN = "arn:aws:securityhub:us-east-1:123456789012:security-control/S3.8/finding/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	shFinding := securityhubtypes.AwsSecurityFinding{
		Id:           aws.String(shFindingARN),
		ProductArn:   aws.String("arn:aws:securityhub:us-east-1::product/aws/securityhub"),
		AwsAccountId: aws.String("123456789012"),
		Region:       aws.String("us-east-1"),
		GeneratorId:  aws.String("security-control/S3.8"),
		Types:        []string{"Software and Configuration Checks/Industry and Regulatory Standards"},
		Title:        aws.String("[S3.8] S3 Block Public Access setting should be enabled at the bucket level"),
		RecordState:  securityhubtypes.RecordStateActive,
		Severity:     &securityhubtypes.Severity{Label: securityhubtypes.SeverityLabelHigh, Normalized: aws.Int32(70)},
		Resources: []securityhubtypes.Resource{{
			Type: aws.String("AwsS3Bucket"),
			Id:   aws.String("arn:aws:s3:::public-bucket-parity"),
		}},
	}
	shObs, shOK := mapSecurityHubFinding(shFinding, "securityhub", "us-east-1", id)
	if !shOK {
		t.Fatal("mapSecurityHubFinding() returned ok=false")
	}

	shCheckObs := mapTrustedAdvisorCheck(tatypes.RecommendationSummary{
		Id:          aws.String("rec-sh-parity"),
		Arn:         aws.String("arn:aws:trustedadvisor::123456789012:recommendation/rec-sh-parity"),
		CheckArn:    aws.String("arn:aws:trustedadvisor:::check/security-hub-S3.8"),
		Name:        aws.String("[S3.8] S3 Block Public Access"),
		Source:      tatypes.RecommendationSourceSecurityHub,
		Status:      tatypes.RecommendationStatusError,
		AwsServices: []string{"s3"},
	}, "us-east-1", id)

	namedRes := tatypes.RecommendationResourceSummary{
		Id:                aws.String("ta-parity-named"),
		RecommendationArn: aws.String(shCheckObs.RecommendationARN),
		AwsResourceId:     aws.String("arn:aws:s3:::public-bucket-parity"),
		RegionCode:        aws.String("us-east-1"),
		Status:            tatypes.ResourceStatusError,
		Metadata:          map[string]string{"finding_arn": shFindingARN},
	}
	mappedNamed, ok := mapTrustedAdvisorResource(namedRes, shCheckObs, "us-east-1", id)
	if !ok {
		t.Fatal("mapTrustedAdvisorResource(namedRes) returned ok=false")
	}
	if mappedNamed.DedupKey != shObs.DedupKey {
		t.Fatalf("named finding_arn DedupKey parity mismatch: TA=%q SH=%q", mappedNamed.DedupKey, shObs.DedupKey)
	}

	posRes := namedRes
	posRes.Id = aws.String("ta-parity-pos")
	posRes.Metadata = map[string]string{
		"0": "us-east-1",
		"1": shFindingARN,
		"2": "arn:aws:s3:::public-bucket-parity",
	}
	mappedPos, ok := mapTrustedAdvisorResource(posRes, shCheckObs, "us-east-1", id)
	if !ok {
		t.Fatal("mapTrustedAdvisorResource(posRes) returned ok=false")
	}
	if mappedPos.DedupKey != shObs.DedupKey {
		t.Fatalf("positional metadata DedupKey parity mismatch: TA=%q SH=%q", mappedPos.DedupKey, shObs.DedupKey)
	}
	if len(mappedPos.Metadata) != 0 {
		t.Fatalf("positional metadata leaked into sanitized Metadata: %+v", mappedPos.Metadata)
	}

	// 3) Control-char-poisoned finding ARN in metadata must be rejected and fall back cleanly.
	poisonedRes := namedRes
	poisonedRes.Id = aws.String("ta-poisoned-arn")
	poisonedRes.Metadata = map[string]string{
		"finding_arn": shFindingARN + "\ninjected",
		"0":           shFindingARN + "\x7f",
	}
	mappedPoisoned, ok := mapTrustedAdvisorResource(poisonedRes, shCheckObs, "us-east-1", id)
	if !ok {
		t.Fatal("mapTrustedAdvisorResource(poisonedRes) returned ok=false")
	}
	wantFallback := "aws:securityhub:123456789012:us-east-1:control:S3.8:arn:aws:s3:::public-bucket-parity"
	if mappedPoisoned.DedupKey != wantFallback {
		t.Fatalf("control-char poisoned finding ARN DedupKey = %q, want fallback %q", mappedPoisoned.DedupKey, wantFallback)
	}
	mappedPoisoned.Boundary.ScopeID = "scope-1"
	mappedPoisoned.Boundary.GenerationID = "gen-1"
	mappedPoisoned.Boundary.CollectorInstanceID = "inst-1"
	mappedPoisoned.Boundary.ClaimToken = "fence-1"
	mappedPoisoned.Boundary.ObservedAt = updatedAt
	mappedPoisoned.SourceURI = "aws://123456789012"
	if _, err := collector.NewTrustedAdvisorResourceFact(mappedPoisoned); err != nil {
		t.Fatalf("NewTrustedAdvisorResourceFact(poisoned finding ARN fallback) error = %v", err)
	}

	// 4) Blank or control-char-only resource identifiers skip cleanly (ok == false).
	for _, blankCase := range []tatypes.RecommendationResourceSummary{
		{Id: aws.String(""), Arn: aws.String(""), AwsResourceId: aws.String("")},
		{Id: aws.String("\x00\x01\x7f"), Arn: aws.String(" \t\n "), AwsResourceId: aws.String("\x1f")},
	} {
		if _, gotOK := mapTrustedAdvisorResource(blankCase, shCheckObs, "us-east-1", id); gotOK {
			t.Fatalf("mapTrustedAdvisorResource(%+v) returned ok=true, want false", blankCase)
		}
	}

	// 5) Sorted key iteration makes extractSecurityHubFindingARN deterministic across runs.
	multiMeta := map[string]string{
		"finding_id":  "arn:aws:securityhub:us-east-1:123456789012:security-control/S3.8/finding/22222222-2222-2222-2222-222222222222",
		"finding_arn": "arn:aws:securityhub:us-east-1:123456789012:security-control/S3.8/finding/11111111-1111-1111-1111-111111111111",
	}
	wantFirst := "arn:aws:securityhub:us-east-1:123456789012:security-control/S3.8/finding/11111111-1111-1111-1111-111111111111"
	for i := 0; i < 50; i++ {
		if got := extractSecurityHubFindingARN(multiMeta); got != wantFirst {
			t.Fatalf("iter %d extractSecurityHubFindingARN = %q, want deterministic %q", i, got, wantFirst)
		}
	}
}
