// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func sampleTrustedAdvisorCheckObservation(t *testing.T) TrustedAdvisorCheckObservation {
	t.Helper()
	return TrustedAdvisorCheckObservation{
		Boundary: Boundary{
			AccountID:           "123456789012",
			Region:              "us-east-1",
			ServiceKind:         "trustedadvisor",
			ScopeID:             "component:aws-cloud-primary",
			GenerationID:        "generation-1",
			CollectorInstanceID: "aws-cloud-primary",
			ClaimToken:          "fence-1",
			ObservedAt:          testObservedAt(),
		},
		Provider:          "aws",
		CheckID:           "Qch7DwouX1",
		DedupKey:          "aws:123456789012:ta_check:Qch7DwouX1",
		Name:              "Security Groups - Specific Ports Unrestricted",
		Status:            securityfindingv1.TrustedAdvisorStatusError,
		Source:            securityfindingv1.TrustedAdvisorSourceTACheck,
		ErrorCount:        2,
		WarningCount:      1,
		OKCount:           14,
		SuppressedCount:   0,
		RecommendationARN: "arn:aws:trustedadvisor::123456789012:recommendation/rec-sg-001",
		AWSService:        "ec2",
		Category:          "security",
		Pillars:           []string{"security", "fault_tolerance"},
		Description:       "Checks security groups for rules allowing unrestricted access.",
		RecommendedAction: "Restrict ingress rules to trusted CIDRs.",
		LastUpdatedAt:     "2026-12-10T10:00:00Z",
		ConsoleURL:        "https://us-east-1.console.aws.amazon.com/trustedadvisor/home?region=us-east-1#/recommendations/rec-sg-001",
		SourceURI:         "aws://123456789012",
		SourceRecordID:    "rec-sg-001",
	}
}

func sampleTrustedAdvisorResourceObservation(t *testing.T) TrustedAdvisorResourceObservation {
	t.Helper()
	excluded := false
	return TrustedAdvisorResourceObservation{
		Boundary: Boundary{
			AccountID:           "123456789012",
			Region:              "us-east-1",
			ServiceKind:         "trustedadvisor",
			ScopeID:             "component:aws-cloud-primary",
			GenerationID:        "generation-1",
			CollectorInstanceID: "aws-cloud-primary",
			ClaimToken:          "fence-1",
			ObservedAt:          testObservedAt(),
		},
		Provider:          "aws",
		CheckID:           "Qch7DwouX1",
		ResourceID:        "ta-res-sg-001",
		DedupKey:          "aws:123456789012:Qch7DwouX1:arn:aws:ec2:us-east-1:123456789012:security-group/sg-0123456789abcdef0",
		Status:            securityfindingv1.TrustedAdvisorStatusError,
		Region:            "us-east-1",
		RecommendationARN: "arn:aws:trustedadvisor::123456789012:recommendation/rec-sg-001",
		Source:            securityfindingv1.TrustedAdvisorSourceTACheck,
		AWSService:        "ec2",
		ResourceType:      "aws_ec2_security_group",
		ResourceARN:       "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0123456789abcdef0",
		TargetResourceID:  "sg-0123456789abcdef0",
		ExclusionStatus:   "INCLUDED",
		IsExcluded:        &excluded,
		CorrelationAnchors: []string{
			"sg-0123456789abcdef0",
			"arn:aws:ec2:us-east-1:123456789012:security-group/sg-0123456789abcdef0",
		},
		Metadata: map[string]string{
			"region":      "us-east-1",
			"aws_service": "ec2",
			"port":        "22",
			"cidr":        "0.0.0.0/0",
			"protocol":    "tcp",
		},
		LastUpdatedAt:  "2026-12-10T10:15:00Z",
		SourceURI:      "aws://123456789012",
		SourceRecordID: "ta-res-sg-001",
	}
}

func TestNewTrustedAdvisorFactsEncodeDecodeAndConformance(t *testing.T) {
	t.Parallel()

	checkObs := sampleTrustedAdvisorCheckObservation(t)
	checkFact, err := NewTrustedAdvisorCheckFact(checkObs)
	if err != nil {
		t.Fatalf("NewTrustedAdvisorCheckFact() error = %v", err)
	}
	if checkFact.Kind != CloudKindTrustedAdvisorCheck || CloudKindTrustedAdvisorCheck != factschema.FactKindCloudTrustedAdvisorCheck {
		t.Fatalf("check Kind = %q, want %q", checkFact.Kind, factschema.FactKindCloudTrustedAdvisorCheck)
	}
	if checkFact.SchemaVersion != "1.0.0" || checkFact.SourceConfidence != sdk.SourceConfidenceReported {
		t.Fatalf("check version/confidence = %q/%q", checkFact.SchemaVersion, checkFact.SourceConfidence)
	}
	decodedCheck, err := factschema.DecodeCloudTrustedAdvisorCheck(factschema.Envelope{
		FactKind:      checkFact.Kind,
		SchemaVersion: checkFact.SchemaVersion,
		Payload:       checkFact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudTrustedAdvisorCheck() error = %v", err)
	}
	if decodedCheck.CheckID != "Qch7DwouX1" || decodedCheck.Status != securityfindingv1.TrustedAdvisorStatusError || decodedCheck.ErrorCount != 2 {
		t.Fatalf("decodedCheck = %+v", decodedCheck)
	}

	resObs := sampleTrustedAdvisorResourceObservation(t)
	resFact, err := NewTrustedAdvisorResourceFact(resObs)
	if err != nil {
		t.Fatalf("NewTrustedAdvisorResourceFact() error = %v", err)
	}
	if resFact.Kind != CloudKindTrustedAdvisorResource || CloudKindTrustedAdvisorResource != factschema.FactKindCloudTrustedAdvisorResource {
		t.Fatalf("resource Kind = %q, want %q", resFact.Kind, factschema.FactKindCloudTrustedAdvisorResource)
	}
	decodedRes, err := factschema.DecodeCloudTrustedAdvisorResource(factschema.Envelope{
		FactKind:      resFact.Kind,
		SchemaVersion: resFact.SchemaVersion,
		Payload:       resFact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudTrustedAdvisorResource() error = %v", err)
	}
	if decodedRes.ResourceID != "ta-res-sg-001" || decodedRes.Metadata["port"] != "22" || decodedRes.Metadata["cidr"] != "0.0.0.0/0" {
		t.Fatalf("decodedRes = %+v", decodedRes)
	}

	for _, kind := range []string{CloudKindTrustedAdvisorCheck, CloudKindTrustedAdvisorResource} {
		schema, ok := fixturepack.SchemaFor(kind)
		if !ok {
			t.Fatalf("fixturepack missing schema for %q", kind)
		}
		if err := conformance.CompileSchema(schema); err != nil {
			t.Fatalf("conformance.CompileSchema(%q) error = %v", kind, err)
		}
	}

	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim:           testClaim(),
		Generation:      sdk.Generation{ID: testClaim().GenerationID, ObservedAt: testObservedAt()},
		Facts:           []sdk.Fact{checkFact, resFact},
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("SDK rejected Trusted Advisor result: %v", err)
	}
	report := conformance.Run(coreFixtureRequest(t, harnessView(loadManifest(t)), []sdk.Result{result}))
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}
}

func TestTrustedAdvisorResourceMetadataAllowlistDropsPIIAndFreeFormKeys(t *testing.T) {
	t.Parallel()

	obs := sampleTrustedAdvisorResourceObservation(t)
	obs.Metadata = map[string]string{
		"Region":            "us-east-1",
		"aws-service":       "route53",
		"status":            "warning",
		"exclusion_status":  "included",
		"resource_type":     "aws_route53_hosted_zone",
		"Zone Name":         "example.com.",
		"Record Type":       "A",
		"port":              "443",
		"cidr":              "0.0.0.0/0",
		"protocol":          "tcp",
		"Encryption Status": "DISABLED",
		"rotation_enabled":  "false",
		"tag_immutability":  "MUTABLE",
		// Must be dropped by allowlist (PII / free-form / positional / secret):
		"email":           "owner@example.com",
		"phone":           "+1-555-0100",
		"owner_name":      "Jane Doe",
		"contact_email":   "secops@example.com",
		"account_name":    "prod-corp",
		"notes":           "free text notes",
		"0":               "positional-raw-column",
		"1":               "another-raw-column",
		"custom_unlisted": "should-drop",
	}

	fact, err := NewTrustedAdvisorResourceFact(obs)
	if err != nil {
		t.Fatalf("NewTrustedAdvisorResourceFact() error = %v", err)
	}
	decoded, err := factschema.DecodeCloudTrustedAdvisorResource(factschema.Envelope{
		FactKind:      fact.Kind,
		SchemaVersion: fact.SchemaVersion,
		Payload:       fact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudTrustedAdvisorResource() error = %v", err)
	}

	wantAllowed := map[string]string{
		"region":            "us-east-1",
		"aws_service":       "route53",
		"status":            "warning",
		"exclusion_status":  "included",
		"resource_type":     "aws_route53_hosted_zone",
		"zone_name":         "example.com.",
		"record_type":       "A",
		"port":              "443",
		"cidr":              "0.0.0.0/0",
		"protocol":          "tcp",
		"encryption_status": "DISABLED",
		"rotation_enabled":  "false",
		"tag_immutability":  "MUTABLE",
	}
	for k, wantVal := range wantAllowed {
		if got := decoded.Metadata[k]; got != wantVal {
			t.Errorf("Metadata[%q] = %q, want %q", k, got, wantVal)
		}
	}
	for _, forbidden := range []string{"email", "phone", "owner_name", "contact_email", "account_name", "notes", "0", "1", "custom_unlisted"} {
		if val, exists := decoded.Metadata[forbidden]; exists {
			t.Errorf("Metadata[%q] = %q leaked past allowlist", forbidden, val)
		}
	}

	// Credential-shaped values inside an allowlisted key must also be dropped.
	sanitized := SanitizeTrustedAdvisorMetadata(map[string]string{
		"zone_name": "AKIAIOSFODNN7EXAMPLE",
		"port":      "443",
	})
	if _, leaked := sanitized["zone_name"]; leaked {
		t.Fatalf("credential-shaped value leaked into allowlisted key: %+v", sanitized)
	}
	if sanitized["port"] != "443" {
		t.Fatalf("safe allowlisted key dropped: %+v", sanitized)
	}
}

func TestSanitizeTrustedAdvisorMetadataSecretBypassesSafeStructuralAndDeterminism(t *testing.T) {
	t.Parallel()

	// 1) Non-alphanumeric boundary access keys and PEM private key headers must be rejected.
	unsafe := SanitizeTrustedAdvisorMetadata(map[string]string{
		"zone_name":         "prod_AKIAIOSFODNN7EXAMPLE",
		"record_type":       "AKIAIOSFODNN7EXAMPLE_1",
		"engine":            "_AKIAIOSFODNN7EXAMPLE",
		"engine_version":    "-----BEGIN RSA PRIVATE KEY-----",
		"lifecycle_policy":  "-----BEGIN OPENSSH PRIVATE KEY-----\nMIIEowIBAAK",
		"encryption_status": "contains private key material",
		"port":              "443",
	})
	for _, k := range []string{"zone_name", "record_type", "engine", "engine_version", "lifecycle_policy", "encryption_status"} {
		if val, leaked := unsafe[k]; leaked {
			t.Errorf("unsafe secret-shaped value leaked on key %q: %q", k, val)
		}
	}
	if unsafe["port"] != "443" {
		t.Fatalf("safe metadata key port dropped: %+v", unsafe)
	}

	// 2) Safe structural Secrets Manager identifiers are preserved while non-exact
	// or non-structural keys carrying "secret" remain rejected.
	structural := SanitizeTrustedAdvisorMetadata(map[string]string{
		"aws_service":   "secretsmanager",
		"resource_type": "aws_secretsmanager_secret",
		"zone_name":     "secretsmanager",
		"engine":        "aws_secretsmanager_secret",
	})
	if structural["aws_service"] != "secretsmanager" {
		t.Errorf("aws_service = %q, want secretsmanager", structural["aws_service"])
	}
	if structural["resource_type"] != "aws_secretsmanager_secret" {
		t.Errorf("resource_type = %q, want aws_secretsmanager_secret", structural["resource_type"])
	}
	if _, leaked := structural["zone_name"]; leaked {
		t.Errorf("non-structural key zone_name should still reject secret marker: %+v", structural)
	}
	if _, leaked := structural["engine"]; leaked {
		t.Errorf("non-structural key engine should still reject secret marker: %+v", structural)
	}
	badStructural := SanitizeTrustedAdvisorMetadata(map[string]string{
		"aws_service":   "secretsmanager_AKIAIOSFODNN7EXAMPLE",
		"resource_type": "my_secret_token",
	})
	if len(badStructural) != 0 {
		t.Errorf("non-exact secret values on structural keys leaked: %+v", badStructural)
	}

	// 3) Colliding raw key spellings normalize deterministically across repeated calls.
	colliding := map[string]string{
		"Region":      "us-west-2",
		"region":      "us-east-1",
		"AWS-Service": "ec2",
		"aws_service": "s3",
	}
	baseline := SanitizeTrustedAdvisorMetadata(colliding)
	for i := 0; i < 50; i++ {
		got := SanitizeTrustedAdvisorMetadata(colliding)
		if got["region"] != baseline["region"] || got["aws_service"] != baseline["aws_service"] {
			t.Fatalf("non-deterministic colliding metadata keys on iter %d: got=%+v baseline=%+v", i, got, baseline)
		}
	}
}

func TestTrustedAdvisorStableKeysDeterministicAndClaimIndependent(t *testing.T) {
	t.Parallel()

	firstCheck, err := NewTrustedAdvisorCheckFact(sampleTrustedAdvisorCheckObservation(t))
	if err != nil {
		t.Fatal(err)
	}
	rescopedCheck := sampleTrustedAdvisorCheckObservation(t)
	rescopedCheck.Boundary.ScopeID = "other-scope"
	rescopedCheck.Boundary.GenerationID = "other-gen"
	rescopedCheck.Boundary.ObservedAt = testObservedAt().Add(time.Hour)
	rescopedCheck.SourceURI = "aws://123456789012/alt"
	rescopedCheckFact, err := NewTrustedAdvisorCheckFact(rescopedCheck)
	if err != nil {
		t.Fatal(err)
	}
	if firstCheck.StableKey != rescopedCheckFact.StableKey {
		t.Fatalf("check StableKey drifted: %q vs %q", firstCheck.StableKey, rescopedCheckFact.StableKey)
	}

	firstRes, err := NewTrustedAdvisorResourceFact(sampleTrustedAdvisorResourceObservation(t))
	if err != nil {
		t.Fatal(err)
	}
	rescopedRes := sampleTrustedAdvisorResourceObservation(t)
	rescopedRes.Boundary.ScopeID = "other-scope"
	rescopedRes.Boundary.GenerationID = "other-gen"
	rescopedRes.Boundary.ObservedAt = testObservedAt().Add(time.Hour)
	rescopedRes.SourceURI = "aws://123456789012/alt"
	rescopedResFact, err := NewTrustedAdvisorResourceFact(rescopedRes)
	if err != nil {
		t.Fatal(err)
	}
	if firstRes.StableKey != rescopedResFact.StableKey {
		t.Fatalf("resource StableKey drifted: %q vs %q", firstRes.StableKey, rescopedResFact.StableKey)
	}
	if firstCheck.StableKey == firstRes.StableKey {
		t.Fatal("check and resource StableKeys collided")
	}
}

func TestTrustedAdvisorFactsRejectHostileInput(t *testing.T) {
	t.Parallel()

	checkCases := map[string]func(*TrustedAdvisorCheckObservation){
		"blank provider":        func(o *TrustedAdvisorCheckObservation) { o.Provider = " " },
		"blank check id":        func(o *TrustedAdvisorCheckObservation) { o.CheckID = "" },
		"blank dedup key":       func(o *TrustedAdvisorCheckObservation) { o.DedupKey = "\t" },
		"blank name":            func(o *TrustedAdvisorCheckObservation) { o.Name = "" },
		"invalid status":        func(o *TrustedAdvisorCheckObservation) { o.Status = "error" },
		"invalid source":        func(o *TrustedAdvisorCheckObservation) { o.Source = "guardduty" },
		"negative error count":  func(o *TrustedAdvisorCheckObservation) { o.ErrorCount = -1 },
		"bad last_updated_at":   func(o *TrustedAdvisorCheckObservation) { o.LastUpdatedAt = "not-rfc3339" },
		"control char check id": func(o *TrustedAdvisorCheckObservation) { o.CheckID = "c1\ninjected" },
		"credential source URI": func(o *TrustedAdvisorCheckObservation) { o.SourceURI = "https://u:p@example.invalid/ta" },
	}
	for name, mutate := range checkCases {
		mutate := mutate
		t.Run("check/"+name, func(t *testing.T) {
			t.Parallel()
			obs := sampleTrustedAdvisorCheckObservation(t)
			mutate(&obs)
			if _, err := NewTrustedAdvisorCheckFact(obs); err == nil {
				t.Fatalf("NewTrustedAdvisorCheckFact(%s) succeeded, want error", name)
			}
		})
	}

	resCases := map[string]func(*TrustedAdvisorResourceObservation){
		"blank provider":       func(o *TrustedAdvisorResourceObservation) { o.Provider = "" },
		"blank check id":       func(o *TrustedAdvisorResourceObservation) { o.CheckID = "  " },
		"blank resource id":    func(o *TrustedAdvisorResourceObservation) { o.ResourceID = "" },
		"blank dedup key":      func(o *TrustedAdvisorResourceObservation) { o.DedupKey = "" },
		"invalid status":       func(o *TrustedAdvisorResourceObservation) { o.Status = "warning" },
		"invalid source":       func(o *TrustedAdvisorResourceObservation) { o.Source = "inspector2" },
		"bad last_updated_at":  func(o *TrustedAdvisorResourceObservation) { o.LastUpdatedAt = "2026/12/10" },
		"control char res id":  func(o *TrustedAdvisorResourceObservation) { o.ResourceID = "r1\x00bad" },
		"unfenced boundary":    func(o *TrustedAdvisorResourceObservation) { o.Boundary.ClaimToken = ""; o.Boundary.FencingToken = 0 },
		"credential sourceURI": func(o *TrustedAdvisorResourceObservation) { o.SourceURI = "https://u:p@example.invalid/ta" },
	}
	for name, mutate := range resCases {
		mutate := mutate
		t.Run("resource/"+name, func(t *testing.T) {
			t.Parallel()
			obs := sampleTrustedAdvisorResourceObservation(t)
			mutate(&obs)
			if _, err := NewTrustedAdvisorResourceFact(obs); err == nil {
				t.Fatalf("NewTrustedAdvisorResourceFact(%s) succeeded, want error", name)
			}
		})
	}

	if strings.TrimSpace(CloudKindTrustedAdvisorCheck) == "" || strings.TrimSpace(CloudKindTrustedAdvisorResource) == "" {
		t.Fatal("Trusted Advisor fact kind constants must be non-empty")
	}
}
