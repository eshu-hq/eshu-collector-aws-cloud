// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func testCanonicalBoundary() Boundary {
	return Boundary{
		AccountID:           "123456789012",
		Region:              "us-east-1",
		ServiceKind:         "ec2",
		ScopeID:             "component:aws-cloud-primary",
		GenerationID:        "generation-1",
		CollectorInstanceID: "aws-cloud-primary",
		ClaimToken:          "fence-1",
		ObservedAt:          time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC),
	}
}

func TestNewCloudResourceFactDecodesCanonicalPayload(t *testing.T) {
	t.Parallel()

	obs := ResourceObservation{
		Boundary:           testCanonicalBoundary(),
		ARN:                "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-123",
		ResourceID:         "vpc-123",
		ResourceType:       awsv1.ResourceTypeEC2VPC,
		Name:               "prod-vpc",
		State:              "available",
		Tags:               map[string]string{"env": "prod"},
		Attributes:         map[string]any{"cidr_block": "10.0.0.0/16"},
		CorrelationAnchors: []string{"prod-vpc"},
		SourceURI:          "aws://123456789012/us-east-1",
		SourceRecordID:     "source-row-vpc",
	}

	legacy, err := NewResourceFact(obs)
	if err != nil {
		t.Fatalf("NewResourceFact() error = %v", err)
	}
	canonical, err := NewCloudResourceFact(obs)
	if err != nil {
		t.Fatalf("NewCloudResourceFact() error = %v", err)
	}
	again, err := NewCloudResourceFact(obs)
	if err != nil {
		t.Fatalf("NewCloudResourceFact(again) error = %v", err)
	}
	if canonical.Kind != CloudKindResource {
		t.Fatalf("Kind = %q, want %q", canonical.Kind, CloudKindResource)
	}
	if canonical.StableKey != again.StableKey {
		t.Fatalf("StableKey not deterministic: %q vs %q", canonical.StableKey, again.StableKey)
	}
	if !strings.HasPrefix(canonical.StableKey, CloudKindResource+":") {
		t.Fatalf("StableKey = %q, want prefix %q", canonical.StableKey, CloudKindResource+":")
	}
	if canonical.StableKey == legacy.StableKey {
		t.Fatalf("canonical StableKey collides with legacy key %q", legacy.StableKey)
	}

	decoded, err := factschema.DecodeCloudResource(factschema.Envelope{
		FactKind:      canonical.Kind,
		SchemaVersion: canonical.SchemaVersion,
		Payload:       canonical.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudResource() error = %v", err)
	}
	if decoded.Provider != "aws" || decoded.AccountID != "123456789012" ||
		decoded.ResourceID != "vpc-123" || decoded.ResourceType != awsv1.ResourceTypeEC2VPC {
		t.Fatalf("decoded identity = %+v", decoded)
	}
	if decoded.Region == nil || *decoded.Region != "us-east-1" {
		t.Fatalf("Region = %v, want us-east-1", decoded.Region)
	}
	if decoded.ARN == nil || *decoded.ARN != obs.ARN {
		t.Fatalf("ARN = %v, want %q", decoded.ARN, obs.ARN)
	}
	if decoded.NormalizedResourceID == nil || *decoded.NormalizedResourceID != obs.ARN {
		t.Fatalf("NormalizedResourceID = %v, want %q", decoded.NormalizedResourceID, obs.ARN)
	}
	if decoded.Name == nil || *decoded.Name != "prod-vpc" || decoded.State == nil || *decoded.State != "available" {
		t.Fatalf("Name/State = %v/%v", decoded.Name, decoded.State)
	}
	if decoded.ServiceKind == nil || *decoded.ServiceKind != "ec2" {
		t.Fatalf("ServiceKind = %v, want ec2", decoded.ServiceKind)
	}
	if decoded.Tags["env"] != "prod" {
		t.Fatalf("Tags = %+v, want env=prod", decoded.Tags)
	}
	if decoded.CollectorInstanceID == nil || *decoded.CollectorInstanceID != "aws-cloud-primary" {
		t.Fatalf("CollectorInstanceID = %v, want aws-cloud-primary", decoded.CollectorInstanceID)
	}
	nested, ok := decoded.Attributes["attributes"].(map[string]any)
	if !ok || nested["cidr_block"] != "10.0.0.0/16" {
		t.Fatalf("Attributes = %#v, want cidr_block", decoded.Attributes)
	}
}

func TestNewCloudRelationshipFactDecodesCanonicalPayload(t *testing.T) {
	t.Parallel()

	obs := RelationshipObservation{
		Boundary:         testCanonicalBoundary(),
		RelationshipType: "ec2_subnet_in_vpc",
		SourceResourceID: "subnet-123",
		SourceARN:        "arn:aws:ec2:us-east-1:123456789012:subnet/subnet-123",
		TargetResourceID: "vpc-123",
		TargetARN:        "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-123",
		TargetType:       awsv1.ResourceTypeEC2VPC,
		Attributes:       map[string]any{"availability_zone": "us-east-1a"},
		SourceURI:        "aws://123456789012/us-east-1",
	}

	legacy, err := NewRelationshipFact(obs)
	if err != nil {
		t.Fatalf("NewRelationshipFact() error = %v", err)
	}
	canonical, err := NewCloudRelationshipFact(obs)
	if err != nil {
		t.Fatalf("NewCloudRelationshipFact() error = %v", err)
	}
	if canonical.Kind != CloudKindRelationship || canonical.StableKey == legacy.StableKey ||
		!strings.HasPrefix(canonical.StableKey, CloudKindRelationship+":") {
		t.Fatalf("unexpected canonical relationship fact metadata: kind=%q key=%q", canonical.Kind, canonical.StableKey)
	}

	decoded, err := factschema.DecodeCloudRelationship(factschema.Envelope{
		FactKind:      canonical.Kind,
		SchemaVersion: canonical.SchemaVersion,
		Payload:       canonical.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudRelationship() error = %v", err)
	}
	if decoded.Provider != "aws" || decoded.RelationshipType != "ec2_subnet_in_vpc" ||
		decoded.SourceResourceID != "subnet-123" || decoded.TargetResourceID != "vpc-123" {
		t.Fatalf("decoded relationship = %+v", decoded)
	}
	if decoded.SourceNormalizedResourceID == nil || *decoded.SourceNormalizedResourceID != obs.SourceARN {
		t.Fatalf("SourceNormalizedResourceID = %v, want %q", decoded.SourceNormalizedResourceID, obs.SourceARN)
	}
	if decoded.TargetNormalizedResourceID == nil || *decoded.TargetNormalizedResourceID != obs.TargetARN {
		t.Fatalf("TargetNormalizedResourceID = %v, want %q", decoded.TargetNormalizedResourceID, obs.TargetARN)
	}
	if decoded.TargetResourceType == nil || *decoded.TargetResourceType != awsv1.ResourceTypeEC2VPC {
		t.Fatalf("TargetResourceType = %v, want %q", decoded.TargetResourceType, awsv1.ResourceTypeEC2VPC)
	}
	nested, ok := decoded.Attributes["attributes"].(map[string]any)
	if !ok || nested["availability_zone"] != "us-east-1a" {
		t.Fatalf("Attributes = %#v, want availability_zone", decoded.Attributes)
	}
}

func TestNewCloudDNSRecordFactDecodesCanonicalPayload(t *testing.T) {
	t.Parallel()

	ttl := int64(300)
	weight := int64(50)
	boundary := testCanonicalBoundary()
	boundary.ServiceKind = "route53"
	obs := DNSRecordObservation{
		Boundary:          boundary,
		HostedZoneID:      "/hostedzone/Z123",
		HostedZoneName:    "example.com.",
		HostedZonePrivate: false,
		RecordName:        "API.Example.com.",
		RecordType:        "a",
		SetIdentifier:     "primary",
		TTL:               &ttl,
		Values:            []string{"203.0.113.10", "203.0.113.11"},
		AliasTarget: &DNSAliasTarget{
			DNSName:              "alb.example.com.",
			HostedZoneID:         "Z35SXDOTRQ7X7K",
			EvaluateTargetHealth: true,
		},
		RoutingPolicy: DNSRoutingPolicy{
			Weight: &weight,
			Region: "us-east-1",
		},
		SourceURI: "aws://123456789012/us-east-1",
	}

	legacy, err := NewDNSRecordFact(obs)
	if err != nil {
		t.Fatalf("NewDNSRecordFact() error = %v", err)
	}
	canonical, err := NewCloudDNSRecordFact(obs)
	if err != nil {
		t.Fatalf("NewCloudDNSRecordFact() error = %v", err)
	}
	if canonical.Kind != CloudKindDNSRecord || canonical.StableKey == legacy.StableKey ||
		!strings.HasPrefix(canonical.StableKey, CloudKindDNSRecord+":") {
		t.Fatalf("unexpected canonical dns fact metadata: kind=%q key=%q", canonical.Kind, canonical.StableKey)
	}

	decoded, err := factschema.DecodeCloudDNSRecord(factschema.Envelope{
		FactKind:      canonical.Kind,
		SchemaVersion: canonical.SchemaVersion,
		Payload:       canonical.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudDNSRecord() error = %v", err)
	}
	if decoded.Provider != "aws" || decoded.ZoneID != "/hostedzone/Z123" || decoded.RecordType != "A" {
		t.Fatalf("decoded dns identity = %+v", decoded)
	}
	if decoded.RecordName == nil || *decoded.RecordName != "API.Example.com." ||
		decoded.NormalizedRecordName == nil || *decoded.NormalizedRecordName != "api.example.com" {
		t.Fatalf("RecordName/NormalizedRecordName = %v/%v", decoded.RecordName, decoded.NormalizedRecordName)
	}
	if decoded.TargetCount == nil || *decoded.TargetCount != 2 || len(decoded.Targets) != 2 {
		t.Fatalf("Targets = %v count = %v, want 2", decoded.Targets, decoded.TargetCount)
	}
	if decoded.TTLSeconds == nil || *decoded.TTLSeconds != 300 {
		t.Fatalf("TTLSeconds = %v, want 300", decoded.TTLSeconds)
	}
	if decoded.SetIdentifier == nil || *decoded.SetIdentifier != "primary" {
		t.Fatalf("SetIdentifier = %v, want primary", decoded.SetIdentifier)
	}
	if decoded.HasAliasTarget == nil || !*decoded.HasAliasTarget || decoded.AliasTarget["normalized_dns_name"] != "alb.example.com" {
		t.Fatalf("AliasTarget = %#v", decoded.AliasTarget)
	}
	if decoded.RoutingPolicy["region"] != "us-east-1" {
		t.Fatalf("RoutingPolicy = %#v", decoded.RoutingPolicy)
	}
}

func TestNewCloudWarningFactDecodesCanonicalPayloadAndDefaultsOutcome(t *testing.T) {
	t.Parallel()

	base := WarningObservation{
		Boundary:    testCanonicalBoundary(),
		WarningKind: "permission_denied",
		ErrorClass:  "permission_denied",
		Message:     "optional read denied",
		SourceURI:   "aws://123456789012/us-east-1",
		Attributes: map[string]any{
			"operation": "DescribeSecurityGroupRules",
			"resource":  "region:us-east-1",
			"effect":    "security-group-rules-unavailable",
		},
	}

	legacy, err := NewWarningFact(base)
	if err != nil {
		t.Fatalf("NewWarningFact() error = %v", err)
	}
	canonical, err := NewCloudWarningFact(base)
	if err != nil {
		t.Fatalf("NewCloudWarningFact() error = %v", err)
	}
	if canonical.Kind != CloudKindWarning || canonical.StableKey == legacy.StableKey ||
		!strings.HasPrefix(canonical.StableKey, CloudKindWarning+":") {
		t.Fatalf("unexpected canonical warning fact metadata: kind=%q key=%q", canonical.Kind, canonical.StableKey)
	}

	decoded, err := factschema.DecodeCloudWarning(factschema.Envelope{
		FactKind:      canonical.Kind,
		SchemaVersion: canonical.SchemaVersion,
		Payload:       canonical.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudWarning() error = %v", err)
	}
	if decoded.Provider != "aws" || decoded.WarningKind != "permission_denied" || decoded.Outcome != "partial" {
		t.Fatalf("decoded warning = %+v, want provider=aws warning_kind=permission_denied outcome=partial", decoded)
	}
	if decoded.Endpoint == nil || *decoded.Endpoint != "DescribeSecurityGroupRules" {
		t.Fatalf("Endpoint = %v, want DescribeSecurityGroupRules", decoded.Endpoint)
	}
	if decoded.ErrorClass == nil || *decoded.ErrorClass != "permission_denied" {
		t.Fatalf("ErrorClass = %v, want permission_denied", decoded.ErrorClass)
	}

	explicit := base
	explicit.Attributes = map[string]any{
		"operation": "DescribeSecurityGroupRules",
		"resource":  "region:us-east-1",
		"effect":    "security-group-rules-unavailable",
		"outcome":   "unavailable",
	}
	explicitFact, err := NewCloudWarningFact(explicit)
	if err != nil {
		t.Fatalf("NewCloudWarningFact(explicit outcome) error = %v", err)
	}
	decodedExplicit, err := factschema.DecodeCloudWarning(factschema.Envelope{
		FactKind:      explicitFact.Kind,
		SchemaVersion: explicitFact.SchemaVersion,
		Payload:       explicitFact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudWarning(explicit) error = %v", err)
	}
	if decodedExplicit.Outcome != "unavailable" {
		t.Fatalf("Outcome = %q, want unavailable", decodedExplicit.Outcome)
	}
}

func TestCloudCanonicalBuildersRejectInvalidInputs(t *testing.T) {
	t.Parallel()

	boundary := testCanonicalBoundary()
	if _, err := NewCloudResourceFact(ResourceObservation{Boundary: boundary, ResourceType: "aws_s3_bucket", SourceURI: "aws://123456789012"}); err == nil {
		t.Fatal("NewCloudResourceFact accepted missing resource_id and arn")
	}
	if _, err := NewCloudResourceFact(ResourceObservation{Boundary: boundary, ResourceID: "b1", SourceURI: "aws://123456789012"}); err == nil {
		t.Fatal("NewCloudResourceFact accepted missing resource_type")
	}
	if _, err := NewCloudResourceFact(ResourceObservation{
		Boundary: boundary, ResourceID: "b1", ResourceType: "aws_s3_bucket",
		SourceURI: "aws://123456789012", Attributes: map[string]any{"password": "nope"},
	}); err == nil {
		t.Fatal("NewCloudResourceFact accepted sensitive attribute key")
	}
	if _, err := NewCloudRelationshipFact(RelationshipObservation{Boundary: boundary, SourceResourceID: "a", TargetResourceID: "b", SourceURI: "aws://123456789012"}); err == nil {
		t.Fatal("NewCloudRelationshipFact accepted missing relationship_type")
	}
	if _, err := NewCloudDNSRecordFact(DNSRecordObservation{Boundary: boundary, RecordName: "a.example.com", RecordType: "A", SourceURI: "aws://123456789012"}); err == nil {
		t.Fatal("NewCloudDNSRecordFact accepted missing hosted_zone_id")
	}
	if _, err := NewCloudWarningFact(WarningObservation{Boundary: boundary, WarningKind: "denied", SourceURI: "aws://123456789012"}); err == nil {
		t.Fatal("NewCloudWarningFact accepted missing operation/resource/effect")
	}

	// Verify dual emission via AppendLive* decodes cleanly and passes Contract().
	claim := testClaim()
	base := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultPartial,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: boundary.ObservedAt},
		Statuses:        []sdk.Status{{Class: sdk.StatusWarning, Partial: true}},
	}
	res, err := AppendLiveResources(base, []ResourceObservation{{
		Boundary:     Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ec2"},
		ResourceID:   "vpc-1",
		ResourceType: awsv1.ResourceTypeEC2VPC,
	}}, "aws://123456789012", ResourceUse{})
	if err != nil {
		t.Fatalf("AppendLiveResources() error = %v", err)
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult(dual resource) error = %v", err)
	}
}
