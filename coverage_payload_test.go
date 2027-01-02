// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestVulnerabilityPosturePayloadBytesMatchesFact pins the payload-size
// helper to the fact path: the reported size must equal the wire size of
// the payload the fact would carry, and a non-blank instance override must
// stamp exactly the overridden observation.
func TestVulnerabilityPosturePayloadBytesMatchesFact(t *testing.T) {
	t.Parallel()

	obs := sampleVulnerabilityPostureObservation(t)
	fact, err := NewVulnerabilityPostureFact(obs)
	if err != nil {
		t.Fatalf("NewVulnerabilityPostureFact() error = %v", err)
	}
	encoded, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatalf("json.Marshal(fact payload) error = %v", err)
	}

	got, err := VulnerabilityPosturePayloadBytes(obs, "")
	if err != nil {
		t.Fatalf("VulnerabilityPosturePayloadBytes() error = %v", err)
	}
	if got != len(encoded) {
		t.Fatalf("VulnerabilityPosturePayloadBytes() = %d, want fact wire size %d", got, len(encoded))
	}

	overridden := obs
	overridden.Boundary.CollectorInstanceID = "overridden-instance"
	overrideWant, err := VulnerabilityPosturePayloadBytes(overridden, "")
	if err != nil {
		t.Fatalf("VulnerabilityPosturePayloadBytes(overridden) error = %v", err)
	}
	overrideGot, err := VulnerabilityPosturePayloadBytes(obs, "overridden-instance")
	if err != nil {
		t.Fatalf("VulnerabilityPosturePayloadBytes(override) error = %v", err)
	}
	if overrideGot != overrideWant {
		t.Fatalf("override size = %d, want rewritten-observation size %d", overrideGot, overrideWant)
	}
	if overrideGot == got && overridden.Boundary.CollectorInstanceID == obs.Boundary.CollectorInstanceID {
		t.Fatal("override test is vacuous: instance ids match")
	}
}

// TestWarningPayloadBytesMatchesFact pins the warning size helper to the
// fact path and proves the marshal failure surfaces instead of a zero size.
func TestWarningPayloadBytesMatchesFact(t *testing.T) {
	t.Parallel()

	base := WarningObservation{
		Boundary:    Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ec2", ScopeID: "aws", GenerationID: "g1", CollectorInstanceID: "collector", ClaimToken: "token", ObservedAt: time.Now().UTC()},
		WarningKind: "permission_denied", ErrorClass: "permission_denied", Message: "denied",
		SourceURI:  "aws://123456789012/us-east-1",
		Attributes: map[string]any{"operation": "DescribeInstances", "resource": "region:us-east-1", "effect": "instances-unavailable"},
	}
	fact, err := NewWarningFact(base)
	if err != nil {
		t.Fatalf("NewWarningFact() error = %v", err)
	}
	encoded, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatalf("json.Marshal(fact payload) error = %v", err)
	}
	cloudFact, err := NewCloudWarningFact(base)
	if err != nil {
		t.Fatalf("NewCloudWarningFact() error = %v", err)
	}
	cloudEncoded, err := json.Marshal(cloudFact.Payload)
	if err != nil {
		t.Fatalf("json.Marshal(cloud warning payload) error = %v", err)
	}
	wantSize := max(len(encoded), len(cloudEncoded))
	got, err := WarningPayloadBytes(base, "")
	if err != nil {
		t.Fatalf("WarningPayloadBytes() error = %v", err)
	}
	if got != wantSize || got <= 0 {
		t.Fatalf("WarningPayloadBytes() = %d, want max(aws, cloud) wire size %d", got, wantSize)
	}

	overridden, err := WarningPayloadBytes(base, "other-instance")
	if err != nil {
		t.Fatalf("WarningPayloadBytes(override) error = %v", err)
	}
	rewritten := base
	rewritten.Boundary.CollectorInstanceID = "other-instance"
	rewrittenWant, err := WarningPayloadBytes(rewritten, "")
	if err != nil {
		t.Fatalf("WarningPayloadBytes(rewritten) error = %v", err)
	}
	if overridden != rewrittenWant {
		t.Fatalf("override size = %d, want rewritten-observation size %d", overridden, rewrittenWant)
	}

	unencodable := base
	unencodable.Attributes = map[string]any{"operation": func() {}, "resource": "r", "effect": "e"}
	if _, err := WarningPayloadBytes(unencodable, ""); err == nil {
		t.Fatal("WarningPayloadBytes(unencodable attributes) = nil, want marshal error")
	}
}

// TestNewWarningFactRejectsNonStringIdentity proves non-string identity
// attributes degrade to empty and then fail the required-field gate
// instead of emitting a fact with a silently dropped operation.
func TestNewWarningFactRejectsNonStringIdentity(t *testing.T) {
	t.Parallel()

	base := WarningObservation{
		Boundary:    Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ec2", ScopeID: "aws", GenerationID: "g1", CollectorInstanceID: "collector", ClaimToken: "token", ObservedAt: time.Now().UTC()},
		WarningKind: "permission_denied",
		SourceURI:   "aws://123456789012/us-east-1",
		Attributes:  map[string]any{"operation": 42, "resource": "region:us-east-1", "effect": "instances-unavailable"},
	}
	if _, err := NewWarningFact(base); err == nil {
		t.Fatal("NewWarningFact(numeric operation) = nil, want identity error")
	}
}

// TestNewWarningFactRejectsIncomplete proves the required-field and URI
// gates fail closed before any payload is built.
func TestNewWarningFactRejectsIncomplete(t *testing.T) {
	t.Parallel()

	base := WarningObservation{
		Boundary:    Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ec2", ScopeID: "aws", GenerationID: "g1", CollectorInstanceID: "collector", ClaimToken: "token", ObservedAt: time.Now().UTC()},
		WarningKind: "permission_denied",
		SourceURI:   "aws://123456789012/us-east-1",
		Attributes:  map[string]any{"operation": "DescribeInstances", "resource": "region:us-east-1", "effect": "instances-unavailable"},
	}
	if _, err := NewWarningFact(WarningObservation{}); err == nil {
		t.Fatal("NewWarningFact(empty) = nil, want boundary error")
	}
	missingEffect := base
	missingEffect.Attributes = map[string]any{"operation": "DescribeInstances", "resource": "region:us-east-1"}
	if _, err := NewWarningFact(missingEffect); err == nil {
		t.Fatal("NewWarningFact(missing effect) = nil, want identity error")
	}
	badURI := base
	badURI.SourceURI = "not a uri with spaces://"
	if _, err := NewWarningFact(badURI); err == nil {
		t.Fatal("NewWarningFact(bad source URI) = nil, want URI error")
	}
}

// TestSSMHostApplicationRowHashIsDeterministicAndSensitive proves the row
// hash is a pure function of the canonical row: stable across calls and
// moving with any row field.
func TestSSMHostApplicationRowHashIsDeterministicAndSensitive(t *testing.T) {
	t.Parallel()

	name, version := "kernel", "5.15.0"
	obs := SSMHostApplicationObservation{
		Partition: "aws", AccountID: "123456789012", Region: "us-east-1",
		InstanceID: "i-0123456789abcdef0", ResourceType: SSMHostEC2ResourceType,
		SourceType: "AWS:Application", CaptureTime: "2026-12-10T12:00:00Z",
		Name: &name, Version: &version,
	}
	first := SSMHostApplicationRowHash(obs)
	second := SSMHostApplicationRowHash(obs)
	if first == "" || first != second {
		t.Fatalf("row hash not deterministic: %q vs %q", first, second)
	}
	if len(first) != 64 {
		t.Fatalf("row hash = %q, want 64 hex characters", first)
	}
	renamed := obs
	other := "kernel-headers"
	renamed.Name = &other
	if SSMHostApplicationRowHash(renamed) == first {
		t.Fatal("row hash ignores the package name")
	}
}

// TestResourcePolicyPermissionSourceIDFormatsDeterministically pins the
// fallback record id: Sid-bearing and Sid-less observations hash to
// distinct stable ids.
func TestResourcePolicyPermissionSourceIDFormatsDeterministically(t *testing.T) {
	t.Parallel()

	withSID := resourcePolicyPermissionSourceID(
		"arn:aws:s3:::bucket", "aws_s3_bucket", "Stmt1", "Allow", []string{"s3:GetObject", "s3:ListBucket"})
	if withSID != "arn:aws:s3:::bucket#aws_s3_bucket#Stmt1#Allow#s3:GetObject,s3:ListBucket" {
		t.Fatalf("source id = %q, want joined parts", withSID)
	}
	withoutSID := resourcePolicyPermissionSourceID(
		"arn:aws:s3:::bucket", "aws_s3_bucket", "", "Allow", []string{"s3:GetObject"})
	if withoutSID == withSID {
		t.Fatal("Sid-less source id collides with the Sid-bearing id")
	}
	if again := resourcePolicyPermissionSourceID(
		"arn:aws:s3:::bucket", "aws_s3_bucket", "", "Allow", []string{"s3:GetObject"}); again != withoutSID {
		t.Fatal("source id is not deterministic")
	}
}

// TestSecurityGroupRuleTargetNormalization covers the direction, source
// precedence, internet-exposure, and all-ports branches the parity tests
// do not reach.
func TestSecurityGroupRuleTargetNormalization(t *testing.T) {
	t.Parallel()

	if securityGroupRuleDirection(true) != SecurityGroupRuleDirectionEgress {
		t.Fatal("egress direction mismatch")
	}
	if securityGroupRuleDirection(false) != SecurityGroupRuleDirectionIngress {
		t.Fatal("ingress direction mismatch")
	}

	precedence := []struct {
		obs       SecurityGroupRuleObservation
		wantKind  string
		wantValue string
	}{
		{SecurityGroupRuleObservation{CIDRIPv4: "10.0.0.0/8", CIDRIPv6: "::/0"}, SecurityGroupRuleSourceCIDRIPv4, "10.0.0.0/8"},
		{SecurityGroupRuleObservation{CIDRIPv6: "::/0", PrefixListID: "pl-1"}, SecurityGroupRuleSourceCIDRIPv6, "::/0"},
		{SecurityGroupRuleObservation{PrefixListID: "pl-1", ReferencedSG: "sg-2"}, SecurityGroupRuleSourcePrefixList, "pl-1"},
		{SecurityGroupRuleObservation{ReferencedSG: "sg-2"}, SecurityGroupRuleSourceSecurityGroup, "sg-2"},
		{SecurityGroupRuleObservation{}, SecurityGroupRuleSourceUnknown, ""},
	}
	for _, tc := range precedence {
		kind, value := normalizeSecurityGroupRuleSource(tc.obs)
		if kind != tc.wantKind || value != tc.wantValue {
			t.Errorf("normalize(%+v) = (%q, %q), want (%q, %q)", tc.obs, kind, value, tc.wantKind, tc.wantValue)
		}
	}

	if !isInternetSource(SecurityGroupRuleSourceCIDRIPv4, "0.0.0.0/0") {
		t.Error("0.0.0.0/0 is not flagged as internet exposure")
	}
	if !isInternetSource(SecurityGroupRuleSourceCIDRIPv6, "::/0") {
		t.Error("::/0 is not flagged as internet exposure")
	}
	if isInternetSource(SecurityGroupRuleSourceCIDRIPv4, "10.0.0.0/8") {
		t.Error("private CIDR flagged as internet exposure")
	}
	if isInternetSource(SecurityGroupRuleSourcePrefixList, "pl-1") {
		t.Error("prefix list flagged as internet exposure")
	}

	all, tcp80, udpRange := int32(-1), int32(80), int32(53)
	if !isAllPorts(securityGroupAllProtocols, nil, nil) {
		t.Error("all-protocols sentinel is not all ports")
	}
	if !isAllPorts("tcp", nil, nil) {
		t.Error("absent port range is not all ports")
	}
	if !isAllPorts("tcp", &all, &all) {
		t.Error("explicit -1/-1 range is not all ports")
	}
	if isAllPorts("tcp", &tcp80, &all) {
		t.Error("80/-1 range reported as all ports")
	}
	if isAllPorts("udp", &udpRange, &udpRange) {
		t.Error("53/53 range reported as all ports")
	}
}

// TestEffectivePageBoundSelectsExplicitOrDefault proves an explicit
// positive bound wins and anything else selects the documented default.
func TestEffectivePageBoundSelectsExplicitOrDefault(t *testing.T) {
	t.Parallel()

	if got := effectivePageBound(4096); got != 4096 {
		t.Fatalf("effectivePageBound(4096) = %d, want 4096", got)
	}
	for _, bound := range []int64{0, -1} {
		if got := effectivePageBound(bound); got != DefaultMaxPageBytes {
			t.Fatalf("effectivePageBound(%d) = %d, want default %d", bound, got, DefaultMaxPageBytes)
		}
	}
}

// TestAPICallRecorderEdgeCases covers the nil-recorder, boundary-mismatch,
// blank-operation, and snapshot-copy branches the happy-path test misses.
func TestAPICallRecorderEdgeCases(t *testing.T) {
	t.Parallel()

	boundary := Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ec2", CollectorInstanceID: "collector", GenerationID: "g1", FencingToken: 7}

	// A nil recorder attaches nothing: recording is a silent no-op.
	plain := ContextWithAPICallRecorder(context.Background(), nil)
	RecordAPICall(plain, APICallEvent{Boundary: boundary, Operation: "DescribeInstances", Result: "ok"})
	RecordAPICall(context.Background(), APICallEvent{Boundary: boundary, Operation: "DescribeInstances", Result: "ok"})

	// A nil receiver snapshots to zero instead of panicking.
	var nilRecorder *APICallStatsRecorder
	nilRecorder.RecordAPICall(context.Background(), APICallEvent{Boundary: boundary})
	if snap := nilRecorder.Snapshot(); snap.APICallCount != 0 || len(snap.OperationCounts) != 0 {
		t.Fatalf("nil Snapshot() = %+v, want zeros", snap)
	}

	recorder := NewAPICallStatsRecorder(boundary)
	ctx := ContextWithAPICallRecorder(context.Background(), recorder)
	foreign := boundary
	foreign.AccountID = "999988887777"
	RecordAPICall(ctx, APICallEvent{Boundary: foreign, Operation: "DescribeInstances", Result: "ok"})
	RecordAPICall(ctx, APICallEvent{Boundary: boundary, Operation: "  ", Result: ""})
	RecordAPICall(ctx, APICallEvent{Boundary: boundary, Operation: "DescribeInstances", Result: "ok", Throttled: true})

	snap := recorder.Snapshot()
	if snap.APICallCount != 2 || snap.ThrottleCount != 1 {
		t.Fatalf("Snapshot() = %+v, want 2 calls with 1 throttle", snap)
	}
	if snap.OperationCounts["unknown:unknown"] != 1 {
		t.Fatalf("blank operation/result not normalized: %+v", snap.OperationCounts)
	}
	if snap.OperationCounts["DescribeInstances:ok"] != 1 {
		t.Fatalf("foreign-boundary call leaked into counts: %+v", snap.OperationCounts)
	}
	snap.OperationCounts["DescribeInstances:ok"] = 99
	if again := recorder.Snapshot(); again.OperationCounts["DescribeInstances:ok"] != 1 {
		t.Fatal("Snapshot() aliases recorder state")
	}
}

// TestSnapshotContentDigestEmptyAndOrderInsensitive proves the digest is
// stable for an empty stream and order-insensitive for a populated one.
func TestSnapshotContentDigestEmptyAndOrderInsensitive(t *testing.T) {
	t.Parallel()

	if first, second := SnapshotContentDigest(nil), SnapshotContentDigest(nil); first == "" || first != second {
		t.Fatalf("empty digest not stable: %q vs %q", first, second)
	}
	obs := sampleVulnerabilityPostureObservation(t)
	fact, err := NewVulnerabilityPostureFact(obs)
	if err != nil {
		t.Fatalf("NewVulnerabilityPostureFact() error = %v", err)
	}
	warning := WarningObservation{
		Boundary:    Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ec2", ScopeID: "aws", GenerationID: "g1", CollectorInstanceID: "collector", ClaimToken: "token", ObservedAt: time.Now().UTC()},
		WarningKind: "permission_denied",
		SourceURI:   "aws://123456789012/us-east-1",
		Attributes:  map[string]any{"operation": "DescribeInstances", "resource": "region:us-east-1", "effect": "instances-unavailable"},
	}
	warningFact, err := NewWarningFact(warning)
	if err != nil {
		t.Fatalf("NewWarningFact() error = %v", err)
	}
	forward := SnapshotContentDigest([]sdk.Fact{fact, warningFact})
	reversed := SnapshotContentDigest([]sdk.Fact{warningFact, fact})
	if forward != reversed {
		t.Fatal("digest depends on fact order")
	}
	single := SnapshotContentDigest([]sdk.Fact{fact})
	if single == forward {
		t.Fatal("digest ignores stream membership")
	}
}

// TestPartitionFromARNFallsBackToStandard covers the non-ARN and
// truncated-ARN branches: anything unparseable is standard-partition.
func TestPartitionFromARNFallsBackToStandard(t *testing.T) {
	t.Parallel()

	if got := PartitionFromARN("arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/i-1"); got != "aws-us-gov" {
		t.Fatalf("PartitionFromARN(govcloud) = %q", got)
	}
	for _, input := range []string{"", "not-an-arn", "arn:", "arn:aws"} {
		if got := PartitionFromARN(input); got != PartitionAWS {
			t.Fatalf("PartitionFromARN(%q) = %q, want %q", input, got, PartitionAWS)
		}
	}
	if got := PartitionFromARN("arn: :ec2:us-east-1:123456789012:x"); got != PartitionAWS {
		t.Fatalf("PartitionFromARN(blank partition) = %q, want %q", got, PartitionAWS)
	}
}

// TestSpecialtyFactDefaultsRecordIDAndObservedAt proves the fact builder
// falls back to the stable key and the current time instead of emitting
// blanks.
func TestSpecialtyFactDefaultsRecordIDAndObservedAt(t *testing.T) {
	t.Parallel()

	boundary := Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ec2", ScopeID: "aws", GenerationID: "g1"}
	before := time.Now().UTC()
	fact, err := specialtyFact("aws_specialty_for_test", "stable-key-1", boundary, "aws://123456789012/us-east-1", "  ", map[string]any{"k": "v"})
	if err != nil {
		t.Fatalf("specialtyFact() error = %v", err)
	}
	if fact.SourceRef.RecordID != "stable-key-1" {
		t.Fatalf("RecordID = %q, want stable-key fallback", fact.SourceRef.RecordID)
	}
	if fact.ObservedAt.Before(before) || fact.ObservedAt.After(time.Now().UTC()) {
		t.Fatalf("ObservedAt = %v, want now", fact.ObservedAt)
	}
	if _, err := specialtyFact("aws_specialty_for_test", "k", boundary, "   ", "r", map[string]any{"k": "v"}); err == nil {
		t.Fatal("specialtyFact(blank source URI) = nil, want error")
	}
	if !strings.Contains(fact.Kind, "aws_specialty_for_test") {
		t.Fatalf("Kind = %q", fact.Kind)
	}
}
