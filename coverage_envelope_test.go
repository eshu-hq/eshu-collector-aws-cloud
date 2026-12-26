// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/paging"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// validRelationshipObservation returns an observation that passes every
// NewRelationshipFact gate.
func validRelationshipObservation() RelationshipObservation {
	return RelationshipObservation{
		Boundary:         Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ec2", ScopeID: "aws", GenerationID: "g1", CollectorInstanceID: "collector", ClaimToken: "token", ObservedAt: time.Now().UTC()},
		RelationshipType: "ec2_subnet_in_vpc",
		SourceResourceID: "subnet-123", SourceARN: "arn:aws:ec2:us-east-1:123456789012:subnet/subnet-123",
		TargetResourceID: "vpc-123", TargetARN: "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-123",
		TargetType:     "aws_ec2_vpc",
		SourceURI:      "aws://123456789012/us-east-1",
		Attributes:     map[string]any{"mtu": 9001},
		SourceRecordID: "subnet-123#vpc#vpc-123",
	}
}

// TestNewRelationshipFactFallsBackToARNs proves blank resource ids fall
// back to the populated ARNs, and that missing identity or URIs fail
// closed before any payload is built.
func TestNewRelationshipFactFallsBackToARNs(t *testing.T) {
	t.Parallel()

	blankTarget := validRelationshipObservation()
	blankTarget.TargetResourceID = ""
	fact, err := NewRelationshipFact(blankTarget)
	if err != nil {
		t.Fatalf("NewRelationshipFact(blank target id) error = %v", err)
	}
	if fact.Payload["target_resource_id"] != blankTarget.TargetARN {
		t.Fatalf("target_resource_id = %v, want ARN fallback", fact.Payload["target_resource_id"])
	}
	blankSource := validRelationshipObservation()
	blankSource.SourceResourceID = ""
	if _, err := NewRelationshipFact(blankSource); err != nil {
		t.Fatalf("NewRelationshipFact(blank source id) error = %v", err)
	}
	noIdentity := validRelationshipObservation()
	noIdentity.SourceResourceID, noIdentity.SourceARN = "", ""
	if _, err := NewRelationshipFact(noIdentity); err == nil {
		t.Fatal("NewRelationshipFact(no source identity) = nil, want error")
	}
	noURI := validRelationshipObservation()
	noURI.SourceURI = "   "
	if _, err := NewRelationshipFact(noURI); err == nil {
		t.Fatal("NewRelationshipFact(blank URI) = nil, want error")
	}
	badURI := validRelationshipObservation()
	badURI.SourceURI = "https://user:pass@example.com/x"
	if _, err := NewRelationshipFact(badURI); err == nil {
		t.Fatal("NewRelationshipFact(credentialed URI) = nil, want error")
	}
	unencodable := validRelationshipObservation()
	unencodable.Attributes = map[string]any{"fn": func() {}}
	if _, err := NewRelationshipFact(unencodable); err == nil {
		t.Fatal("NewRelationshipFact(unencodable attributes) = nil, want error")
	}
}

// TestNewImageReferenceFactDefaultsManifestAndTag proves the manifest
// digest defaults to the image digest, a distinct manifest digest joins
// the anchors, and a tag appends its own anchor; missing identity fails
// closed.
func TestNewImageReferenceFactDefaultsManifestAndTag(t *testing.T) {
	t.Parallel()

	base := ImageReferenceObservation{
		Boundary:       Boundary{AccountID: "123456789012", Region: "us-east-1", ServiceKind: "ecr", ScopeID: "aws", GenerationID: "g1", CollectorInstanceID: "collector", ClaimToken: "token", ObservedAt: time.Now().UTC()},
		RepositoryName: "app/backend", ImageDigest: "sha256:abc",
		SourceURI: "aws://123456789012/us-east-1",
	}
	fact, err := NewImageReferenceFact(base)
	if err != nil {
		t.Fatalf("NewImageReferenceFact() error = %v", err)
	}
	if fact.Payload["manifest_digest"] != "sha256:abc" {
		t.Fatalf("manifest_digest = %v, want image digest default", fact.Payload["manifest_digest"])
	}
	tagged := base
	tagged.Tag = "v1.2.3"
	tagged.ManifestDigest = "sha256:manifest"
	taggedFact, err := NewImageReferenceFact(tagged)
	if err != nil {
		t.Fatalf("NewImageReferenceFact(tagged) error = %v", err)
	}
	if taggedFact.Payload["manifest_digest"] != "sha256:manifest" {
		t.Fatalf("manifest_digest = %v, want explicit manifest", taggedFact.Payload["manifest_digest"])
	}
	if taggedFact.StableKey == fact.StableKey {
		t.Fatal("tagged fact collides with the untagged stable key")
	}
	nameless := base
	nameless.RepositoryName = ""
	if _, err := NewImageReferenceFact(nameless); err == nil {
		t.Fatal("NewImageReferenceFact(nameless) = nil, want error")
	}
}

// TestNormalizeIAMEffectAndContains proves effect normalization is
// case-insensitive with a blank fallback, and membership is exact.
func TestNormalizeIAMEffectAndContains(t *testing.T) {
	t.Parallel()

	if got := normalizeIAMEffect("ALLOW"); got != "Allow" {
		t.Fatalf("normalizeIAMEffect(ALLOW) = %q", got)
	}
	if got := normalizeIAMEffect(" deny "); got != "Deny" {
		t.Fatalf("normalizeIAMEffect(deny) = %q", got)
	}
	if got := normalizeIAMEffect("whatever"); got != "" {
		t.Fatalf("normalizeIAMEffect(unknown) = %q, want empty", got)
	}
	if !iamContainsValue([]string{"a", "b"}, "b") {
		t.Fatal("iamContainsValue misses a present value")
	}
	if iamContainsValue([]string{"a"}, "b") || iamContainsValue(nil, "b") {
		t.Fatal("iamContainsValue reports an absent value")
	}
}

// TestAttemptOutcomeRankOrdersSeverity proves failed outranks degraded,
// degraded outranks succeeded, and unknown ranks zero; the fact reader
// returns the recorded outcome and blank for an undecodable fact.
func TestAttemptOutcomeRankOrdersSeverity(t *testing.T) {
	t.Parallel()

	failed := attemptOutcomeRank(awsv1.AttemptOutcomeFailed)
	degraded := attemptOutcomeRank(awsv1.AttemptOutcomeDegraded)
	succeeded := attemptOutcomeRank(awsv1.AttemptOutcomeSucceeded)
	unknown := attemptOutcomeRank("bogus")
	if failed <= degraded || degraded <= succeeded || succeeded <= unknown {
		t.Fatalf("attempt ranks do not order failed > degraded > succeeded > unknown: %d %d %d %d",
			failed, degraded, succeeded, unknown)
	}
	if got := attemptOutcomeRank("bogus"); got != 0 {
		t.Fatalf("attemptOutcomeRank(unknown) = %d, want 0", got)
	}
	fact, err := NewServiceAttemptFact(serviceAttemptObservation())
	if err != nil {
		t.Fatalf("NewServiceAttemptFact() error = %v", err)
	}
	if got := serviceAttemptFactOutcome(fact); got != awsv1.AttemptOutcomeSucceeded {
		t.Fatalf("serviceAttemptFactOutcome() = %q", got)
	}
	if got := serviceAttemptFactOutcome(sdk.Fact{}); got != "" {
		t.Fatalf("serviceAttemptFactOutcome(empty) = %q, want blank", got)
	}
}

// TestS3GrantURIBuildsBucketScheme proves the grant URI is the bare
// s3:// bucket form and blank for a blank bucket.
func TestS3GrantURIBuildsBucketScheme(t *testing.T) {
	t.Parallel()

	if got := s3GrantURI("  lakehouse  "); got != "s3://lakehouse" {
		t.Fatalf("s3GrantURI() = %q", got)
	}
	if got := s3GrantURI("   "); got != "" {
		t.Fatalf("s3GrantURI(blank) = %q, want empty", got)
	}
}

// TestSecurityGroupRuleAnchorsCoversTargets proves the anchor set always
// carries the group, adds the rule id when present, and adds the
// referenced group only for group-targeted rules.
func TestSecurityGroupRuleAnchorsCoversTargets(t *testing.T) {
	t.Parallel()

	bare := securityGroupRuleAnchors("r-1", "sg-1", SecurityGroupRuleSourceCIDRIPv4, "10.0.0.0/8")
	if len(bare) == 0 || bare[0] != "sg-1" {
		t.Fatalf("anchors = %v, want group first", bare)
	}
	groupTarget := securityGroupRuleAnchors("r-1", "sg-1", SecurityGroupRuleSourceSecurityGroup, "sg-2")
	found := false
	for _, anchor := range groupTarget {
		if anchor == "sg-2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("anchors = %v, want the referenced group", groupTarget)
	}
	cidrTarget := securityGroupRuleAnchors("r-1", "sg-1", SecurityGroupRuleSourceCIDRIPv4, "sg-2")
	for _, anchor := range cidrTarget {
		if anchor == "sg-2" {
			t.Fatalf("anchors = %v, CIDR value must not join as a group anchor", cidrTarget)
		}
	}
}

// TestSpecialtyStableKeyRejectsUnencodable proves an unmarshalable
// identity fails closed instead of yielding a zero key.
func TestSpecialtyStableKeyRejectsUnencodable(t *testing.T) {
	t.Parallel()

	key, err := specialtyStableKey("kind", map[string]any{"a": "b"})
	if err != nil || key == "" {
		t.Fatalf("specialtyStableKey() = (%q, %v), want key", key, err)
	}
	if _, err := specialtyStableKey("kind", map[string]any{"fn": func() {}}); err == nil {
		t.Fatal("specialtyStableKey(unencodable) = nil, want error")
	}
}

// TestDecodeSnapshotCursorRejectsGarbage proves resume tokens fail
// closed on transport garbage and on a well-formed token carrying a
// corrupt walk extension.
func TestDecodeSnapshotCursorRejectsGarbage(t *testing.T) {
	t.Parallel()

	if _, _, err := decodeSnapshotCursor("!!!not-a-cursor!!!"); err == nil {
		t.Fatal("decodeSnapshotCursor(garbage) = nil, want error")
	}
	encoded, err := encodeSnapshotCursor(paging.Cursor{
		Version: paging.CursorVersion, NextPage: 1, TotalFacts: 2,
		GenerationID: "generation-1", Digest: "digest",
	}, snapshotCursorExt{Snapshot: "snap", PageBound: 1024, InstanceID: "inst"})
	if err != nil {
		t.Fatalf("encodeSnapshotCursor() error = %v", err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("base64 decode error = %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("cursor JSON error = %v", err)
	}
	wire["ext"] = "not-an-object"
	corrupt, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("cursor re-encode error = %v", err)
	}
	if _, _, err := decodeSnapshotCursor(base64.RawURLEncoding.EncodeToString(corrupt)); err == nil {
		t.Fatal("decodeSnapshotCursor(corrupt ext) = nil, want error")
	}
}

// TestSanitizeMetadataScalarStripsControlsAndTruncates proves control
// runes never reach the metadata payload and over-long values truncate
// to the documented rune budget instead of overflowing the fact.
func TestSanitizeMetadataScalarStripsControlsAndTruncates(t *testing.T) {
	t.Parallel()

	if got := sanitizeMetadataScalar("  "); got != "" {
		t.Fatalf("sanitizeMetadataScalar(blank) = %q, want empty", got)
	}
	if got := sanitizeMetadataScalar("a\x00b\x7fc"); got != "abc" {
		t.Fatalf("sanitizeMetadataScalar(controls) = %q, want controls stripped", got)
	}
	long := strings.Repeat("x", maxTrustedAdvisorMetadataValueRunes+10)
	if got := sanitizeMetadataScalar(long); len([]rune(got)) != maxTrustedAdvisorMetadataValueRunes {
		t.Fatalf("sanitizeMetadataScalar(long) runs = %d, want %d", len([]rune(got)), maxTrustedAdvisorMetadataValueRunes)
	}
}

// TestCanonicalTrustedAdvisorMetadataKeyCollapsesSeparators proves key
// normalization lowercases, collapses separator runs, and never emits a
// leading or trailing underscore.
func TestCanonicalTrustedAdvisorMetadataKeyCollapsesSeparators(t *testing.T) {
	t.Parallel()

	if got := canonicalTrustedAdvisorMetadataKey("  "); got != "" {
		t.Fatalf("canonical key(blank) = %q, want empty", got)
	}
	if got := canonicalTrustedAdvisorMetadataKey(" - Estimated Monthly Savings -- USD_ "); got != "estimated_monthly_savings_usd" {
		t.Fatalf("canonical key = %q", got)
	}
}

// TestCloneHelpersPreserveEmpty proves the nil/empty clone contracts: nil
// summaries stay nil (no phantom structs) and a nil event stream encodes
// as an empty list rather than null.
func TestCloneHelpersPreserveEmpty(t *testing.T) {
	t.Parallel()

	if cloneActionSummary(nil) != nil {
		t.Fatal("cloneActionSummary(nil) != nil")
	}
	if cloneActorSummary(nil) != nil {
		t.Fatal("cloneActorSummary(nil) != nil")
	}
	if cloneAffectedResources(nil) != nil {
		t.Fatal("cloneAffectedResources(nil) != nil")
	}
	if events := cloneCloudTrailEvents(nil); events == nil || len(events) != 0 {
		t.Fatalf("cloneCloudTrailEvents(nil) = %#v, want empty non-nil list", events)
	}
}

// TestSanitizeScanStatusMessageRedactsAndTruncates proves ARNs never reach
// the status message and over-long messages truncate with an ellipsis
// instead of dropping the tail silently.
func TestSanitizeScanStatusMessageRedactsAndTruncates(t *testing.T) {
	t.Parallel()

	if got := SanitizeScanStatusMessage("   "); got != "" {
		t.Fatalf("SanitizeScanStatusMessage(blank) = %q, want empty", got)
	}
	redacted := SanitizeScanStatusMessage("denied arn:aws:iam::123456789012:role/x")
	if strings.Contains(redacted, "123456789012") || !strings.Contains(redacted, "[redacted-aws-arn]") {
		t.Fatalf("message = %q, want the ARN redacted", redacted)
	}
	long := strings.Repeat("y", MaxScanStatusMessageLength+50)
	truncated := SanitizeScanStatusMessage(long)
	if len(truncated) != MaxScanStatusMessageLength || !strings.HasSuffix(truncated, "...") {
		t.Fatalf("truncated message len = %d, want %d with ellipsis", len(truncated), MaxScanStatusMessageLength)
	}
}

// TestCheckSourceURIRejectsCredentials proves credential-bearing and
// malformed URIs fail closed while the collector aws:// form passes.
func TestCheckSourceURIRejectsCredentials(t *testing.T) {
	t.Parallel()

	if err := checkSourceURI("aws://123456789012/us-east-1"); err != nil {
		t.Fatalf("checkSourceURI(aws) error = %v", err)
	}
	for _, uri := range []string{
		"https://user:pass@example.com/x",
		"mailto:foo@bar",
		"aws://123456789012/us-east-1?password=hunter2",
		"http://exa\nmple.com",
	} {
		if err := checkSourceURI(uri); err == nil {
			t.Errorf("checkSourceURI(%q) = nil, want error", uri)
		}
	}
}
