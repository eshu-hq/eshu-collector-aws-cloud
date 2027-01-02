// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"
)

// TestWave0ContractManifestParity locks reconciliation between manifest.yaml
// and Contract() so both declare the exact same emitted fact families.
//
// The core-owned AWS and canonical multi-cloud kinds below are the live
// emission contract. aws_tag_observation stays undeclared because it has no
// checked-in SDK schema, and local file-mode scaffold kinds are excluded from
// the manifest and Contract().
var wave0CoreKinds = []string{
	AWSKindResource,
	AWSKindRelationship,
	AWSKindDNSRecord,
	AWSKindImageReference,
	AWSKindSecurityGroupRule,
	AWSKindIAMPermission,
	AWSKindIAMPrincipal,
	AWSKindIAMTrustPolicy,
	AWSKindResourcePolicyPermission,
	AWSKindWarning,
	AWSKindServiceAttempt,
	AWSKindEC2InstancePosture,
	AWSKindS3BucketPosture,
	AWSKindRDSInstancePosture,
	AWSKindS3ExternalPrincipalGrant,
	CloudKindResource,
	CloudKindRelationship,
	CloudKindDNSRecord,
	CloudKindWarning,
	CloudKindSecurityFinding,
	CloudKindResourceVulnerabilityPosture,
	CloudKindTrustedAdvisorCheck,
	CloudKindTrustedAdvisorResource,
	AWSKindCloudTrailActivitySummary,
	AWSKindSSMHostApplication,
	AWSKindSSMHostPlatform,
}

func TestWave0ContractManifestParity(t *testing.T) {
	t.Parallel()

	contractVersions := make(map[string][]string, len(Contract().Facts))
	contractConfidence := make(map[string][]string, len(Contract().Facts))
	for _, decl := range Contract().Facts {
		if _, dup := contractVersions[decl.Kind]; dup {
			t.Fatalf("Contract() declares %q twice", decl.Kind)
		}
		contractVersions[decl.Kind] = decl.SchemaVersions
		confidence := make([]string, 0, len(decl.SourceConfidence))
		for _, c := range decl.SourceConfidence {
			confidence = append(confidence, string(c))
		}
		contractConfidence[decl.Kind] = confidence
	}

	manifest := loadManifest(t)
	manifestVersions := make(map[string][]string, len(manifest.Spec.EmittedFacts))
	manifestConfidence := make(map[string][]string, len(manifest.Spec.EmittedFacts))
	manifestSchemaRef := make(map[string]string, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		if _, dup := manifestVersions[family.Kind]; dup {
			t.Fatalf("manifest declares %q twice", family.Kind)
		}
		manifestVersions[family.Kind] = family.SchemaVersions
		manifestConfidence[family.Kind] = family.SourceConfidence
		manifestSchemaRef[family.Kind] = family.PayloadSchemaRef
	}

	for _, kind := range []string{FactKindSnapshot, FactKindRecord, FactKindWarning} {
		if _, present := contractVersions[kind]; present {
			t.Errorf("Contract() must not declare scaffold kind %q", kind)
		}
		if _, present := manifestVersions[kind]; present {
			t.Errorf("manifest must not declare scaffold kind %q", kind)
		}
	}

	for _, kind := range wave0CoreKinds {
		if got := manifestSchemaRef[kind]; got != kind {
			t.Errorf("manifest %q payloadSchemaRef = %q, want %q", kind, got, kind)
		}
	}

	for _, kind := range wave0CoreKinds {
		versions, ok := contractVersions[kind]
		if !ok {
			t.Errorf("Contract() does not declare %q", kind)
			continue
		}
		if len(versions) != 1 || versions[0] != "1.0.0" {
			t.Errorf("Contract() %q versions = %v, want [1.0.0]", kind, versions)
		}
		versions, ok = manifestVersions[kind]
		if !ok {
			t.Errorf("manifest does not declare %q", kind)
			continue
		}
		if len(versions) != 1 || versions[0] != "1.0.0" {
			t.Errorf("manifest %q versions = %v, want [1.0.0]", kind, versions)
		}
		if len(contractConfidence[kind]) != 1 || len(manifestConfidence[kind]) != 1 ||
			contractConfidence[kind][0] != manifestConfidence[kind][0] {
			t.Errorf("confidence mismatch for %q: contract=%v manifest=%v",
				kind, contractConfidence[kind], manifestConfidence[kind])
		}
	}
	if len(contractVersions) != len(wave0CoreKinds) {
		t.Errorf("Contract() declares %d kinds, want %d (no unlisted families)",
			len(contractVersions), len(wave0CoreKinds))
	}
	if len(manifestVersions) != len(wave0CoreKinds) {
		t.Errorf("manifest declares %d kinds, want %d (no unlisted families)",
			len(manifestVersions), len(wave0CoreKinds))
	}
}
