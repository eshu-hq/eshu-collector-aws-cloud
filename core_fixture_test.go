// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
)

// harnessView returns the shipped manifest with the wire protocol the pinned
// conformance harness admits. The manifest declares collector-sdk/v1alpha3
// (paged-result output), but the pinned standalone SDK predates pagination
// and rejects a v1alpha3 manifest as manifest_invalid. The harness therefore
// runs against a v1alpha1 view of the same manifest while the v1alpha3
// envelope stays pinned field-for-field against the host intake in
// paging_test.go.
func harnessView(manifest conformance.Manifest) conformance.Manifest {
	manifest.Spec.Runtime.SDKProtocol = sdk.ProtocolVersionV1Alpha1
	return manifest
}

// coreFixtureRequest supplies synthetic authorization for local conformance.
// Production authorization comes only from the host's live grant snapshot.
// The reserved inventory tracks the Wave 0 emission contract (see
// wave0CoreKinds): every manifest-declared core kind needs coverage here or
// the conformance harness flags the manifest as claiming a host-owned kind.
func coreFixtureRequest(t *testing.T, manifest conformance.Manifest, fixtures []sdk.Result) conformance.Request {
	t.Helper()
	request := conformance.Request{
		Manifest: manifest, Fixtures: fixtures, Mode: conformance.ModeFixture,
		PayloadSchemas:    map[string]json.RawMessage{},
		ReservedFactKinds: append([]string(nil), wave0CoreKinds...),
		CoreFacts: &conformance.CoreFactContext{
			ComponentID: manifest.Metadata.ID, ComponentVersion: manifest.Metadata.Version,
		},
	}
	for _, kind := range wave0CoreKinds {
		schema, ok := fixturepack.SchemaFor(kind)
		if !ok {
			t.Fatalf("pinned fixture pack has no %s schema", kind)
		}
		request.PayloadSchemas[kind] = schema
		request.CoreFacts.Facts = append(request.CoreFacts.Facts, conformance.CoreFactAuthorization{
			Kind: kind, PayloadSchemaRef: kind,
			ReducerPhases: coreReducerPhasesForKind(kind),
			Emissions:     []conformance.CoreFactEmission{{CollectorKind: CollectorKind, SchemaVersions: []string{"1.0.0"}}},
		})
	}
	return request
}

func coreReducerPhasesForKind(kind string) []string {
	switch kind {
	case AWSKindDNSRecord, CloudKindDNSRecord:
		return []string{"dns_record_materialization"}
	case CloudKindResource, CloudKindRelationship, CloudKindWarning:
		return []string{"multi_cloud_runtime_drift"}
	case AWSKindIAMPrincipal, AWSKindIAMTrustPolicy:
		return []string{"secrets_iam_trust_chain"}
	case AWSKindEC2InstancePosture:
		return []string{"ec2_instance_node_materialization"}
	case AWSKindS3BucketPosture:
		return []string{"s3_internet_exposure_materialization"}
	case AWSKindRDSInstancePosture:
		return []string{"rds_posture_materialization"}
	case AWSKindS3ExternalPrincipalGrant:
		return []string{"s3_external_principal_grant_materialization"}
	case CloudKindSecurityFinding, CloudKindResourceVulnerabilityPosture,
		CloudKindTrustedAdvisorCheck, CloudKindTrustedAdvisorResource:
		return []string{"cloud_security_finding_materialization"}
	case AWSKindSSMHostApplication, AWSKindSSMHostPlatform:
		return []string{"ssm_host_inventory_materialization"}
	default:
		return []string{"aws_cloud_runtime_drift"}
	}
}
