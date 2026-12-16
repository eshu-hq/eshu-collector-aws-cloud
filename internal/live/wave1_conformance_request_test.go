// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
	"gopkg.in/yaml.v3"
)

// wave1CoreKinds is the Wave 0 emission contract the conformance harness
// authorizes against: the same core-owned kinds the root coreFixtureRequest
// reserves (contract_manifest_test.go wave0CoreKinds, rebuilt here from the
// exported kind constants because test files cannot be imported).
var wave1CoreKinds = []string{
	collector.AWSKindResource,
	collector.AWSKindRelationship,
	collector.AWSKindDNSRecord,
	collector.AWSKindImageReference,
	collector.AWSKindSecurityGroupRule,
	collector.AWSKindIAMPermission,
	collector.AWSKindResourcePolicyPermission,
	collector.AWSKindWarning,
	collector.AWSKindServiceAttempt,
	collector.AWSKindEC2InstancePosture,
	collector.AWSKindS3BucketPosture,
	collector.AWSKindRDSInstancePosture,
	collector.AWSKindS3ExternalPrincipalGrant,
	collector.CloudKindSecurityFinding,
	collector.CloudKindResourceVulnerabilityPosture,
	collector.CloudKindTrustedAdvisorCheck,
	collector.CloudKindTrustedAdvisorResource,
	collector.AWSKindCloudTrailActivitySummary,
	collector.AWSKindSSMHostApplication,
	collector.AWSKindSSMHostPlatform,
}

// liveVendoredSchemaDigests pins the vendored aws_ssm_host v1 payload schemas
// (testdata/schema, copied from eshu-hq/eshu sdk/go/factschema/schema at
// commit 2bf7083bf1). The pinned fixture pack ships neither, so live-package
// conformance validates those payloads against the vendored copies. The root
// ssm_host_schema_test.go carries the same pins and the reconcile tripwire.
var liveVendoredSchemaDigests = map[string]string{
	collector.AWSKindSSMHostApplication: "4a5022e217d0478c1b306d26ede7430663b7a1699a9c02e3521ff6aaaa5975be",
	collector.AWSKindSSMHostPlatform:    "a81891952f7ffd5040db002886c23bc9ce1646cbf5e9a21dbcf954d17586f697",
}

// liveCoreKindSchema resolves one core-owned kind's v1 payload schema: the
// pinned fixture pack when it ships one, else the digest-pinned vendored
// aws_ssm_host copy. The second result is the trusted payloadSchemaRef, which
// stays empty for a vendored schema because the manifest declares none.
func liveCoreKindSchema(t *testing.T, kind string) (json.RawMessage, string) {
	t.Helper()
	if schema, ok := fixturepack.SchemaFor(kind); ok {
		return schema, kind
	}
	want, vendored := liveVendoredSchemaDigests[kind]
	if !vendored {
		t.Fatalf("pinned fixture pack has no %s schema", kind)
	}
	raw, err := os.ReadFile("../../testdata/schema/" + kind + ".v1.schema.json")
	if err != nil {
		t.Fatalf("read vendored %s schema: %v", kind, err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("vendored %s schema digest = %s, want %s", kind, got, want)
	}
	return raw, ""
}

// wave1ConformanceRequest supplies synthetic authorization for live-package
// conformance runs. Production authorization comes only from the host's live
// grant snapshot. It mirrors the root coreFixtureRequest: local fixture mode,
// manifest from the repo root, per-kind schemas from the pinned fixture pack.
func wave1ConformanceRequest(t *testing.T, results []sdk.Result) conformance.Request {
	t.Helper()
	raw, err := os.ReadFile("../../manifest.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(manifest.yaml) error = %v", err)
	}
	var manifest conformance.Manifest
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("yaml.Unmarshal(manifest.yaml) error = %v", err)
	}
	// The manifest declares collector-sdk/v1alpha3, but the pinned
	// standalone SDK predates pagination and rejects a v1alpha3 manifest
	// as manifest_invalid. The harness runs against a v1alpha1 view of
	// the same manifest; the v1alpha3 envelope stays pinned against the
	// host intake in the root paging_test.go.
	manifest.Spec.Runtime.SDKProtocol = sdk.ProtocolVersionV1Alpha1
	request := conformance.Request{
		Manifest: manifest, Fixtures: results, Mode: conformance.ModeFixture,
		PayloadSchemas:    map[string]json.RawMessage{},
		ReservedFactKinds: append([]string(nil), wave1CoreKinds...),
		CoreFacts: &conformance.CoreFactContext{
			ComponentID: manifest.Metadata.ID, ComponentVersion: manifest.Metadata.Version,
		},
	}
	for _, kind := range wave1CoreKinds {
		schema, schemaRef := liveCoreKindSchema(t, kind)
		request.PayloadSchemas[kind] = schema
		request.CoreFacts.Facts = append(request.CoreFacts.Facts, conformance.CoreFactAuthorization{
			Kind: kind, PayloadSchemaRef: schemaRef,
			ReducerPhases: []string{"aws_cloud_runtime_drift"},
			Emissions:     []conformance.CoreFactEmission{{CollectorKind: collector.CollectorKind, SchemaVersions: []string{"1.0.0"}}},
		})
	}
	return request
}
