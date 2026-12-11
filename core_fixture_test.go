// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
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
		// The aws_ssm_host pair has no fixture-pack schema yet: its payloads
		// are validated against the vendored core copy, and it carries no
		// trusted payloadSchemaRef because the manifest declares none.
		schema, fromPack := coreKindSchema(t, kind)
		schemaRef := ""
		if fromPack {
			schemaRef = kind
		}
		request.PayloadSchemas[kind] = schema
		request.CoreFacts.Facts = append(request.CoreFacts.Facts, conformance.CoreFactAuthorization{
			Kind: kind, PayloadSchemaRef: schemaRef,
			ReducerPhases: []string{"aws_cloud_runtime_drift"},
			Emissions:     []conformance.CoreFactEmission{{CollectorKind: CollectorKind, SchemaVersions: []string{"1.0.0"}}},
		})
	}
	return request
}
