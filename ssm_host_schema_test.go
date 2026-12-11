// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
)

// vendoredSSMHostSchemaDigests pins the vendored aws_ssm_host v1 payload
// schemas to the bytes of sdk/go/factschema/schema in eshu-hq/eshu at commit
// 2bf7083bf1 (the #9556 contracts). The pinned eshu-sdk fixture pack ships no
// schema for either kind, so these copies are the only schema proof this
// repository can run; see testdata/schema/README.md.
var vendoredSSMHostSchemaDigests = map[string]string{
	AWSKindSSMHostApplication: "4a5022e217d0478c1b306d26ede7430663b7a1699a9c02e3521ff6aaaa5975be",
	AWSKindSSMHostPlatform:    "a81891952f7ffd5040db002886c23bc9ce1646cbf5e9a21dbcf954d17586f697",
}

// vendoredSSMHostSchema loads one vendored aws_ssm_host v1 payload schema and
// fails when its bytes drifted from the pinned core digest.
func vendoredSSMHostSchema(t *testing.T, kind string) json.RawMessage {
	t.Helper()
	want, ok := vendoredSSMHostSchemaDigests[kind]
	if !ok {
		t.Fatalf("no vendored schema is pinned for %q", kind)
	}
	raw, err := os.ReadFile("testdata/schema/" + kind + ".v1.schema.json")
	if err != nil {
		t.Fatalf("read vendored %s schema: %v", kind, err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("vendored %s schema digest = %s, want %s (re-copy from eshu-hq/eshu and update the pin)", kind, got, want)
	}
	return raw
}

// coreKindSchema resolves the v1 payload schema for one core-owned kind: the
// pinned fixture pack when it ships one, else the vendored aws_ssm_host copy.
// The second result reports whether the schema came from the fixture pack,
// which is what a manifest payloadSchemaRef may point at.
func coreKindSchema(t *testing.T, kind string) (schema json.RawMessage, fromPack bool) {
	t.Helper()
	if packed, ok := fixturepack.SchemaFor(kind); ok {
		return packed, true
	}
	if _, vendored := vendoredSSMHostSchemaDigests[kind]; vendored {
		return vendoredSSMHostSchema(t, kind), false
	}
	t.Fatalf("pinned fixture pack has no %s schema", kind)
	return nil, false
}

// TestSSMHostSchemasStillAbsentFromFixturePack is the reconcile tripwire.
// It passes only while the pinned eshu-sdk fixture pack ships no
// aws_ssm_host schema. When an SDK release adds them this test fails: delete
// testdata/schema, drop the vendored fallback in coreKindSchema, and declare
// payloadSchemaRef for both kinds in manifest.yaml.
func TestSSMHostSchemasStillAbsentFromFixturePack(t *testing.T) {
	t.Parallel()

	for kind := range vendoredSSMHostSchemaDigests {
		if _, ok := fixturepack.SchemaFor(kind); ok {
			t.Errorf("fixture pack now ships a %s schema: retire the vendored copy and declare payloadSchemaRef", kind)
		}
	}
	for _, family := range loadManifest(t).Spec.EmittedFacts {
		if _, vendored := vendoredSSMHostSchemaDigests[family.Kind]; vendored && strings.TrimSpace(family.PayloadSchemaRef) != "" {
			t.Errorf("manifest declares payloadSchemaRef for %s, which the pinned fixture pack cannot resolve", family.Kind)
		}
	}
}

// ssmHostSchemaResult builds one complete result carrying an application fact
// and a DescribeInstanceInformation platform fact through the production
// appenders.
func ssmHostSchemaResult(t *testing.T) sdk.Result {
	t.Helper()
	claim := testClaim()
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: testObservedAt()},
	}
	platformType, platformName, platformVersion := "Linux", "ExampleLinux", "1.0"
	var err error
	result, err = AppendLiveSSMHostApplications(result, []SSMHostApplicationObservation{ssmHostTestApplication()}, "aws://000000000001", DefaultResourceUse())
	if err != nil {
		t.Fatalf("AppendLiveSSMHostApplications() error = %v", err)
	}
	result, err = AppendLiveSSMHostPlatforms(result, []SSMHostPlatformObservation{{
		Boundary:  ssmHostTestBoundary(),
		Partition: "aws", AccountID: "000000000001", Region: "us-east-1",
		InstanceID: "i-00000000000000001", ResourceType: SSMHostEC2ResourceType,
		PlatformType: &platformType, PlatformName: &platformName, PlatformVersion: &platformVersion,
		SourceType:      SSMHostPlatformSourceDescribeInstanceInformation,
		ObservationTime: "2026-10-29T22:33:02Z",
	}}, "aws://000000000001", DefaultResourceUse())
	if err != nil {
		t.Fatalf("AppendLiveSSMHostPlatforms() error = %v", err)
	}
	if len(result.Facts) != 2 {
		t.Fatalf("facts = %d, want one application and one platform", len(result.Facts))
	}
	return result
}

// TestSSMHostFactsPassV1PayloadSchemas proves both emitted kinds are declared
// in Contract() and the manifest, and that their payloads satisfy the v1
// payload schemas through the public conformance harness.
func TestSSMHostFactsPassV1PayloadSchemas(t *testing.T) {
	t.Parallel()

	result := ssmHostSchemaResult(t)
	if _, err := sdk.NewValidator(Contract()).ValidateResult(result); err != nil {
		t.Fatalf("SDK rejected SSM host result: %v", err)
	}
	schemas := map[string]json.RawMessage{}
	for kind := range vendoredSSMHostSchemaDigests {
		schema := vendoredSSMHostSchema(t, kind)
		if err := conformance.CompileSchema(schema); err != nil {
			t.Fatalf("conformance.CompileSchema(%q) error = %v", kind, err)
		}
		schemas[kind] = schema
	}
	if err := conformance.ValidatePayloadSchemas(schemas, result); err != nil {
		t.Fatalf("payload schema validation error = %v", err)
	}
	report := conformance.Run(coreFixtureRequest(t, harnessView(loadManifest(t)), []sdk.Result{result}))
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}
}

// TestSSMHostPayloadSchemasRejectBrokenPayloads proves the schema check has
// teeth: a missing required key and a wrong-typed key both fail validation.
func TestSSMHostPayloadSchemasRejectBrokenPayloads(t *testing.T) {
	t.Parallel()

	schemas := map[string]json.RawMessage{}
	for kind := range vendoredSSMHostSchemaDigests {
		schemas[kind] = vendoredSSMHostSchema(t, kind)
	}
	for _, tc := range []struct {
		name   string
		kind   string
		mutate func(payload map[string]any)
	}{
		{"application without capture_time", AWSKindSSMHostApplication, func(p map[string]any) { delete(p, "capture_time") }},
		{"application without schema_version", AWSKindSSMHostApplication, func(p map[string]any) { delete(p, "schema_version") }},
		{"platform without observation_time", AWSKindSSMHostPlatform, func(p map[string]any) { delete(p, "observation_time") }},
		{"platform with numeric instance_id", AWSKindSSMHostPlatform, func(p map[string]any) { p["instance_id"] = 7 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			result := ssmHostSchemaResult(t)
			mutated := false
			for i, fact := range result.Facts {
				if fact.Kind != tc.kind {
					continue
				}
				payload := map[string]any{}
				for key, value := range fact.Payload {
					payload[key] = value
				}
				tc.mutate(payload)
				result.Facts[i].Payload = payload
				mutated = true
			}
			if !mutated {
				t.Fatalf("no %s fact to mutate", tc.kind)
			}
			if err := conformance.ValidatePayloadSchemas(schemas, result); err == nil {
				t.Fatal("payload schema validation error = nil, want rejection")
			}
		})
	}
}

// TestSSMHostPlatformFactNeverCarriesInventoryCaptureTime pins the #9302 and
// #9556 provenance contract on the emitted payload: DescribeInstanceInformation
// evidence carries its observation time and no capture_time key at all.
func TestSSMHostPlatformFactNeverCarriesInventoryCaptureTime(t *testing.T) {
	t.Parallel()

	for _, fact := range ssmHostSchemaResult(t).Facts {
		if fact.Kind != AWSKindSSMHostPlatform {
			continue
		}
		if got := fact.Payload["source_type"]; got != SSMHostPlatformSourceDescribeInstanceInformation {
			t.Fatalf("source_type = %v, want %q", got, SSMHostPlatformSourceDescribeInstanceInformation)
		}
		if got := fact.Payload["observation_time"]; got != "2026-10-29T22:33:02Z" {
			t.Fatalf("observation_time = %v, want the poll observation time", got)
		}
		if value, present := fact.Payload["capture_time"]; present {
			t.Fatalf("capture_time = %v, want the key absent for DescribeInstanceInformation evidence", value)
		}
		return
	}
	t.Fatal("no platform fact emitted")
}
