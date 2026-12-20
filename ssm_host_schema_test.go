// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
)

var ssmHostFactKinds = []string{
	AWSKindSSMHostApplication,
	AWSKindSSMHostPlatform,
}

func ssmHostFixturePackSchemas(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	schemas := make(map[string]json.RawMessage, len(ssmHostFactKinds))
	for _, kind := range ssmHostFactKinds {
		schema, ok := fixturepack.SchemaFor(kind)
		if !ok {
			t.Fatalf("pinned fixture pack has no %s schema", kind)
		}
		schemas[kind] = schema
	}
	return schemas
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
	schemas := ssmHostFixturePackSchemas(t)
	for kind, schema := range schemas {
		if err := conformance.CompileSchema(schema); err != nil {
			t.Fatalf("conformance.CompileSchema(%q) error = %v", kind, err)
		}
	}
	if err := conformance.ValidatePayloadSchemas(schemas, result); err != nil {
		t.Fatalf("payload schema validation error = %v", err)
	}
	for _, fact := range result.Facts {
		env := factschema.Envelope{FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload}
		switch fact.Kind {
		case AWSKindSSMHostApplication:
			if _, err := factschema.DecodeSSMHostApplication(env); err != nil {
				t.Fatalf("DecodeSSMHostApplication() error = %v", err)
			}
		case AWSKindSSMHostPlatform:
			if _, err := factschema.DecodeSSMHostPlatform(env); err != nil {
				t.Fatalf("DecodeSSMHostPlatform() error = %v", err)
			}
		}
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

	schemas := ssmHostFixturePackSchemas(t)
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
