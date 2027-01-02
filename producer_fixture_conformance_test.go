// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
	"gopkg.in/yaml.v3"
)

const (
	producerFixturePath    = "testdata/conformance/producer-fixture.json"
	producerFixturePinPath = "testdata/conformance/producer-fixture.pin.json"
)

// producerFixtureCoreKinds mirrors the manifest-declared core-owned AWS fact
// kinds so the local conformance harness supplies synthetic core authorization
// matching manifest.yaml.
var producerFixtureCoreKinds = []string{
	collector.AWSKindResource,
	collector.AWSKindRelationship,
	collector.AWSKindDNSRecord,
	collector.AWSKindImageReference,
	collector.AWSKindSecurityGroupRule,
	collector.AWSKindIAMPermission,
	collector.AWSKindIAMPrincipal,
	collector.AWSKindIAMTrustPolicy,
	collector.AWSKindResourcePolicyPermission,
	collector.AWSKindWarning,
	collector.AWSKindServiceAttempt,
	collector.AWSKindEC2InstancePosture,
	collector.AWSKindS3BucketPosture,
	collector.AWSKindRDSInstancePosture,
	collector.AWSKindS3ExternalPrincipalGrant,
	collector.CloudKindResource,
	collector.CloudKindRelationship,
	collector.CloudKindDNSRecord,
	collector.CloudKindWarning,
	collector.CloudKindSecurityFinding,
	collector.CloudKindResourceVulnerabilityPosture,
	collector.CloudKindTrustedAdvisorCheck,
	collector.CloudKindTrustedAdvisorResource,
	collector.AWSKindCloudTrailActivitySummary,
	collector.AWSKindSSMHostApplication,
	collector.AWSKindSSMHostPlatform,
}

// TestProducerFixtureConformance drives the collector's real live AWS read
// path (live.Collector.CollectReport -> collector.CollectPartial ->
// live.AppendOutcomeFacts) offline against local HTTP AWS fixtures, then
// verifies manifest conformance, Contract(), fixturepack JSON Schemas,
// two-run byte-for-byte determinism, redaction/share-safety, placeholder
// hosts, and the committed producer fixture and SHA-256 pin.
func TestProducerFixtureConformance(t *testing.T) {
	t.Parallel()

	server := newProducerFixtureAWSServer(t)
	observedAt := time.Date(2026, time.December, 15, 12, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID:   collector.ComponentID,
		InstanceID:    "aws-cloud-primary",
		CollectorKind: collector.CollectorKind,
		SourceSystem:  collector.SourceSystem,
		Scope:         sdk.Scope{ID: "component:aws-cloud-primary", Kind: "component"},
		SourceRunID:   "run-conformance-1",
		GenerationID:  "generation-conformance-1",
		WorkItemID:    "work-conformance-1",
		FencingToken:  "fence-1",
		Attempt:       1,
		Deadline:      observedAt.Add(time.Hour),
		ConfigHandle:  "component-config:aws-cloud",
	}

	sourceURI := "aws://" + producerFixtureAccountID
	liveCfg := live.Config{
		AccountID: producerFixtureAccountID,
		Regions:   []string{producerFixtureRegion},
		Services: []string{
			"autoscaling",
			"cloudtrail",
			"ec2",
			"ecr",
			"guardduty",
			"iam",
			"inspector2",
			"rds",
			"route53",
			"s3",
			"trustedadvisor",
		},
		SourceURI: sourceURI,
		Limits:    collector.DefaultResourceUse(),
		Inspector2Findings: live.Inspector2FindingsConfig{
			MaxFindings: 50,
			MinSeverity: securityfindingv1.SeverityLabelHigh,
		},
		Retry: live.RetryConfig{MaxAttempts: 1, MaxBackoffSeconds: 1},
	}

	collectOnce := func() (sdk.Result, error) {
		reader := live.Collector{
			LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
				return aws.Config{
					Region:           region,
					BaseEndpoint:     aws.String(server.URL),
					HTTPClient:       server.Client(),
					RetryMaxAttempts: 1,
					Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
						return aws.Credentials{
							AccessKeyID:     "test-access-key",
							SecretAccessKey: "test-secret-key",
						}, nil
					}),
				}, nil
			},
			Now:          func() time.Time { return observedAt },
			LookupGetenv: func(string) string { return "false" },
		}
		outcome, err := reader.CollectReport(context.Background(), liveCfg)
		if err != nil {
			return sdk.Result{}, err
		}
		opts := collector.CollectOptions{
			ObservedAt: observedAt,
			SourceURI:  sourceURI,
			TypedOnly:  true,
			Limits:     liveCfg.Limits,
		}
		var result sdk.Result
		if len(outcome.Warnings) == 0 {
			result, err = collector.Collect(claim, outcome.Report, opts)
		} else {
			result, err = collector.CollectPartial(claim, outcome.Report, opts, strings.Join(outcome.Warnings, "; "))
		}
		if err != nil {
			return sdk.Result{}, err
		}
		result, _, err = live.AppendOutcomeFacts(result, outcome, sourceURI, liveCfg.Limits)
		return result, err
	}

	manifest := loadProducerFixtureManifest(t)
	contract := collector.Contract()
	schemas := fixturepack.Schemas()
	coreFacts := producerFixtureCoreContext(manifest)

	baseOpts := conformance.ProducerFixtureOptions{
		PayloadSchemas:          schemas,
		Contract:                &contract,
		Manifest:                &manifest,
		CoreFacts:               coreFacts,
		ReservedFactKinds:       append([]string(nil), producerFixtureCoreKinds...),
		HostRewrites:            map[string]string{server.URL: "https://aws.example.test"},
		AllowedURLHosts:         []string{"us-east-1.console.aws.amazon.com"},
		EnforcePlaceholderHosts: true,
	}

	if os.Getenv("ESHU_UPDATE_PRODUCER_FIXTURE") == "1" {
		artifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
			ProducerFixtureOptions: baseOpts,
			Collect:                collectOnce,
		})
		if err != nil {
			t.Fatalf("VerifyProducerFixture(update) error = %v", err)
		}
		writeCommittedProducerFixture(t, artifact)
	}

	committedJSON, err := os.ReadFile(producerFixturePath)
	if err != nil {
		t.Fatalf("read %s: %v", producerFixturePath, err)
	}
	rawPin, err := os.ReadFile(producerFixturePinPath)
	if err != nil {
		t.Fatalf("read %s: %v", producerFixturePinPath, err)
	}
	var pin conformance.ProducerFixturePin
	if err := json.Unmarshal(rawPin, &pin); err != nil {
		t.Fatalf("unmarshal %s: %v", producerFixturePinPath, err)
	}

	artifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: baseOpts,
		Collect:                collectOnce,
		CommittedJSON:          committedJSON,
		CommittedSHA256:        pin.SHA256,
	})
	if err != nil {
		t.Fatalf("VerifyProducerFixture error = %v", err)
	}

	if pin.SchemaVersion != conformance.ProducerFixturePinSchemaVersion {
		t.Fatalf("pin schema_version = %q, want %q", pin.SchemaVersion, conformance.ProducerFixturePinSchemaVersion)
	}
	if pin.FixturePath != producerFixturePath {
		t.Fatalf("pin fixture_path = %q, want %q", pin.FixturePath, producerFixturePath)
	}
	if pin.FactCount != artifact.FactCount {
		t.Fatalf("pin fact_count = %d, want %d", pin.FactCount, artifact.FactCount)
	}
	if !slices.Equal(pin.FactKinds, artifact.FactKinds) {
		t.Fatalf("pin fact_kinds = %v, want %v", pin.FactKinds, artifact.FactKinds)
	}

	wantKinds := []string{
		collector.AWSKindDNSRecord,
		collector.AWSKindIAMPermission,
		collector.AWSKindIAMPrincipal,
		collector.AWSKindIAMTrustPolicy,
		collector.AWSKindImageReference,
		collector.AWSKindRelationship,
		collector.AWSKindResource,
		collector.AWSKindResourcePolicyPermission,
		collector.AWSKindSecurityGroupRule,
		collector.AWSKindServiceAttempt,
		collector.AWSKindWarning,
		collector.CloudKindDNSRecord,
		collector.CloudKindRelationship,
		collector.CloudKindResource,
		collector.CloudKindResourceVulnerabilityPosture,
		collector.CloudKindSecurityFinding,
		collector.CloudKindTrustedAdvisorCheck,
		collector.CloudKindTrustedAdvisorResource,
		collector.CloudKindWarning,
		collector.AWSKindEC2InstancePosture,
		collector.AWSKindRDSInstancePosture,
		collector.AWSKindS3BucketPosture,
		collector.AWSKindS3ExternalPrincipalGrant,
	}
	for _, kind := range wantKinds {
		if !slices.Contains(artifact.FactKinds, kind) {
			t.Errorf("emitted fact kinds %v missing expected kind %q", artifact.FactKinds, kind)
		}
	}
	for _, forbidden := range []string{collector.FactKindSnapshot, collector.FactKindRecord, collector.FactKindWarning} {
		if slices.Contains(artifact.FactKinds, forbidden) {
			t.Errorf("emitted fact kinds %v must not contain scaffold kind %q", artifact.FactKinds, forbidden)
		}
	}

	var decodedResult sdk.Result
	if err := json.Unmarshal(artifact.CanonicalJSON, &decodedResult); err != nil {
		t.Fatalf("unmarshal canonical fixture JSON: %v", err)
	}
	verifyCanonicalCloudPayloads(t, decodedResult.Facts)
}

func verifyCanonicalCloudPayloads(t *testing.T, facts []sdk.Fact) {
	t.Helper()
	counts := map[string]int{}
	for _, fact := range facts {
		env := factschema.Envelope{
			FactKind:      fact.Kind,
			SchemaVersion: fact.SchemaVersion,
			Payload:       fact.Payload,
		}
		switch fact.Kind {
		case collector.CloudKindResource:
			decoded, err := factschema.DecodeCloudResource(env)
			if err != nil {
				t.Fatalf("DecodeCloudResource(%s) error = %v", fact.StableKey, err)
			}
			if decoded.Provider != "aws" {
				t.Fatalf("cloud.resource %s provider = %q, want aws", fact.StableKey, decoded.Provider)
			}
			counts[fact.Kind]++
		case collector.CloudKindRelationship:
			decoded, err := factschema.DecodeCloudRelationship(env)
			if err != nil {
				t.Fatalf("DecodeCloudRelationship(%s) error = %v", fact.StableKey, err)
			}
			if decoded.Provider != "aws" {
				t.Fatalf("cloud.relationship %s provider = %q, want aws", fact.StableKey, decoded.Provider)
			}
			counts[fact.Kind]++
		case collector.CloudKindDNSRecord:
			decoded, err := factschema.DecodeCloudDNSRecord(env)
			if err != nil {
				t.Fatalf("DecodeCloudDNSRecord(%s) error = %v", fact.StableKey, err)
			}
			if decoded.Provider != "aws" {
				t.Fatalf("cloud.dns_record %s provider = %q, want aws", fact.StableKey, decoded.Provider)
			}
			counts[fact.Kind]++
		case collector.CloudKindWarning:
			decoded, err := factschema.DecodeCloudWarning(env)
			if err != nil {
				t.Fatalf("DecodeCloudWarning(%s) error = %v", fact.StableKey, err)
			}
			if decoded.Provider != "aws" {
				t.Fatalf("cloud.warning %s provider = %q, want aws", fact.StableKey, decoded.Provider)
			}
			counts[fact.Kind]++
		}
	}
	for _, kind := range []string{
		collector.CloudKindResource,
		collector.CloudKindRelationship,
		collector.CloudKindDNSRecord,
		collector.CloudKindWarning,
	} {
		if counts[kind] == 0 {
			t.Errorf("fixture emitted 0 decoded %q facts", kind)
		}
	}
}

func loadProducerFixtureManifest(t *testing.T) conformance.Manifest {
	t.Helper()
	raw, err := os.ReadFile("manifest.yaml")
	if err != nil {
		t.Fatalf("read manifest.yaml: %v", err)
	}
	var manifest conformance.Manifest
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("unmarshal manifest.yaml: %v", err)
	}
	// Align protocol with Contract() and Collect() (v1alpha1 single-shot).
	manifest.Spec.Runtime.SDKProtocol = sdk.ProtocolVersionV1Alpha1
	return manifest
}

func producerFixtureCoreContext(manifest conformance.Manifest) *conformance.CoreFactContext {
	ctx := &conformance.CoreFactContext{
		ComponentID:      manifest.Metadata.ID,
		ComponentVersion: manifest.Metadata.Version,
		Facts:            make([]conformance.CoreFactAuthorization, 0, len(producerFixtureCoreKinds)),
	}
	for _, kind := range producerFixtureCoreKinds {
		ctx.Facts = append(ctx.Facts, conformance.CoreFactAuthorization{
			Kind:             kind,
			PayloadSchemaRef: kind,
			ReducerPhases:    producerFixtureReducerPhasesForKind(kind),
			Emissions: []conformance.CoreFactEmission{{
				CollectorKind:  collector.CollectorKind,
				SchemaVersions: []string{"1.0.0"},
			}},
		})
	}
	return ctx
}

func producerFixtureReducerPhasesForKind(kind string) []string {
	switch kind {
	case collector.AWSKindDNSRecord, collector.CloudKindDNSRecord:
		return []string{"dns_record_materialization"}
	case collector.CloudKindResource, collector.CloudKindRelationship, collector.CloudKindWarning:
		return []string{"multi_cloud_runtime_drift"}
	case collector.AWSKindIAMPrincipal, collector.AWSKindIAMTrustPolicy:
		return []string{"secrets_iam_trust_chain"}
	case collector.AWSKindEC2InstancePosture:
		return []string{"ec2_instance_node_materialization"}
	case collector.AWSKindS3BucketPosture:
		return []string{"s3_internet_exposure_materialization"}
	case collector.AWSKindRDSInstancePosture:
		return []string{"rds_posture_materialization"}
	case collector.AWSKindS3ExternalPrincipalGrant:
		return []string{"s3_external_principal_grant_materialization"}
	case collector.CloudKindSecurityFinding, collector.CloudKindResourceVulnerabilityPosture,
		collector.CloudKindTrustedAdvisorCheck, collector.CloudKindTrustedAdvisorResource:
		return []string{"cloud_security_finding_materialization"}
	case collector.AWSKindSSMHostApplication, collector.AWSKindSSMHostPlatform:
		return []string{"ssm_host_inventory_materialization"}
	default:
		return []string{"aws_cloud_runtime_drift"}
	}
}

func writeCommittedProducerFixture(t *testing.T, artifact conformance.ProducerFixtureArtifact) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(producerFixturePath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(producerFixturePath), err)
	}
	if err := os.WriteFile(producerFixturePath, artifact.CanonicalJSON, 0o644); err != nil {
		t.Fatalf("write %s: %v", producerFixturePath, err)
	}
	pinBytes, err := json.MarshalIndent(artifact.Pin(producerFixturePath), "", "  ")
	if err != nil {
		t.Fatalf("marshal pin: %v", err)
	}
	pinBytes = append(pinBytes, '\n')
	if err := os.WriteFile(producerFixturePinPath, pinBytes, 0o644); err != nil {
		t.Fatalf("write %s: %v", producerFixturePinPath, err)
	}
}
