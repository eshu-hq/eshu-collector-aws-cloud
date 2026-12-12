// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// claimRegionsOf returns the typed claim_regions attribute of one warning,
// failing when it is missing or not a []string.
func claimRegionsOf(t *testing.T, w collector.WarningObservation) []string {
	t.Helper()
	raw, ok := w.Attributes["claim_regions"]
	if !ok {
		t.Fatalf("warning %+v carries no claim_regions attribute", w)
	}
	regions, ok := raw.([]string)
	if !ok {
		t.Fatalf("claim_regions = %T %v, want []string", raw, raw)
	}
	return regions
}

func okLoader(id string) Loader {
	return func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		return []collector.Record{{ID: id, Name: id}}, nil
	}
}

func failingLoader(code string) Loader {
	return func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		return nil, &smithy.GenericAPIError{Code: code, Message: "shaped failure"}
	}
}

func claimRegionsCollector(loaders map[string]Loader) Collector {
	return Collector{LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: verifiedIdentity, Loaders: loaders}
}

// TestLoaderFailedSingleRegionClaimRegions proves a single-region ordinary
// loader failure stamps claim_regions exactly [warning.region], so core
// sees the slice as sole-loader (eshu-hq/eshu#12482).
func TestLoaderFailedSingleRegionClaimRegions(t *testing.T) {
	t.Parallel()

	outcome, err := claimRegionsCollector(map[string]Loader{
		"iam":         okLoader("arn:role"),
		"securityhub": failingLoader("AccessDeniedException"),
	}).CollectReport(context.Background(), Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"iam", "securityhub"},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	got := onlyWarning(t, outcome, "securityhub")
	if got.WarningKind != awsv1.WarningKindLoaderFailed || got.Boundary.Region != "us-east-1" {
		t.Fatalf("warning = %+v, want loader_failed in us-east-1", got)
	}
	if regions := claimRegionsOf(t, got); !slices.Equal(regions, []string{"us-east-1"}) {
		t.Fatalf("claim_regions = %v, want [us-east-1] to match [warning.region]", regions)
	}
	// The fact payload serializes claim_regions as a JSON array of strings.
	got.Boundary.ScopeID = "component:aws-cloud-primary"
	got.Boundary.GenerationID = "generation-1"
	got.Boundary.CollectorInstanceID = "aws-cloud-primary"
	got.Boundary.ClaimToken = "fence-1"
	got.Boundary.ObservedAt = time.Now().UTC()
	got.SourceURI = "aws://111122223333/us-east-1"
	fact, err := collector.NewWarningFact(got)
	if err != nil {
		t.Fatalf("NewWarningFact error = %v", err)
	}
	attrs, _ := fact.Payload["attributes"].(map[string]any)
	encoded, err := json.Marshal(attrs["claim_regions"])
	if err != nil || string(encoded) != `["us-east-1"]` {
		t.Fatalf("payload claim_regions = %s (err %v), want JSON array [\"us-east-1\"]", encoded, err)
	}
}

// TestLoaderFailedMultiRegionClaimRegionsSortedDeduped proves every
// loader_failed warning of a multi-region claim carries the sorted,
// deduplicated regions the claim iterated, in a slice no sibling warning
// aliases.
func TestLoaderFailedMultiRegionClaimRegionsSortedDeduped(t *testing.T) {
	t.Parallel()

	outcome, err := claimRegionsCollector(map[string]Loader{
		"iam": okLoader("arn:role"),
		"sqs": failingLoader("AccessDeniedException"),
	}).CollectReport(context.Background(), Config{
		AccountID: "111122223333",
		Regions:   []string{"us-west-2", "us-east-1", "us-west-2"},
		Services:  []string{"iam", "sqs"},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	var warnings []collector.WarningObservation
	for _, w := range outcome.WarningObservations {
		if w.WarningKind == awsv1.WarningKindLoaderFailed {
			warnings = append(warnings, w)
		}
	}
	if len(warnings) < 2 {
		t.Fatalf("loader_failed warnings = %+v, want at least the two regional failures", warnings)
	}
	want := []string{"us-east-1", "us-west-2"}
	for _, w := range warnings {
		if regions := claimRegionsOf(t, w); !slices.Equal(regions, want) {
			t.Fatalf("warning in %s claim_regions = %v, want sorted deduped %v", w.Boundary.Region, regions, want)
		}
	}
	// Mutating one warning's slice must not reach a sibling's.
	first := claimRegionsOf(t, warnings[0])
	first[0] = "mutated-1"
	var sibling *collector.WarningObservation
	for i := range outcome.WarningObservations {
		if outcome.WarningObservations[i].WarningKind == awsv1.WarningKindLoaderFailed &&
			outcome.WarningObservations[i].Boundary.Region != warnings[0].Boundary.Region {
			sibling = &outcome.WarningObservations[i]
			break
		}
	}
	if sibling == nil {
		t.Fatalf("warnings = %+v, want a sibling in another region", outcome.WarningObservations)
	}
	if regions := claimRegionsOf(t, *sibling); !slices.Equal(regions, want) {
		t.Fatalf("sibling claim_regions = %v after mutating the first, want unaliased %v", regions, want)
	}
}

// TestTrustedAdvisorLoaderFailedClaimRegions proves the global Trusted
// Advisor loader: it runs once, in the first configured region pair, so
// warning.region is that pair region (never aws-global and not the
// us-east-1 control-plane region). A single-region claim therefore
// matches [warning.region]; a multi-region claim stamps every claim
// region and does not match the sole-loader shape.
func TestTrustedAdvisorLoaderFailedClaimRegions(t *testing.T) {
	t.Parallel()

	t.Run("ordinary failure single region", func(t *testing.T) {
		t.Parallel()
		outcome, err := claimRegionsCollector(map[string]Loader{
			"iam":            okLoader("arn:role"),
			"trustedadvisor": failingLoader("InternalServerException"),
		}).CollectReport(context.Background(), Config{
			AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"iam", "trustedadvisor"},
		})
		if err != nil {
			t.Fatalf("CollectReport error = %v", err)
		}
		got := onlyWarning(t, outcome, "trustedadvisor")
		if got.Boundary.Region != "us-east-1" {
			t.Fatalf("warning.region = %q, want the us-east-1 pair region", got.Boundary.Region)
		}
		if regions := claimRegionsOf(t, got); !slices.Equal(regions, []string{got.Boundary.Region}) {
			t.Fatalf("claim_regions = %v, want exactly [warning.region]", regions)
		}
	})

	t.Run("ordinary failure multi region runs once in first region", func(t *testing.T) {
		t.Parallel()
		outcome, err := claimRegionsCollector(map[string]Loader{
			"sqs":            okLoader("arn:queue"),
			"trustedadvisor": failingLoader("InternalServerException"),
		}).CollectReport(context.Background(), Config{
			AccountID: "111122223333",
			Regions:   []string{"eu-west-1", "us-east-1"},
			Services:  []string{"trustedadvisor", "sqs"},
		})
		if err != nil {
			t.Fatalf("CollectReport error = %v", err)
		}
		got := onlyWarning(t, outcome, "trustedadvisor")
		if got.Boundary.Region != "eu-west-1" {
			t.Fatalf("warning.region = %q, want eu-west-1, the first configured region the global loader ran in", got.Boundary.Region)
		}
		if regions := claimRegionsOf(t, got); !slices.Equal(regions, []string{"eu-west-1", "us-east-1"}) {
			t.Fatalf("claim_regions = %v, want every claim region sorted", regions)
		}
	})

	t.Run("cap denial is loader_failed and stamped", func(t *testing.T) {
		t.Parallel()
		ta := func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:check", Name: "check"}},
				&optionalReadDenied{denials: []optionalDenial{trustedAdvisorCheckCapDenial("account:111122223333", 10)}}
		}
		outcome, err := claimRegionsCollector(map[string]Loader{
			"trustedadvisor": ta,
		}).CollectReport(context.Background(), Config{
			AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"trustedadvisor"},
		})
		if err != nil {
			t.Fatalf("CollectReport error = %v", err)
		}
		got := onlyWarning(t, outcome, "trustedadvisor")
		if got.WarningKind != awsv1.WarningKindLoaderFailed {
			t.Fatalf("warning kind = %q, want loader_failed", got.WarningKind)
		}
		if regions := claimRegionsOf(t, got); !slices.Equal(regions, []string{"us-east-1"}) {
			t.Fatalf("claim_regions = %v, want [us-east-1]", regions)
		}
	})
}

// TestNonLoaderFailedWarningHasNoClaimRegions proves only loader_failed is
// stamped: a permission_denied optional-denial warning stays untouched.
func TestNonLoaderFailedWarningHasNoClaimRegions(t *testing.T) {
	t.Parallel()

	denied := func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		return []collector.Record{{ID: "arn:sg", Name: "sg"}},
			&optionalReadDenied{denials: []optionalDenial{
				newPermissionDenial("DescribeSecurityGroupRules", "region:us-east-1", "security-group-rules-unavailable", "AccessDenied"),
			}}
	}
	outcome, err := claimRegionsCollector(map[string]Loader{"ec2": denied}).CollectReport(context.Background(), Config{
		AccountID: "111122223333", Regions: []string{"us-east-1", "us-west-2"}, Services: []string{"ec2"},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if len(outcome.WarningObservations) == 0 {
		t.Fatalf("warnings = none, want the permission_denied observations")
	}
	for _, w := range outcome.WarningObservations {
		if w.WarningKind == awsv1.WarningKindLoaderFailed {
			t.Fatalf("warning = %+v, want no loader_failed in this claim", w)
		}
		if _, ok := w.Attributes["claim_regions"]; ok {
			t.Fatalf("non-loader_failed warning %+v carries claim_regions, want untouched", w)
		}
	}
}
