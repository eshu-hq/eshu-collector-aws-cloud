// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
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
	attrs, ok := fact.Payload["attributes"].(map[string]any)
	if !ok {
		t.Fatalf("payload attributes = %T, want map[string]any", fact.Payload["attributes"])
	}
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

	t.Run("ordinary failure single non-us-east-1 region", func(t *testing.T) {
		t.Parallel()
		outcome, err := claimRegionsCollector(map[string]Loader{
			"iam":            okLoader("arn:role"),
			"trustedadvisor": failingLoader("InternalServerException"),
		}).CollectReport(context.Background(), Config{
			AccountID: "111122223333", Regions: []string{"eu-west-1"}, Services: []string{"iam", "trustedadvisor"},
		})
		if err != nil {
			t.Fatalf("CollectReport error = %v", err)
		}
		got := onlyWarning(t, outcome, "trustedadvisor")
		if got.Boundary.Region != "eu-west-1" {
			t.Fatalf("warning.region = %q, want eu-west-1, the sole pair region, not us-east-1", got.Boundary.Region)
		}
		if regions := claimRegionsOf(t, got); !slices.Equal(regions, []string{"eu-west-1"}) {
			t.Fatalf("claim_regions = %v, want [eu-west-1] to match [warning.region]", regions)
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
// stamped: permission_denied and service_skipped optional-denial warnings
// stay untouched.
func TestNonLoaderFailedWarningHasNoClaimRegions(t *testing.T) {
	t.Parallel()

	denied := func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		return []collector.Record{{ID: "arn:sg", Name: "sg"}},
			&optionalReadDenied{denials: []optionalDenial{
				newPermissionDenial("DescribeSecurityGroupRules", "region:us-east-1", "security-group-rules-unavailable", "AccessDenied"),
				{
					operation: "BatchGetAccountStatus", resource: "region:us-east-1",
					effect: "inspector2-not-subscribed", warningKind: awsv1.WarningKindServiceSkipped,
					errorClass: awsv1.ErrorClassNotFound,
				},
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
	seen := map[string]bool{}
	for _, w := range outcome.WarningObservations {
		seen[w.WarningKind] = true
		if w.WarningKind == awsv1.WarningKindLoaderFailed {
			t.Fatalf("warning = %+v, want no loader_failed in this claim", w)
		}
		if _, ok := w.Attributes["claim_regions"]; ok {
			t.Fatalf("non-loader_failed warning %+v carries claim_regions, want untouched", w)
		}
	}
	if !seen[awsv1.WarningKindPermissionDenied] || !seen[awsv1.WarningKindServiceSkipped] {
		t.Fatalf("warning kinds = %v, want permission_denied and service_skipped alongside each other", seen)
	}
}

// TestCanonicalClaimRegionsNormalizesCaseAndWhitespace proves mixed-case
// and padded duplicates collapse to one lower-cased region.
func TestCanonicalClaimRegionsNormalizesCaseAndWhitespace(t *testing.T) {
	t.Parallel()
	if got := canonicalClaimRegions([]string{" US-EAST-1 ", "us-east-1"}); !slices.Equal(got, []string{"us-east-1"}) {
		t.Fatalf("canonicalClaimRegions = %v, want [us-east-1]", got)
	}
	got := canonicalClaimRegions([]string{" EU-WEST-1", "us-east-1", "eu-west-1", " ", ""})
	if want := []string{"eu-west-1", "us-east-1"}; !slices.Equal(got, want) {
		t.Fatalf("canonicalClaimRegions = %v, want sorted deduped %v", got, want)
	}
}

// TestClaimRegionsFromAttributesShapes proves both wire shapes read back:
// []string before a JSON snapshot and []any after one.
func TestClaimRegionsFromAttributesShapes(t *testing.T) {
	t.Parallel()
	want := []string{"eu-west-1", "us-east-1"}
	source := []string{"eu-west-1", "us-east-1"}
	got := claimRegionsFromAttributes(map[string]any{"claim_regions": source})
	if !slices.Equal(got, want) {
		t.Fatalf("[]string claim_regions = %v, want %v", got, want)
	}
	got[0] = "mutated-1"
	if source[0] != "eu-west-1" {
		t.Fatalf("[]string source = %v after mutating the copy, want unaliased", source)
	}
	got = claimRegionsFromAttributes(map[string]any{"claim_regions": []any{"eu-west-1", "us-east-1"}})
	if !slices.Equal(got, want) {
		t.Fatalf("[]any claim_regions = %v, want %v", got, want)
	}
	got = claimRegionsFromAttributes(map[string]any{"claim_regions": []any{"eu-west-1", 42, "us-east-1"}})
	if !slices.Equal(got, want) {
		t.Fatalf("[]any with a non-string claim_regions = %v, want strings only %v", got, want)
	}
	if got := claimRegionsFromAttributes(map[string]any{}); got != nil {
		t.Fatalf("missing claim_regions = %v, want nil", got)
	}
	if got := claimRegionsFromAttributes(map[string]any{"claim_regions": "us-east-1"}); got != nil {
		t.Fatalf("wrong-type claim_regions = %v, want nil", got)
	}
	if got := claimRegionsFromAttributes(nil); got != nil {
		t.Fatalf("nil attributes claim_regions = %v, want nil", got)
	}
}

// TestPayloadBudgetWarningStampsClaimRegionsBeforeSizing proves the
// payload-budget warning carries claim_regions from buildRegionWarning,
// before boundedWarning sizes it with WarningPayloadBytes. When the
// attribute itself tips the level-0 form over the limit, sizing must step
// down to a compact form that still carries claim_regions and fits.
func TestPayloadBudgetWarningStampsClaimRegionsBeforeSizing(t *testing.T) {
	t.Parallel()
	want := []string{"eu-west-1", "us-east-1"}
	d := &regionDrop{
		region: "us-east-1", accountID: payloadTestAccountID, count: 1, maxObserved: 9999,
		sample: []string{"aws_ec2_instance:i-single"}, firstType: "aws_ec2_instance",
		firstID: "i-single", firstARN: "arn:aws:ec2:us-east-1:123456789012:instance/i-single",
		pagesRead: 7, pageLimit: 1000, claimRegions: want,
	}
	sizeWith, err := collector.WarningPayloadBytes(buildRegionWarning(d, 2000, 0), "")
	if err != nil {
		t.Fatal(err)
	}
	noClaim := *d
	noClaim.claimRegions = nil
	sizeWithout, err := collector.WarningPayloadBytes(buildRegionWarning(&noClaim, 2000, 0), "")
	if err != nil {
		t.Fatal(err)
	}
	if sizeWithout >= sizeWith {
		t.Fatalf("level-0 sizes with=%d without=%d claim_regions, want the attribute to add bytes", sizeWith, sizeWithout)
	}
	outcome := payloadOutcome(payloadPosture("i-single", oversizedTags(120)...))
	outcome.claimRegions = want
	outcome.postureRegions = []postureRegion{{region: "us-east-1", start: 0, end: 1, findingPages: 7, findingPageLimit: 1000}}
	if dropped := outcome.boundPosturePayloadRows(2000, ""); dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("warnings = %+v, want one payload-budget warning", outcome.WarningObservations)
	}
	created := outcome.WarningObservations[0]
	if created.WarningKind != awsv1.WarningKindLoaderFailed {
		t.Fatalf("warning kind = %q, want loader_failed", created.WarningKind)
	}
	if regions := claimRegionsOf(t, created); !slices.Equal(regions, want) {
		t.Fatalf("created claim_regions = %v, want %v", regions, want)
	}
	if size, err := collector.WarningPayloadBytes(created, ""); err != nil || size > 2000 {
		t.Fatalf("created size = %d err = %v, want within 2000", size, err)
	}
	// A limit that fits level 0 without claim_regions but not with it must
	// compact instead of emitting an oversized level-0 warning.
	obs, ok := boundedWarning(d, sizeWithout, "")
	if !ok {
		t.Fatalf("boundedWarning at %d bytes found no fitting form, want a compacted warning", sizeWithout)
	}
	if _, hasPages := obs.Attributes["pages_read"]; hasPages {
		t.Fatalf("warning attrs = %+v, want compaction past level 0 because claim_regions counts in sizing", obs.Attributes)
	}
	if regions := claimRegionsOf(t, obs); !slices.Equal(regions, want) {
		t.Fatalf("compacted claim_regions = %v, want %v intact", regions, want)
	}
	if size, err := collector.WarningPayloadBytes(obs, ""); err != nil || size > sizeWithout {
		t.Fatalf("compacted size = %d err = %v, want within %d", size, err, sizeWithout)
	}
}

// TestGuardPreservesClaimRegionsThroughCompaction proves Pass-2 guarding
// with a non-empty collectorInstanceID keeps claim_regions: mergeRegionDrop
// reads it back (both wire shapes) and the re-guarded, compacted warning
// still carries it intact.
func TestGuardPreservesClaimRegionsThroughCompaction(t *testing.T) {
	t.Parallel()
	want := []string{"eu-west-1", "us-east-1"}
	outcome := payloadOutcome(payloadPosture("i-single", oversizedTags(120)...))
	outcome.claimRegions = want
	outcome.postureRegions = []postureRegion{{region: "us-east-1", start: 0, end: 1, findingPages: 7, findingPageLimit: 1000}}
	if dropped := outcome.boundPosturePayloadRows(2000, ""); dropped != 1 {
		t.Fatalf("dropped = %d, want 1", dropped)
	}
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("warnings = %d, want 1", len(outcome.WarningObservations))
	}
	if preserved := mergeRegionDrop(outcome.WarningObservations[0], &regionDrop{}); !slices.Equal(preserved.claimRegions, want) {
		t.Fatalf("mergeRegionDrop claimRegions = %v, want %v from the existing warning", preserved.claimRegions, want)
	}
	level0NoID, err := collector.WarningPayloadBytes(outcome.WarningObservations[0], "")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a JSON snapshot: the guard must read []any back too.
	outcome.WarningObservations[0].Attributes["claim_regions"] = []any{"eu-west-1", "us-east-1"}
	longInstanceID := "collector-instance-" + strings.Repeat("a", 40)
	_ = outcome.boundPosturePayloadRows(level0NoID+10, longInstanceID)
	if len(outcome.WarningObservations) != 1 {
		t.Fatalf("after guard warnings = %d, want 1", len(outcome.WarningObservations))
	}
	reguarded := outcome.WarningObservations[0]
	if _, hasPages := reguarded.Attributes["pages_read"]; hasPages {
		t.Fatalf("warning attrs = %+v, want Pass-2 compaction past level 0", reguarded.Attributes)
	}
	if regions := claimRegionsOf(t, reguarded); !slices.Equal(regions, want) {
		t.Fatalf("re-guarded claim_regions = %v, want %v intact through compaction", regions, want)
	}
	if size, err := collector.WarningPayloadBytes(reguarded, longInstanceID); err != nil || size > level0NoID+10 {
		t.Fatalf("re-guarded size = %d err = %v, want within %d", size, err, level0NoID+10)
	}
}
