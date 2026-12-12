// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"slices"
	"strings"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// Every loader_failed aws_warning carries attributes.claim_regions: the
// sorted, deduplicated regions the claim iterated (config.Regions,
// canonicalized here because ParseConfig sorts but does not dedup, and
// direct Config use may hand over any order). Core compares it with
// warning.region to tell a sole-loader slice from a multi-region one
// (eshu-hq/eshu#12482); it never parses collector config for this.
//
// The value is always the full claim list, even for account-global
// services (globalServices: cloudfront, iam, route53, trustedadvisor)
// that run once, in the first configured region pair. Their
// warning.region is that pair region — for Trusted Advisor never
// "aws-global" and never the us-east-1 control-plane region its API
// client and check rows use — so a single-region claim matches
// [warning.region] exactly, while a multi-region claim stamps every
// claim region and falls to core's payload-region rule (Trusted Advisor kinds are not carried under it).

// canonicalClaimRegions returns the claim's regions trimmed, lower-cased,
// sorted, and deduplicated. The result is a fresh slice the caller owns.
func canonicalClaimRegions(regions []string) []string {
	out := make([]string, 0, len(regions))
	for _, region := range regions {
		if trimmed := strings.ToLower(strings.TrimSpace(region)); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// stampClaimRegions sets one warning's claim_regions attribute to a fresh
// copy of regions, so no two facts alias one slice. An empty region list
// (a hand-built Outcome that never ran CollectReport) stamps nothing.
func stampClaimRegions(attributes map[string]any, regions []string) {
	if len(regions) == 0 || attributes == nil {
		return
	}
	attributes["claim_regions"] = append([]string(nil), regions...)
}

// stampLoaderFailedObservation stamps one observation when it is a
// loader_failed warning, allocating its attribute map first if needed.
func (o *Outcome) stampLoaderFailedObservation(observation *collector.WarningObservation) {
	if observation.WarningKind != awsv1.WarningKindLoaderFailed || len(o.claimRegions) == 0 {
		return
	}
	if observation.Attributes == nil {
		observation.Attributes = map[string]any{}
	}
	stampClaimRegions(observation.Attributes, o.claimRegions)
}

// stampLoaderFailedClaimRegions stamps every loader_failed observation
// the outcome carries. CollectReport runs it last as a sweep, so a
// warning built by any path carries the attribute even if its builder
// did not stamp it at creation.
func (o *Outcome) stampLoaderFailedClaimRegions() {
	for i := range o.WarningObservations {
		o.stampLoaderFailedObservation(&o.WarningObservations[i])
	}
}

// claimRegionsFromAttributes reads a claim_regions attribute back in
// either wire shape ([]string before a JSON snapshot, []any after one),
// so a rebuilt warning keeps the regions its predecessor carried.
func claimRegionsFromAttributes(attributes map[string]any) []string {
	switch raw := attributes["claim_regions"].(type) {
	case []string:
		return append([]string(nil), raw...)
	case []any:
		regions := make([]string, 0, len(raw))
		for _, entry := range raw {
			if text, ok := entry.(string); ok {
				regions = append(regions, text)
			}
		}
		return regions
	default:
		return nil
	}
}
