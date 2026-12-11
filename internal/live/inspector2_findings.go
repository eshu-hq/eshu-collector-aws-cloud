// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const inspector2ListFindingsPageSize = 100

func newInspector2FindingBudget(cfg Inspector2FindingsConfig) *findingBudget {
	return newFindingBudget(cfg.FindingsDisabled, cfg.MaxFindings, defaultInspector2MaxFindings)
}

func configureInspector2Loader(registry map[string]Loader, cfg Config, now func() time.Time) map[string]Loader {
	findingsCfg := cfg.Inspector2Findings
	budget := newInspector2FindingBudget(findingsCfg)
	return configureFindingLoader(registry, cfg.Services, "inspector2", func(ctx context.Context, awsCfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		return listInspector2WithBudget(ctx, awsCfg, identity, findingsCfg, budget, now())
	})
}

// inspector2StreamFindings runs the shared posture stream and, when
// resource_types is set, the dedicated emission streams.
//
// The posture stream paginates ALL active findings for the region up to
// cfg.effectiveMaxFindingPages(), folding every deduplicated active finding
// into acc for per-resource cloud_resource_vulnerability_posture rollups. Its
// request is always the unfiltered active-account query, so posture never
// depends on emission filters. When pagination terminates early (page limit,
// token cycle, or AccessDenied), acc is explicitly marked truncated so
// affected posture facts report scan_status="TRUNCATED" and truncated=true.
//
// Without resource_types the same stream also emits bounded, filtered
// cloud_security_finding observations under budget: severity, lookback,
// fix_available, and exploit_available apply before the cap check, so a narrow
// filter spends the cap only on matching findings. That emission is bounded by
// max_finding_pages like the posture fold, so a matching finding ranked past
// the bound is never seen.
//
// With resource_types the posture stream emits nothing. Emission instead
// comes only from dedicated, server-filtered ListFindings streams (see
// inspector2StreamEmission) that are not limited by what the posture stream
// read, and whose truncation never marks posture truncated. exploit_available,
// fix_available, and lookback_days stay local filters: they are not sent in
// any FilterCriteria.
func inspector2StreamFindings(
	ctx context.Context,
	client *awsinspector2.Client,
	region string,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	budget *findingBudget,
	acc *inspector2PostureAccumulator,
	now time.Time,
	tally *foreignAccountTally,
) ([]collector.SecurityFindingObservation, []optionalDenial, error) {
	if budget == nil {
		budget = newInspector2FindingBudget(cfg)
	}
	claimLimit, remainingClaim := budget.snapshot()
	accountID := strings.TrimSpace(identity.AccountID)
	// The posture request stays limited to active findings for the account:
	// narrowing it would shrink the per-resource posture rollups.
	// ListFindingAggregations account totals use a separate call. With
	// resource_types, emission leaves this stream for dedicated ones.
	emitInline := !cfg.FindingsDisabled && len(cfg.ResourceTypes) == 0
	filters := inspector2ActiveFindingFilters(accountID)
	sortCriteria := inspector2SortCriteria()
	regionResource := "region:" + region
	maxPages := cfg.effectiveMaxFindingPages()

	var denials []optionalDenial
	var findings []collector.SecurityFindingObservation
	seenFindings := make(map[[16]byte]struct{})
	foreignSeen := make(map[[16]byte]struct{})
	seenDedup := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	var nextToken *string
	var capped bool
	var accessDenied bool

	for pages := 0; ; pages++ {
		if pages >= maxPages {
			if acc != nil {
				acc.markFindingsTruncated("FINDINGS_PAGINATION_TRUNCATED")
			}
			denials = append(denials, newPaginationTruncatedDenial("ListFindings", regionResource, maxPages))
			break
		}
		out, err := client.ListFindings(ctx, &awsinspector2.ListFindingsInput{
			FilterCriteria: filters,
			SortCriteria:   sortCriteria,
			MaxResults:     aws.Int32(inspector2ListFindingsPageSize),
			NextToken:      nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				if acc != nil {
					acc.markFindingsTruncated("FINDINGS_ACCESS_DENIED")
				}
				denials = append(denials, newPermissionDenial("ListFindings", regionResource, "inspector2-findings-unavailable", code))
				accessDenied = true
				break
			}
			return nil, nil, fmt.Errorf("inspector2 list findings: %w", err)
		}

		for _, item := range out.Findings {
			if inspector2SkipForeignFinding(item, identity, accountID, foreignSeen, tally) {
				continue
			}
			findingKey := strings.TrimSpace(aws.ToString(item.FindingArn))
			if findingKey == "" {
				continue
			}
			findingDigest := inspector2FindingDigestKey(findingKey)
			if _, dup := seenFindings[findingDigest]; dup {
				continue
			}
			seenFindings[findingDigest] = struct{}{}

			// Always fold active findings into per-resource posture rollups.
			if acc != nil && inspector2FindingIsActive(item.Status) {
				acc.observeFinding(item)
			}

			if !emitInline || capped {
				continue
			}
			if !inspector2FindingMeetsFilters(item, cfg, now) {
				continue
			}
			mapped, ok := mapInspector2Finding(item, region, identity)
			if !ok {
				continue
			}
			if _, dup := seenDedup[mapped.DedupKey]; dup {
				continue
			}
			if len(findings) >= remainingClaim {
				capped = true
				continue
			}
			seenDedup[mapped.DedupKey] = struct{}{}
			findings = append(findings, mapped)
		}

		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			if acc != nil {
				acc.markFindingsTruncated("FINDINGS_PAGINATION_TOKEN_CYCLE")
			}
			denials = append(denials, newPaginationTokenCycleDenial("ListFindings", regionResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}

	if !cfg.FindingsDisabled && !emitInline {
		emission, err := inspector2StreamEmission(ctx, client, region, identity, cfg, remainingClaim, now, foreignSeen, tally)
		if err != nil {
			return nil, nil, err
		}
		findings = emission.findings
		denials = append(denials, emission.denials...)
		capped = emission.capped
		accessDenied = emission.accessDenied
	}

	budget.consume(len(findings))
	if capped && !cfg.FindingsDisabled && !accessDenied {
		limitForWarning := remainingClaim
		if limitForWarning <= 0 {
			limitForWarning = claimLimit
		}
		denials = append(denials, inspector2CapTruncatedDenial(region, limitForWarning, claimLimit))
	}
	return findings, denials, nil
}

func inspector2CapTruncatedDenial(region string, limit, claimLimit int) optionalDenial {
	return optionalDenial{
		operation:   "ListFindings",
		resource:    "region:" + region,
		effect:      "inspector2-findings-cap-truncated",
		message:     fmt.Sprintf("ListFindings capped at %d finding(s) in %s; remaining findings omitted", limit, region),
		attributes:  map[string]any{"finding_limit": limit, "claim_finding_limit": claimLimit},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}

func inspector2SortCriteria() *inspectortypes.SortCriteria {
	return &inspectortypes.SortCriteria{
		Field:     inspectortypes.SortFieldInspectorScore,
		SortOrder: inspectortypes.SortOrderDesc,
	}
}

func inspector2FindingDigestKey(findingARN string) [16]byte {
	sum := sha256.Sum256([]byte(findingARN))
	return [16]byte(sum[:16])
}

func inspector2ActiveFindingFilters(accountID string) *inspectortypes.FilterCriteria {
	criteria := &inspectortypes.FilterCriteria{
		FindingStatus: []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(string(inspectortypes.FindingStatusActive)),
		}},
	}
	if acct := strings.TrimSpace(accountID); acct != "" {
		criteria.AwsAccountId = []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(acct),
		}}
	}
	return criteria
}

func inspector2FindingIsActive(status inspectortypes.FindingStatus) bool {
	return status == "" || status == inspectortypes.FindingStatusActive
}

func inspector2FindingMeetsFilters(f inspectortypes.Finding, cfg Inspector2FindingsConfig, now time.Time) bool {
	if !inspector2FindingIsActive(f.Status) {
		return false
	}
	label, _ := inspector2SeverityLabelAndScore(f.Severity, f.InspectorScore)
	if securityHubSeverityRank(label) < securityHubSeverityRank(cfg.effectiveMinSeverity()) {
		return false
	}
	if cfg.FixAvailable != nil {
		if *cfg.FixAvailable {
			if f.FixAvailable != inspectortypes.FixAvailableYes {
				return false
			}
		} else if f.FixAvailable != inspectortypes.FixAvailableNo {
			return false
		}
	}
	if len(cfg.ResourceTypes) > 0 && !inspector2FindingResourceTypeMatches(f, cfg.ResourceTypes) {
		return false
	}
	if cfg.ExploitAvailable != nil && !inspector2FindingExploitAvailableMatches(f, *cfg.ExploitAvailable) {
		return false
	}
	if cfg.LookbackDays > 0 {
		ts := inspector2FindingTimestamp(f)
		if !ts.IsZero() {
			cutoff := now.UTC().AddDate(0, 0, -cfg.LookbackDays)
			if ts.Before(cutoff) {
				return false
			}
		}
	}
	return true
}

func inspector2FindingTimestamp(f inspectortypes.Finding) time.Time {
	for _, candidate := range []*time.Time{f.UpdatedAt, f.LastObservedAt, f.FirstObservedAt} {
		if candidate != nil && !candidate.IsZero() {
			return candidate.UTC()
		}
	}
	return time.Time{}
}
