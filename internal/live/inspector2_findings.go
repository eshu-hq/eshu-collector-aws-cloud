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
	findingsCfg.DelegatedAdmin = resolveDelegated(findingsCfg.DelegatedAdmin, cfg.DelegatedAdminFindings)
	budget := newInspector2FindingBudget(findingsCfg)
	load := Loader(func(ctx context.Context, awsCfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		return listInspector2WithBudget(ctx, awsCfg, identity, findingsCfg, budget, now())
	})
	if findingsCfg.DelegatedAdmin.Enabled {
		da := findingsCfg.DelegatedAdmin
		load = delegatedLoader(load, newDelegatedAdmission(da, da.memberCap(findingsCfg.MaxFindings, defaultInspector2MaxFindings)))
	}
	return configureFindingLoader(registry, cfg.Services, "inspector2", load)
}

// inspector2EmitFindings reads the region's cloud_security_finding emission
// under the claim-wide finding budget. It is the bounded part of the findings
// read: emission comes only from dedicated, server-filtered ListFindings
// streams (see inspector2StreamEmission), one per severity label at or above
// min_severity and, when resource_types is set, per resource type. The posture
// fold never emits, so what the claim reads of the posture cannot change which
// findings it reports. exploit_available, fix_available, and lookback_days
// stay local filters: they are not sent in any FilterCriteria.
func inspector2EmitFindings(
	ctx context.Context,
	client *awsinspector2.Client,
	region string,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	budget *findingBudget,
	now time.Time,
	tally *foreignAccountTally,
) ([]collector.SecurityFindingObservation, []optionalDenial, error) {
	if cfg.FindingsDisabled {
		return nil, nil, nil
	}
	if budget == nil {
		budget = newInspector2FindingBudget(cfg)
	}
	da := cfg.DelegatedAdmin
	ctx, admission := ensureDelegatedAdmission(ctx, da, da.memberCap(cfg.MaxFindings, defaultInspector2MaxFindings), identity.AccountID)
	if admission != nil && tally != nil {
		tally.delegatedEnabled = true
	}
	claimLimit, remainingClaim := budget.snapshot()
	totalRemaining := remainingClaim
	if admission != nil {
		totalRemaining = admission.totalCap(remainingClaim)
	}
	emission, err := inspector2StreamEmissionCaps(ctx, client, region, identity, cfg, remainingClaim, totalRemaining, now, tally, admission)
	if err != nil {
		return nil, nil, err
	}
	if admission != nil {
		budget.consume(countClaimFindings(emission.findings, identity.AccountID))
	} else {
		budget.consume(len(emission.findings))
	}
	denials := emission.denials
	if emission.capped && !emission.accessDenied {
		limitForWarning := remainingClaim
		if limitForWarning <= 0 {
			limitForWarning = claimLimit
		}
		denials = append(denials, inspector2CapTruncatedDenial(region, limitForWarning, claimLimit))
	}
	return emission.findings, denials, nil
}

// inspector2FoldFindings pages every active finding of the account in the
// region, up to cfg.effectiveMaxFindingPages(), folding each deduplicated one
// into acc for the per-resource cloud_resource_vulnerability_posture rollups.
// Its request is always the unfiltered active-account query, so posture never
// depends on emission filters. A page limit, a token cycle, or AccessDenied
// marks acc truncated, so affected posture facts report
// scan_status="TRUNCATED" and truncated=true, and returns the warning. Any
// other error is returned for the caller to classify.
func inspector2FoldFindings(
	ctx context.Context,
	client *awsinspector2.Client,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	acc *inspector2PostureAccumulator,
	tally *foreignAccountTally,
) ([]optionalDenial, error) {
	denials, _, err := inspector2FoldFindingsMode(ctx, client, identity, cfg, acc, tally, "", nil)
	return denials, err
}

// inspector2FoldFindingsMode is inspector2FoldFindings for one posture
// cycle shard: awsType, when set, adds one resourceType EQUALS filter so
// the fold streams only that type's findings, and pageBudget, when set,
// is the claim-wide page allowance this call draws from (decremented per
// page read) instead of a fresh per-region allowance. complete reports
// whether the stream ended on its own (an empty token); a page limit, a
// token cycle, or AccessDenied ends it incomplete, exactly as the legacy
// fold marks the accumulator truncated.
func inspector2FoldFindingsMode(
	ctx context.Context,
	client *awsinspector2.Client,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	acc *inspector2PostureAccumulator,
	tally *foreignAccountTally,
	awsType string,
	pageBudget *int,
) (denials []optionalDenial, complete bool, err error) {
	accountID := strings.TrimSpace(identity.AccountID)
	// Posture stays claim-account scoped even with delegated-admin
	// emission on; the admission here only keeps admitted members out
	// of the skipped_foreign_account count.
	postureAdmission := delegatedAdmissionFromContext(ctx)
	if postureAdmission == nil && cfg.DelegatedAdmin.Enabled {
		postureAdmission = newDelegatedAdmission(cfg.DelegatedAdmin, 0)
		postureAdmission.bindClaim(accountID)
	}
	// The posture request stays limited to active findings for the account:
	// narrowing it would shrink the per-resource posture rollups.
	// ListFindingAggregations account totals use a separate call.
	filters := inspector2ActiveFindingFilters(accountID)
	if awsType = strings.TrimSpace(awsType); awsType != "" {
		filters.ResourceType = []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(awsType),
		}}
	}
	sortCriteria := inspector2SortCriteria()
	regionResource := "region:" + acc.region
	maxPages := cfg.effectiveMaxFindingPages()
	if pageBudget != nil {
		maxPages = *pageBudget
	}

	seenFindings := make(map[[16]byte]struct{})
	seenTokens := make(map[string]struct{})
	var nextToken *string

	for pages := 0; ; pages++ {
		if pages >= maxPages {
			acc.markFindingsTruncated("FINDINGS_PAGINATION_TRUNCATED")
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
				acc.markFindingsTruncated("FINDINGS_ACCESS_DENIED")
				denials = append(denials, newPermissionDenial("ListFindings", regionResource, "inspector2-findings-unavailable", code))
				break
			}
			return denials, false, fmt.Errorf("inspector2 list findings: %w", err)
		}
		acc.findingPages++
		if pageBudget != nil && *pageBudget > 0 {
			*pageBudget--
		}

		for _, item := range out.Findings {
			if postureAdmission != nil {
				if inspector2SkipPostureFinding(item, identity, accountID, postureAdmission, tally) {
					continue
				}
			} else if inspector2SkipForeignFinding(item, identity, accountID, tally) {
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

			// Fold only active findings into per-resource posture rollups.
			if inspector2FindingIsActive(item.Status) {
				acc.observeFinding(item)
			}
		}

		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			complete = true
			break
		}
		if _, dup := seenTokens[token]; dup {
			acc.markFindingsTruncated("FINDINGS_PAGINATION_TOKEN_CYCLE")
			denials = append(denials, newPaginationTokenCycleDenial("ListFindings", regionResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	return denials, complete, nil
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
