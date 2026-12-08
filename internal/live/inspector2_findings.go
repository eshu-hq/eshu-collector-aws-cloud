// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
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

func inspector2RegionFindings(
	ctx context.Context,
	client *awsinspector2.Client,
	region string,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	budget *findingBudget,
	now time.Time,
) ([]collector.SecurityFindingObservation, []optionalDenial, error) {
	if cfg.FindingsDisabled {
		return nil, nil, nil
	}
	if budget == nil {
		budget = newInspector2FindingBudget(cfg)
	}
	claimLimit, remainingClaim := budget.snapshot()
	filters := inspector2FindingFilters(cfg, now)
	sortCriteria := inspector2SortCriteria()
	regionResource := "region:" + region

	if remainingClaim <= 0 {
		hasMore, denials, err := inspector2HasAdditionalFindings(ctx, client, regionResource, filters, sortCriteria, cfg)
		if err != nil {
			return nil, nil, err
		}
		if hasMore {
			denials = append(denials, inspector2CapTruncatedDenial(region, claimLimit, claimLimit))
		}
		return nil, denials, nil
	}

	var denials []optionalDenial
	var findings []collector.SecurityFindingObservation
	seenDedup := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	var nextToken *string
	var capped bool
	var accessDenied bool

	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListFindings", regionResource, maxLivePaginationPages))
			break
		}
		remaining := remainingClaim - len(findings)
		if remaining <= 0 {
			break
		}
		pageSize := int32(inspector2ListFindingsPageSize)
		if remaining < inspector2ListFindingsPageSize {
			pageSize = int32(remaining + 1)
		}
		out, err := client.ListFindings(ctx, &awsinspector2.ListFindingsInput{
			FilterCriteria: filters,
			SortCriteria:   sortCriteria,
			MaxResults:     aws.Int32(pageSize),
			NextToken:      nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("ListFindings", regionResource, "inspector2-findings-unavailable", code))
				accessDenied = true
				break
			}
			return nil, nil, fmt.Errorf("inspector2 list findings: %w", err)
		}

		for _, item := range out.Findings {
			if !inspector2FindingMeetsFilters(item, cfg) {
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
				break
			}
			seenDedup[mapped.DedupKey] = struct{}{}
			findings = append(findings, mapped)
		}

		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if capped {
			break
		}
		if len(findings) >= remainingClaim {
			if token != "" {
				capped = true
			}
			break
		}
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListFindings", regionResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}

	budget.consume(len(findings))
	if capped && len(findings) > 0 && !accessDenied {
		denials = append(denials, inspector2CapTruncatedDenial(region, remainingClaim, claimLimit))
	}
	return findings, denials, nil
}

func inspector2HasAdditionalFindings(
	ctx context.Context,
	client *awsinspector2.Client,
	regionResource string,
	filters *inspectortypes.FilterCriteria,
	sortCriteria *inspectortypes.SortCriteria,
	cfg Inspector2FindingsConfig,
) (bool, []optionalDenial, error) {
	out, err := client.ListFindings(ctx, &awsinspector2.ListFindingsInput{
		FilterCriteria: filters,
		SortCriteria:   sortCriteria,
		MaxResults:     aws.Int32(1),
	})
	if err != nil {
		if code, denied := apiAccessDeniedCode(err); denied {
			return false, []optionalDenial{newPermissionDenial("ListFindings", regionResource, "inspector2-findings-unavailable", code)}, nil
		}
		return false, nil, fmt.Errorf("inspector2 list findings: %w", err)
	}
	for _, item := range out.Findings {
		if !inspector2FindingMeetsFilters(item, cfg) {
			continue
		}
		if strings.TrimSpace(aws.ToString(item.FindingArn)) != "" {
			return true, nil, nil
		}
	}
	return strings.TrimSpace(aws.ToString(out.NextToken)) != "", nil, nil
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

func inspector2FindingFilters(cfg Inspector2FindingsConfig, now time.Time) *inspectortypes.FilterCriteria {
	filters := &inspectortypes.FilterCriteria{
		FindingStatus: []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(string(inspectortypes.FindingStatusActive)),
		}},
	}
	if labels := securityHubMinSeverityFilterLabels(cfg.effectiveMinSeverity()); len(labels) > 0 {
		sevFilters := make([]inspectortypes.StringFilter, 0, len(labels))
		for _, label := range labels {
			sevFilters = append(sevFilters, inspectortypes.StringFilter{
				Comparison: inspectortypes.StringComparisonEquals,
				Value:      aws.String(label),
			})
		}
		filters.Severity = sevFilters
	}
	if cfg.LookbackDays > 0 {
		start := now.UTC().AddDate(0, 0, -cfg.LookbackDays)
		end := now.UTC()
		filters.UpdatedAt = []inspectortypes.DateFilter{{
			StartInclusive: &start,
			EndInclusive:   &end,
		}}
	}
	if cfg.FixAvailable != nil {
		val := string(inspectortypes.FixAvailableNo)
		if *cfg.FixAvailable {
			val = string(inspectortypes.FixAvailableYes)
		}
		filters.FixAvailable = []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(val),
		}}
	}
	return filters
}

func inspector2FindingMeetsFilters(f inspectortypes.Finding, cfg Inspector2FindingsConfig) bool {
	label, _ := inspector2SeverityLabelAndScore(f.Severity, f.InspectorScore)
	if securityHubSeverityRank(label) < securityHubSeverityRank(cfg.effectiveMinSeverity()) {
		return false
	}
	if cfg.FixAvailable != nil && f.FixAvailable != "" {
		if *cfg.FixAvailable {
			return f.FixAvailable == inspectortypes.FixAvailableYes
		}
		return f.FixAvailable == inspectortypes.FixAvailableNo
	}
	return true
}
