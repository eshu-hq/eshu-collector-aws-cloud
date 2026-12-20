// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssecurityhub "github.com/aws/aws-sdk-go-v2/service/securityhub"
	securityhubtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const (
	securityHubGetFindingsPageSize = 100
	securityHubMaxTitleRunes       = 256
	securityHubMaxFindingTypeRunes = 512
)

func newSecurityHubFindingBudget(cfg SecurityHubFindingsConfig) *findingBudget {
	return newFindingBudget(cfg.FindingsDisabled, cfg.MaxFindings, defaultSecurityHubMaxFindings)
}

func configureSecurityHubLoader(registry map[string]Loader, cfg Config, now func() time.Time) map[string]Loader {
	findingsCfg := cfg.SecurityHubFindings
	findingsCfg.DelegatedAdmin = resolveDelegated(findingsCfg.DelegatedAdmin, cfg.DelegatedAdminFindings)
	budget := newSecurityHubFindingBudget(findingsCfg)
	load := Loader(func(ctx context.Context, awsCfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		return listSecurityHubWithBudget(ctx, awsCfg, identity, findingsCfg, budget, now())
	})
	if findingsCfg.DelegatedAdmin.Enabled {
		da := findingsCfg.DelegatedAdmin
		load = delegatedLoader(load, newDelegatedAdmission(da, da.memberCap(findingsCfg.MaxFindings, defaultSecurityHubMaxFindings)))
	}
	return configureFindingLoader(registry, cfg.Services, "securityhub", load)
}

func securityHubAllProductFindings(
	ctx context.Context,
	client *awssecurityhub.Client,
	region string,
	identity VerifiedIdentity,
	cfg SecurityHubFindingsConfig,
	budget *findingBudget,
	now time.Time,
	tally *foreignAccountTally,
) ([]collector.SecurityFindingObservation, []optionalDenial, error) {
	if cfg.FindingsDisabled {
		return nil, nil, nil
	}
	if budget == nil {
		budget = newSecurityHubFindingBudget(cfg)
	}
	da := cfg.DelegatedAdmin
	ctx, admission := ensureDelegatedAdmission(ctx, da, da.memberCap(cfg.MaxFindings, defaultSecurityHubMaxFindings), identity.AccountID)
	if admission != nil && tally != nil {
		tally.delegatedEnabled = true
	}
	// Spend from a fork and commit only after every product read succeeds: a
	// throttle on a later product fails the loader, and the end-of-pass retry
	// must start from the budget this attempt began with.
	claim := budget
	budget = claim.fork()
	perProductCap := cfg.effectiveMaxPerProduct()
	products := cfg.effectiveProducts()
	seenDedup := make(map[string]struct{})
	var findings []collector.SecurityFindingObservation
	var denials []optionalDenial

	for _, product := range products {
		prodFindings, prodDenials, accessDenied, err := securityHubProductFindings(
			ctx, client, product, region, identity, cfg, perProductCap, budget, seenDedup, now, tally, admission,
		)
		if err != nil {
			return nil, nil, err
		}
		findings = append(findings, prodFindings...)
		denials = append(denials, prodDenials...)
		if accessDenied {
			break
		}
	}
	claim.commit(budget)
	return findings, denials, nil
}

func securityHubProductFindings(
	ctx context.Context,
	client *awssecurityhub.Client,
	product, region string,
	identity VerifiedIdentity,
	cfg SecurityHubFindingsConfig,
	perProductCap int,
	budget *findingBudget,
	seenDedup map[string]struct{},
	now time.Time,
	tally *foreignAccountTally,
	admission *delegatedAdmission,
) ([]collector.SecurityFindingObservation, []optionalDenial, bool, error) {
	claimLimit, remainingClaim := budget.snapshot()
	filters := securityHubFindingFilters(product, identity.AccountID, cfg, now)
	if admission != nil {
		filters = securityHubFindingFiltersDelegated(product, identity.AccountID, cfg, now)
	}
	sortCriteria := securityHubSortCriteria()
	productResource := "product:" + product
	claimProductCap := min(perProductCap, remainingClaim)
	productCap := claimProductCap
	if admission != nil {
		productCap = saturatingMemberCapSum(claimProductCap, admission.maxMembers, min(perProductCap, admission.memberCap))
	}

	if productCap <= 0 {
		var hasMore, denied bool
		var denials []optionalDenial
		var err error
		if admission != nil {
			hasMore, denials, denied, err = securityHubDelegatedHasAdditional(ctx, client, product, productResource, filters, sortCriteria, cfg.MinSeverity, admission, tally)
		} else {
			hasMore, denials, denied, err = securityHubProductHasAdditionalFindings(ctx, client, product, productResource, identity.AccountID, filters, sortCriteria, cfg.MinSeverity)
		}
		if err != nil {
			return nil, nil, false, err
		}
		if hasMore {
			denials = append(denials, securityHubCapTruncatedDenial(product, region, claimLimit, claimLimit))
		}
		return nil, denials, denied, nil
	}
	var denials []optionalDenial
	var findings []collector.SecurityFindingObservation
	seenTokens := make(map[string]struct{})
	var nextToken *string
	var capped bool
	var claimCapped bool
	keptClaimProduct := 0
	keptMemberProduct := 0
	var accessDenied bool

	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("GetFindings", productResource, maxLivePaginationPages))
			break
		}
		remaining := productCap - len(findings)
		if remaining <= 0 {
			break
		}
		pageSize := int32(securityHubGetFindingsPageSize)
		if remaining < securityHubGetFindingsPageSize {
			pageSize = int32(remaining + 1)
		}
		out, err := client.GetFindings(ctx, &awssecurityhub.GetFindingsInput{
			Filters:      filters,
			SortCriteria: sortCriteria,
			MaxResults:   aws.Int32(pageSize),
			NextToken:    nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("GetFindings", productResource, "securityhub-findings-unavailable", code))
				accessDenied = true
				break
			}
			return nil, nil, false, fmt.Errorf("securityhub get findings (%s): %w", product, err)
		}

		for _, item := range out.Findings {
			var class daClass
			if admission != nil {
				class = admission.classify(aws.ToString(item.AwsAccountId))
				if class == daForeign {
					tally.skip()
					continue
				}
			} else if findingAccountIsForeign(aws.ToString(item.AwsAccountId), identity.AccountID) {
				tally.skip()
				continue
			}
			if !securityHubFindingMeetsMinSeverity(item, cfg.MinSeverity) {
				continue
			}
			mapped, ok := mapSecurityHubFinding(item, product, region, identity)
			if !ok {
				continue
			}
			if _, dup := seenDedup[mapped.DedupKey]; dup {
				continue
			}
			if admission != nil {
				// Caps run after severity/mapping/dedup so a member
				// finding at exact saturation is recorded on the
				// tally instead of silently lost to productCap.
				if class == daClaim {
					if keptClaimProduct >= claimProductCap {
						claimCapped = true
						continue
					}
					keptClaimProduct++
				} else if !admission.tryEmitMember(aws.ToString(item.AwsAccountId), region, product, perProductCap, tally) {
					continue
				} else {
					keptMemberProduct++
				}
			} else if len(findings) >= productCap {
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
		if admission != nil && token != "" && len(findings) >= productCap {
			if keptClaimProduct >= claimProductCap {
				claimCapped = true
			}
			if admission.memberCap > 0 && keptMemberProduct >= productCap-claimProductCap {
				tally.dropMemberCap()
			}
			break
		}
		if len(findings) >= productCap {
			if token != "" {
				capped = true
			}
			break
		}
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("GetFindings", productResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}

	if admission != nil {
		budget.consume(keptClaimProduct)
		// A claim finding dropped to an already-spent claim cap warns
		// even when this product kept none: with member findings
		// surviving, a silent drop would read as a complete snapshot.
		// Member-only saturation warns through the delegated denial.
		if claimCapped && !accessDenied {
			limitForWarning := claimProductCap
			if limitForWarning <= 0 {
				limitForWarning = claimLimit
			}
			denials = append(denials, securityHubCapTruncatedDenial(product, region, limitForWarning, claimLimit))
		}
	} else {
		budget.consume(len(findings))
		if capped && len(findings) > 0 && !accessDenied {
			denials = append(denials, securityHubCapTruncatedDenial(product, region, productCap, claimLimit))
		}
	}
	return findings, denials, accessDenied, nil
}

func securityHubProductHasAdditionalFindings(
	ctx context.Context,
	client *awssecurityhub.Client,
	product, productResource, accountID string,
	filters *securityhubtypes.AwsSecurityFindingFilters,
	sortCriteria []securityhubtypes.SortCriterion,
	minSeverity string,
) (bool, []optionalDenial, bool, error) {
	out, err := client.GetFindings(ctx, &awssecurityhub.GetFindingsInput{
		Filters:      filters,
		SortCriteria: sortCriteria,
		MaxResults:   aws.Int32(1),
	})
	if err != nil {
		if code, denied := apiAccessDeniedCode(err); denied {
			return false, []optionalDenial{newPermissionDenial("GetFindings", productResource, "securityhub-findings-unavailable", code)}, true, nil
		}
		return false, nil, false, fmt.Errorf("securityhub get findings (%s): %w", product, err)
	}
	for _, item := range out.Findings {
		if findingAccountIsForeign(aws.ToString(item.AwsAccountId), accountID) {
			continue
		}
		if !securityHubFindingMeetsMinSeverity(item, minSeverity) {
			continue
		}
		if strings.TrimSpace(aws.ToString(item.Id)) != "" {
			return true, nil, false, nil
		}
	}
	// An empty (or fully filtered) probe page with a NextToken still
	// proves more findings exist beyond the spent claim budget.
	return strings.TrimSpace(aws.ToString(out.NextToken)) != "", nil, false, nil
}

func securityHubCapTruncatedDenial(product, region string, limit, claimLimit int) optionalDenial {
	return optionalDenial{
		operation:   "GetFindings",
		resource:    "product:" + product,
		effect:      "securityhub-findings-cap-truncated",
		message:     fmt.Sprintf("GetFindings capped at %d finding(s) for product %s in %s; remaining findings omitted", limit, product, region),
		attributes:  map[string]any{"finding_limit": limit, "claim_finding_limit": claimLimit, "product_name": product},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}

func securityHubSortCriteria() []securityhubtypes.SortCriterion {
	return []securityhubtypes.SortCriterion{
		{Field: aws.String("SeverityNormalized"), SortOrder: securityhubtypes.SortOrderDescending},
		{Field: aws.String("UpdatedAt"), SortOrder: securityhubtypes.SortOrderDescending},
	}
}

func securityHubFindingFilters(product, accountID string, cfg SecurityHubFindingsConfig, now time.Time) *securityhubtypes.AwsSecurityFindingFilters {
	filters := &securityhubtypes.AwsSecurityFindingFilters{
		RecordState: []securityhubtypes.StringFilter{{
			Comparison: securityhubtypes.StringFilterComparisonEquals,
			Value:      aws.String(securityfindingv1.RecordStateActive),
		}},
		WorkflowStatus: []securityhubtypes.StringFilter{
			{Comparison: securityhubtypes.StringFilterComparisonEquals, Value: aws.String(securityfindingv1.WorkflowStatusNew)},
			{Comparison: securityhubtypes.StringFilterComparisonEquals, Value: aws.String(securityfindingv1.WorkflowStatusNotified)},
		},
		ProductName: []securityhubtypes.StringFilter{{
			Comparison: securityhubtypes.StringFilterComparisonEquals,
			Value:      aws.String(product),
		}},
		AwsAccountId: securityHubAccountFilter(accountID),
	}
	if labels := securityHubMinSeverityFilterLabels(cfg.MinSeverity); len(labels) > 0 {
		sevFilters := make([]securityhubtypes.StringFilter, 0, len(labels))
		for _, label := range labels {
			sevFilters = append(sevFilters, securityhubtypes.StringFilter{
				Comparison: securityhubtypes.StringFilterComparisonEquals,
				Value:      aws.String(label),
			})
		}
		filters.SeverityLabel = sevFilters
	}
	if cfg.LookbackDays > 0 {
		start := now.UTC().AddDate(0, 0, -cfg.LookbackDays).Format(time.RFC3339)
		end := now.UTC().Format(time.RFC3339)
		filters.UpdatedAt = []securityhubtypes.DateFilter{{
			Start: aws.String(start),
			End:   aws.String(end),
		}}
	}
	return filters
}

func securityHubMinSeverityFilterLabels(minSeverity string) []string {
	switch minSeverity {
	case securityfindingv1.SeverityLabelCritical:
		return []string{securityfindingv1.SeverityLabelCritical}
	case securityfindingv1.SeverityLabelHigh:
		return []string{securityfindingv1.SeverityLabelHigh, securityfindingv1.SeverityLabelCritical}
	case securityfindingv1.SeverityLabelMedium:
		return []string{securityfindingv1.SeverityLabelMedium, securityfindingv1.SeverityLabelHigh, securityfindingv1.SeverityLabelCritical}
	case securityfindingv1.SeverityLabelLow:
		return []string{securityfindingv1.SeverityLabelLow, securityfindingv1.SeverityLabelMedium, securityfindingv1.SeverityLabelHigh, securityfindingv1.SeverityLabelCritical}
	case securityfindingv1.SeverityLabelInformational:
		return []string{
			securityfindingv1.SeverityLabelInformational,
			securityfindingv1.SeverityLabelLow,
			securityfindingv1.SeverityLabelMedium,
			securityfindingv1.SeverityLabelHigh,
			securityfindingv1.SeverityLabelCritical,
		}
	default:
		return nil
	}
}

func securityHubSeverityRank(label string) int {
	switch label {
	case securityfindingv1.SeverityLabelCritical:
		return 4
	case securityfindingv1.SeverityLabelHigh:
		return 3
	case securityfindingv1.SeverityLabelMedium:
		return 2
	case securityfindingv1.SeverityLabelLow:
		return 1
	default:
		return 0
	}
}

func securityHubFindingMeetsMinSeverity(f securityhubtypes.AwsSecurityFinding, minSeverity string) bool {
	if minSeverity == "" {
		return true
	}
	label, _ := securityHubSeverityLabelAndScore(f.Severity)
	return securityHubSeverityRank(label) >= securityHubSeverityRank(minSeverity)
}

func mapSecurityHubFinding(f securityhubtypes.AwsSecurityFinding, queryProduct, region string, identity VerifiedIdentity) (collector.SecurityFindingObservation, bool) {
	findingID := strings.TrimSpace(aws.ToString(f.Id))
	if findingID == "" {
		return collector.SecurityFindingObservation{}, false
	}

	productName := securityHubProductName(f, queryProduct)
	findingType := firstNonBlankString(compactNonEmptyStrings(f.Types...)...)
	findingType = sanitizeBoundedText(firstNonBlankString(findingType, aws.ToString(f.GeneratorId), productName, "SecurityHubFinding"), securityHubMaxFindingTypeRunes)
	if findingType == "" {
		return collector.SecurityFindingObservation{}, false
	}

	findingRegion := firstNonBlankString(aws.ToString(f.Region), region)
	findingAccount := firstNonBlankString(aws.ToString(f.AwsAccountId), identity.AccountID)
	partition := firstNonBlankString(identity.Partition, partitionForRegion(findingRegion))

	findingARN := ""
	if strings.HasPrefix(findingID, "arn:") {
		findingARN = findingID
	}

	sevLabel, sevScore := securityHubSeverityLabelAndScore(f.Severity)
	actionType, actionSummary, actorSummary := securityHubActionAndActor(f, partition, findingAccount)
	affected, fallbackActor := securityHubAffectedResources(f, partition, findingRegion, findingAccount)
	actorSummary = mergeSecurityHubActors(actorSummary, fallbackActor)

	return collector.SecurityFindingObservation{
		Boundary: collector.Boundary{
			AccountID:   findingAccount,
			Region:      findingRegion,
			ServiceKind: catalog.ServiceSecurityHub,
		},
		Provider:          "aws",
		SourceService:     catalog.ServiceSecurityHub,
		ProductName:       productName,
		FindingID:         findingID,
		FindingARN:        findingARN,
		DetectorID:        guardDutyDetectorIDFromFindingID(findingID),
		DedupKey:          findingID,
		Category:          securityHubFindingCategory(productName),
		FindingType:       findingType,
		Title:             sanitizeBoundedText(aws.ToString(f.Title), securityHubMaxTitleRunes),
		SeverityScore:     sevScore,
		SeverityLabel:     sevLabel,
		RecordState:       securityHubRecordState(f.RecordState),
		WorkflowStatus:    securityHubWorkflowStatus(f),
		FirstSeenAt:       normalizeGuardDutyTimestamp(f.FirstObservedAt, f.CreatedAt),
		LastSeenAt:        normalizeGuardDutyTimestamp(f.LastObservedAt, f.UpdatedAt),
		ActionType:        actionType,
		ActionSummary:     actionSummary,
		ActorSummary:      actorSummary,
		AffectedResources: affected,
		ConsoleURL:        securityHubFindingConsoleURL(partition, findingRegion, findingID),
		SourceRecordID:    findingID,
	}, true
}

func mergeSecurityHubActors(primary, fallback *securityfindingv1.ActorSummary) *securityfindingv1.ActorSummary {
	if primary == nil {
		return fallback
	}
	if fallback == nil {
		return primary
	}
	merged := *primary
	if merged.PrincipalARN == nil && fallback.PrincipalARN != nil {
		merged.PrincipalARN = fallback.PrincipalARN
	}
	if merged.AccessKeyID == nil && fallback.AccessKeyID != nil {
		merged.AccessKeyID = fallback.AccessKeyID
	}
	if fallback.PrincipalType != nil && (merged.PrincipalType == nil || strings.EqualFold(*merged.PrincipalType, "remoteip") || strings.EqualFold(*merged.PrincipalType, "remote ip")) {
		merged.PrincipalType = fallback.PrincipalType
	}
	return &merged
}
