// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsta "github.com/aws/aws-sdk-go-v2/service/trustedadvisor"
	tatypes "github.com/aws/aws-sdk-go-v2/service/trustedadvisor/types"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/trustedadvisor"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const (
	trustedAdvisorRecommendationsPageSize = 100
	trustedAdvisorResourcesPageSize       = 200
)

func configureTrustedAdvisorLoader(registry map[string]Loader, cfg Config) map[string]Loader {
	taCfg := cfg.TrustedAdvisor
	return configureFindingLoader(registry, cfg.Services, catalog.ServiceTrustedAdvisor, func(ctx context.Context, awsCfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		return listTrustedAdvisorWithConfig(ctx, awsCfg, identity, taCfg)
	})
}

func listTrustedAdvisor(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
	return listTrustedAdvisorWithConfig(ctx, cfg, identity, defaultTrustedAdvisorConfig())
}

func listTrustedAdvisorWithConfig(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, taCfg TrustedAdvisorConfig) ([]collector.Record, error) {
	controlRegion := trustedAdvisorControlPlaneRegion(cfg.Region, identity.Partition, taCfg.ControlPlaneRegion)
	taAWS := cfg.Copy()
	taAWS.Region = controlRegion
	var client trustedadvisor.Client = awsta.NewFromConfig(taAWS)
	return listTrustedAdvisorWithClient(ctx, client, controlRegion, identity, taCfg)
}

func trustedAdvisorControlPlaneRegion(cfgRegion, partition, override string) string {
	if trimmed := strings.TrimSpace(override); trimmed != "" {
		return trimmed
	}
	switch partition {
	case "aws-us-gov":
		if strings.HasPrefix(cfgRegion, "us-gov-") {
			return cfgRegion
		}
		return "us-gov-west-1"
	case "aws-cn":
		if strings.HasPrefix(cfgRegion, "cn-") {
			return cfgRegion
		}
		return "cn-northwest-1"
	default:
		return "us-east-1"
	}
}

func listTrustedAdvisorWithClient(
	ctx context.Context,
	client trustedadvisor.Client,
	controlRegion string,
	identity VerifiedIdentity,
	taCfg TrustedAdvisorConfig,
) ([]collector.Record, error) {
	accountID := strings.TrimSpace(identity.AccountID)
	accountResource := "account:" + firstNonBlankString(accountID, controlRegion)

	recs, recDenials, err := listAllTrustedAdvisorRecommendations(ctx, client, accountResource, taCfg)
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, optionalReadDeniedFromSlice(recDenials)
	}

	sortTrustedAdvisorRecommendations(recs)

	denials := append([]optionalDenial(nil), recDenials...)
	records := make([]collector.Record, 0, len(recs))
	totalResources := 0
	maxTotalResources := taCfg.MaxResources
	if maxTotalResources <= 0 && !taCfg.ResourcesDisabled {
		maxTotalResources = defaultTrustedAdvisorMaxResources
	}
	stopResources := taCfg.ResourcesDisabled

	for _, rec := range recs {
		checkObs := mapTrustedAdvisorCheck(rec, controlRegion, identity)
		var resObs []collector.TrustedAdvisorResourceObservation

		if !stopResources && trustedAdvisorShouldListResources(rec, taCfg) {
			remaining := maxTotalResources - totalResources
			if remaining <= 0 {
				denials = append(denials, trustedAdvisorResourceCapDenial(accountResource, maxTotalResources))
				stopResources = true
			} else {
				perCheckCap := taCfg.MaxResourcesPerCheck
				if perCheckCap <= 0 {
					perCheckCap = defaultTrustedAdvisorMaxResourcesPerCheck
				}
				limit := min(perCheckCap, remaining)
				recID := firstNonBlankString(aws.ToString(rec.Arn), aws.ToString(rec.Id))
				listed, resDenials, halt, resErr := listTrustedAdvisorRecommendationResources(ctx, client, recID, checkObs, controlRegion, identity, taCfg, limit)
				if resErr != nil {
					return nil, resErr
				}
				resObs = listed
				totalResources += len(listed)
				denials = append(denials, resDenials...)
				if halt {
					stopResources = true
				}
			}
		}

		row := record(checkObs.RecommendationARN, catalog.ServiceTrustedAdvisor, controlRegion, checkObs.Name, "recommendation")
		row.TrustedAdvisorChecks = []collector.TrustedAdvisorCheckObservation{checkObs}
		row.TrustedAdvisorResources = resObs
		row.TypedOnly = true
		records = append(records, row)
	}

	return records, optionalReadDeniedFromSlice(denials)
}

func listAllTrustedAdvisorRecommendations(
	ctx context.Context,
	client trustedadvisor.Client,
	accountResource string,
	taCfg TrustedAdvisorConfig,
) ([]tatypes.RecommendationSummary, []optionalDenial, error) {
	maxChecks := taCfg.MaxChecks
	if maxChecks <= 0 {
		maxChecks = defaultTrustedAdvisorMaxChecks
	}
	pillarFilter := make(map[string]struct{}, len(taCfg.Pillars))
	for _, p := range taCfg.Pillars {
		pillarFilter[p] = struct{}{}
	}
	var singlePillar tatypes.RecommendationPillar
	if len(taCfg.Pillars) == 1 {
		singlePillar = tatypes.RecommendationPillar(taCfg.Pillars[0])
	}

	var recs []tatypes.RecommendationSummary
	var denials []optionalDenial
	seenIDs := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	var nextToken *string

	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListRecommendations", accountResource, maxLivePaginationPages))
			break
		}
		out, err := client.ListRecommendations(ctx, &awsta.ListRecommendationsInput{
			MaxResults: aws.Int32(trustedAdvisorRecommendationsPageSize),
			NextToken:  nextToken,
			Pillar:     singlePillar,
		})
		if err != nil {
			if denial, ok := classifyTrustedAdvisorDegradation("ListRecommendations", accountResource, err); ok {
				denials = append(denials, denial)
				return recs, denials, nil
			}
			return nil, nil, fmt.Errorf("trustedadvisor list recommendations: %w", err)
		}

		for _, rec := range out.RecommendationSummaries {
			if len(pillarFilter) > 0 && !recommendationMatchesPillars(rec, pillarFilter) {
				continue
			}
			key := firstNonBlankString(aws.ToString(rec.Arn), aws.ToString(rec.Id))
			if key == "" {
				continue
			}
			if _, dup := seenIDs[key]; dup {
				continue
			}
			if len(recs) >= maxChecks {
				denials = append(denials, trustedAdvisorCheckCapDenial(accountResource, maxChecks))
				return recs, denials, nil
			}
			seenIDs[key] = struct{}{}
			recs = append(recs, rec)
		}

		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListRecommendations", accountResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	return recs, denials, nil
}

func listTrustedAdvisorRecommendationResources(
	ctx context.Context,
	client trustedadvisor.Client,
	recommendationIdentifier string,
	check collector.TrustedAdvisorCheckObservation,
	controlRegion string,
	identity VerifiedIdentity,
	taCfg TrustedAdvisorConfig,
	limit int,
) ([]collector.TrustedAdvisorResourceObservation, []optionalDenial, bool, error) {
	if recommendationIdentifier == "" || limit <= 0 {
		return nil, nil, false, nil
	}
	resScope := "recommendation:" + firstNonBlankString(check.CheckID, recommendationIdentifier)
	var outList []collector.TrustedAdvisorResourceObservation
	var denials []optionalDenial
	seenIDs := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	var nextToken *string

	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListRecommendationResources", resScope, maxLivePaginationPages))
			break
		}
		pageSize := int32(trustedAdvisorResourcesPageSize)
		if taCfg.IncludeOKResources {
			if remaining := limit - len(outList); remaining > 0 && remaining < trustedAdvisorResourcesPageSize {
				pageSize = int32(remaining + 1)
			}
		}
		out, err := client.ListRecommendationResources(ctx, &awsta.ListRecommendationResourcesInput{
			RecommendationIdentifier: aws.String(recommendationIdentifier),
			MaxResults:               aws.Int32(pageSize),
			NextToken:                nextToken,
		})
		if err != nil {
			if denial, ok := classifyTrustedAdvisorDegradation("ListRecommendationResources", resScope, err); ok {
				denials = append(denials, denial)
				return outList, denials, true, nil
			}
			if isTrustedAdvisorResourceNotFound(err) {
				denials = append(denials, trustedAdvisorResourceNotFoundDenial(resScope))
				return outList, denials, false, nil
			}
			return nil, nil, false, fmt.Errorf("trustedadvisor list recommendation resources (%s): %w", check.CheckID, err)
		}

		for _, item := range out.RecommendationResourceSummaries {
			if !taCfg.IncludeOKResources && normalizeTrustedAdvisorResourceStatus(item.Status) == securityfindingv1.TrustedAdvisorStatusOK {
				continue
			}
			if firstNonBlankString(aws.ToString(item.Id), aws.ToString(item.Arn), aws.ToString(item.AwsResourceId)) == "" {
				continue
			}
			mapped, ok := mapTrustedAdvisorResource(item, check, controlRegion, identity)
			if !ok {
				continue
			}
			if _, dup := seenIDs[mapped.ResourceID]; dup {
				continue
			}
			if len(outList) >= limit {
				denials = append(denials, trustedAdvisorResourceCapDenial(resScope, limit))
				return outList, denials, false, nil
			}
			seenIDs[mapped.ResourceID] = struct{}{}
			outList = append(outList, mapped)
		}

		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if len(outList) >= limit {
			if token == "" {
				break
			}
			if taCfg.IncludeOKResources || check.ErrorCount+check.WarningCount > int64(limit) {
				denials = append(denials, trustedAdvisorResourceCapDenial(resScope, limit))
				return outList, denials, false, nil
			}
		}
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListRecommendationResources", resScope))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	return outList, denials, false, nil
}

func trustedAdvisorShouldListResources(rec tatypes.RecommendationSummary, taCfg TrustedAdvisorConfig) bool {
	if rec.ResourcesAggregates == nil {
		return true
	}
	agg := rec.ResourcesAggregates
	flagged := clampNonNegativeInt64(agg.ErrorCount) + clampNonNegativeInt64(agg.WarningCount)
	if flagged > 0 {
		return true
	}
	return taCfg.IncludeOKResources && clampNonNegativeInt64(agg.OkCount) > 0
}

func recommendationMatchesPillars(rec tatypes.RecommendationSummary, allowed map[string]struct{}) bool {
	for _, p := range rec.Pillars {
		if _, ok := allowed[strings.ToLower(strings.TrimSpace(string(p)))]; ok {
			return true
		}
	}
	return false
}

func sortTrustedAdvisorRecommendations(recs []tatypes.RecommendationSummary) {
	statusRank := func(s tatypes.RecommendationStatus) int {
		switch s {
		case tatypes.RecommendationStatusError:
			return 0
		case tatypes.RecommendationStatusWarning:
			return 1
		default:
			return 2
		}
	}
	slices.SortFunc(recs, func(a, b tatypes.RecommendationSummary) int {
		if c := cmp.Compare(statusRank(a.Status), statusRank(b.Status)); c != 0 {
			return c
		}
		return cmp.Compare(aws.ToString(a.Id), aws.ToString(b.Id))
	})
}

func classifyTrustedAdvisorDegradation(operation, resource string, err error) (optionalDenial, bool) {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return optionalDenial{}, false
	}
	code := strings.TrimSpace(apiErr.ErrorCode())
	switch code {
	case "SubscriptionRequiredException":
		return optionalDenial{
			operation:   operation,
			resource:    resource,
			effect:      "trustedadvisor-subscription-required",
			message:     fmt.Sprintf("%s requires AWS Business or Enterprise Support for %s; skipping Trusted Advisor collection", operation, resource),
			attributes:  map[string]any{"error_code": code},
			warningKind: awsv1.WarningKindServiceSkipped,
			errorClass:  awsv1.ErrorClassNotFound,
		}, true
	case "OptInRequired", "OptInRequiredException":
		return optionalDenial{
			operation:   operation,
			resource:    resource,
			effect:      "trustedadvisor-opt-in-required",
			message:     fmt.Sprintf("%s requires Trusted Advisor opt-in for %s; skipping Trusted Advisor collection", operation, resource),
			attributes:  map[string]any{"error_code": code},
			warningKind: awsv1.WarningKindServiceSkipped,
			errorClass:  awsv1.ErrorClassNotFound,
		}, true
	}
	if deniedCode, denied := apiAccessDeniedCode(err); denied {
		return newPermissionDenial(operation, resource, "trustedadvisor-unavailable", deniedCode), true
	}
	return optionalDenial{}, false
}

func isTrustedAdvisorResourceNotFound(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && strings.TrimSpace(apiErr.ErrorCode()) == "ResourceNotFoundException"
}

func trustedAdvisorCheckCapDenial(resource string, limit int) optionalDenial {
	return optionalDenial{
		operation:   "ListRecommendations",
		resource:    resource,
		effect:      "trustedadvisor-checks-cap-truncated",
		message:     fmt.Sprintf("ListRecommendations capped at %d check(s) for %s; remaining checks omitted", limit, resource),
		attributes:  map[string]any{"check_limit": limit},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}

func trustedAdvisorResourceNotFoundDenial(resource string) optionalDenial {
	return optionalDenial{
		operation:   "ListRecommendationResources",
		resource:    resource,
		effect:      "trustedadvisor-recommendation-not-found",
		message:     fmt.Sprintf("ListRecommendationResources returned ResourceNotFoundException for %s; remaining resources omitted", resource),
		attributes:  map[string]any{"error_code": "ResourceNotFoundException"},
		warningKind: awsv1.WarningKindServiceSkipped,
		errorClass:  awsv1.ErrorClassNotFound,
	}
}

func trustedAdvisorResourceCapDenial(resource string, limit int) optionalDenial {
	return optionalDenial{
		operation:   "ListRecommendationResources",
		resource:    resource,
		effect:      "trustedadvisor-resources-cap-truncated",
		message:     fmt.Sprintf("ListRecommendationResources capped at %d resource(s) for %s; remaining resources omitted", limit, resource),
		attributes:  map[string]any{"resource_limit": limit},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}
