// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssecurityhub "github.com/aws/aws-sdk-go-v2/service/securityhub"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const securityHubListPageSize = 100

func listSecurityHub(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
	return listSecurityHubWithConfig(ctx, cfg, identity, defaultSecurityHubFindingsConfig(), time.Now().UTC())
}

func listSecurityHubWithConfig(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, findingsCfg SecurityHubFindingsConfig, now time.Time) ([]collector.Record, error) {
	return listSecurityHubWithBudget(ctx, cfg, identity, findingsCfg, newSecurityHubFindingBudget(findingsCfg), now)
}

func listSecurityHubWithBudget(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, findingsCfg SecurityHubFindingsConfig, budget *findingBudget, now time.Time) ([]collector.Record, error) {
	client := awssecurityhub.NewFromConfig(cfg)
	region := cfg.Region
	tally := foreignAccountTallyFrom(ctx)
	if findingsCfg.FindingsDisabled {
		tally.findingsDisabled = true
	}

	hubOut, err := client.DescribeHub(ctx, &awssecurityhub.DescribeHubInput{})
	if err != nil {
		if code, skipped := isSecurityHubNotSubscribedError(err); skipped {
			return nil, &optionalReadDenied{denials: []optionalDenial{{
				operation:   "DescribeHub",
				resource:    "region:" + region,
				effect:      "securityhub-not-subscribed",
				message:     fmt.Sprintf("Security Hub is not subscribed in %s; skipping Security Hub collection", region),
				attributes:  map[string]any{"error_code": code},
				warningKind: awsv1.WarningKindServiceSkipped,
				errorClass:  awsv1.ErrorClassNotFound,
			}}}
		}
		return nil, fmt.Errorf("securityhub describe hub: %w", err)
	}

	hubARN := strings.TrimSpace(aws.ToString(hubOut.HubArn))
	resourceID := firstNonBlankString(hubARN, "securityhub/"+region+"/hub")
	hubName := firstNonBlankString(securityHubNameFromARN(hubARN), resourceID)

	attrs := make(map[string]any)
	if hubARN != "" {
		attrs["hub_arn"] = hubARN
	}
	if subscribedAt := normalizeGuardDutyTimestamp(hubOut.SubscribedAt); subscribedAt != "" {
		attrs["subscribed_at"] = subscribedAt
	} else if rawSub := strings.TrimSpace(aws.ToString(hubOut.SubscribedAt)); rawSub != "" {
		attrs["subscribed_at"] = rawSub
	}
	if hubOut.AutoEnableControls != nil {
		attrs["auto_enable_controls"] = *hubOut.AutoEnableControls
	}
	if gen := strings.TrimSpace(string(hubOut.ControlFindingGenerator)); gen != "" {
		attrs["control_finding_generator"] = gen
	}

	var denials []optionalDenial

	standardARNs, stdDenials, err := securityHubEnabledStandards(ctx, client, resourceID)
	if err != nil {
		return nil, err
	}
	denials = append(denials, stdDenials...)
	if len(standardARNs) > 0 {
		attrs["enabled_standard_arns"] = standardARNs
	}

	productARNs, prodDenials, err := securityHubEnabledProducts(ctx, client, resourceID)
	if err != nil {
		return nil, err
	}
	denials = append(denials, prodDenials...)
	if len(productARNs) > 0 {
		attrs["product_subscription_arns"] = productARNs
	}

	var findings []collector.SecurityFindingObservation
	if !findingsCfg.FindingsDisabled {
		var findingDenials []optionalDenial
		findings, findingDenials, err = securityHubAllProductFindings(ctx, client, region, identity, findingsCfg, budget, now, tally)
		if err != nil {
			return nil, err
		}
		denials = append(denials, findingDenials...)
		denials = appendDelegatedTruncationDenial(denials, "GetFindings", "region:"+region, tally)
	}

	row := record(hubARN, catalog.ServiceSecurityHub, region, hubName, "hub")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        catalog.ServiceSecurityHub,
		ResourceType:       catalog.ResourceTypeSecurityHubHub,
		ResourceID:         resourceID,
		Name:               hubName,
		ARN:                hubARN,
		State:              "ENABLED",
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(resourceID, hubARN),
		SourceRecordID:     resourceID,
	}
	row.SecurityFindings = findings
	row.TypedOnly = true

	return []collector.Record{row}, optionalReadDeniedFromSlice(denials)
}

func securityHubEnabledStandards(ctx context.Context, client *awssecurityhub.Client, hubResourceID string) ([]string, []optionalDenial, error) {
	var denials []optionalDenial
	var standardARNs []string
	var nextToken *string
	seenTokens := make(map[string]struct{})
	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("GetEnabledStandards", hubResourceID, maxLivePaginationPages))
			break
		}
		out, err := client.GetEnabledStandards(ctx, &awssecurityhub.GetEnabledStandardsInput{
			MaxResults: aws.Int32(securityHubListPageSize),
			NextToken:  nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("GetEnabledStandards", hubResourceID, "securityhub-standards-unavailable", code))
				return nil, denials, nil
			}
			return nil, nil, fmt.Errorf("securityhub get enabled standards: %w", err)
		}
		for _, sub := range out.StandardsSubscriptions {
			if arn := strings.TrimSpace(aws.ToString(sub.StandardsArn)); arn != "" {
				standardARNs = append(standardARNs, arn)
			}
		}
		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("GetEnabledStandards", hubResourceID))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	return compactNonEmptyStrings(standardARNs...), denials, nil
}

func securityHubEnabledProducts(ctx context.Context, client *awssecurityhub.Client, hubResourceID string) ([]string, []optionalDenial, error) {
	var denials []optionalDenial
	var productARNs []string
	var nextToken *string
	seenTokens := make(map[string]struct{})
	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListEnabledProductsForImport", hubResourceID, maxLivePaginationPages))
			break
		}
		out, err := client.ListEnabledProductsForImport(ctx, &awssecurityhub.ListEnabledProductsForImportInput{
			MaxResults: aws.Int32(securityHubListPageSize),
			NextToken:  nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("ListEnabledProductsForImport", hubResourceID, "securityhub-products-unavailable", code))
				return nil, denials, nil
			}
			return nil, nil, fmt.Errorf("securityhub list enabled products for import: %w", err)
		}
		productARNs = append(productARNs, out.ProductSubscriptions...)
		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListEnabledProductsForImport", hubResourceID))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	return compactNonEmptyStrings(productARNs...), denials, nil
}

func isSecurityHubNotSubscribedError(err error) (string, bool) {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return "", false
	}
	code := strings.TrimSpace(apiErr.ErrorCode())
	switch code {
	case "InvalidAccessException", "ResourceNotFoundException":
		return code, true
	default:
		return "", false
	}
}

func securityHubNameFromARN(hubARN string) string {
	if idx := strings.LastIndex(hubARN, ":hub/"); idx >= 0 {
		return strings.TrimSpace(hubARN[idx+len(":hub/"):])
	}
	return ""
}
