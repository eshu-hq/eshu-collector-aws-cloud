// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsguardduty "github.com/aws/aws-sdk-go-v2/service/guardduty"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func listGuardDuty(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
	return listGuardDutyWithConfig(ctx, cfg, identity, defaultGuardDutyFindingsConfig(), time.Now().UTC())
}

func listGuardDutyWithConfig(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, findingsCfg GuardDutyFindingsConfig, now time.Time) ([]collector.Record, error) {
	return listGuardDutyWithBudget(ctx, cfg, identity, findingsCfg, newGuardDutyFindingBudget(findingsCfg), now)
}

func listGuardDutyWithBudget(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, findingsCfg GuardDutyFindingsConfig, budget *findingBudget, now time.Time) ([]collector.Record, error) {
	client := awsguardduty.NewFromConfig(cfg)
	region := cfg.Region
	tally := foreignAccountTallyFrom(ctx)
	if findingsCfg.FindingsDisabled {
		tally.findingsDisabled = true
	}
	var denials []optionalDenial
	var detectorIDs []string
	if budget == nil {
		budget = newGuardDutyFindingBudget(findingsCfg)
	}
	// Spend from a fork and commit only after every detector read succeeds: a
	// throttle on a later detector fails the loader, and the end-of-pass retry
	// must start from the budget this attempt began with.
	claim := budget
	budget = claim.fork()

	var nextToken *string
	seenTokens := make(map[string]struct{})
	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListDetectors", "region:"+region, maxLivePaginationPages))
			break
		}
		out, err := client.ListDetectors(ctx, &awsguardduty.ListDetectorsInput{
			MaxResults: aws.Int32(50),
			NextToken:  nextToken,
		})
		if err != nil {
			return nil, fmt.Errorf("guardduty list detectors: %w", err)
		}
		detectorIDs = append(detectorIDs, out.DetectorIds...)
		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListDetectors", "region:"+region))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}

	records := make([]collector.Record, 0, len(detectorIDs))
	for _, rawID := range detectorIDs {
		detectorID := strings.TrimSpace(rawID)
		if detectorID == "" {
			continue
		}
		arn := guardDutyDetectorARN(identity, region, detectorID)
		attrs := make(map[string]any)
		var state string
		var tags map[string]string

		detOut, err := client.GetDetector(ctx, &awsguardduty.GetDetectorInput{
			DetectorId: aws.String(detectorID),
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("GetDetector", detectorID, "guardduty-detector-details-unavailable", code))
			} else {
				return nil, fmt.Errorf("guardduty get detector: %w", err)
			}
		} else {
			state = strings.TrimSpace(string(detOut.Status))
			if state != "" {
				attrs["status"] = state
			}
			if freq := strings.TrimSpace(string(detOut.FindingPublishingFrequency)); freq != "" {
				attrs["finding_publishing_frequency"] = freq
			}
			if len(detOut.Tags) > 0 {
				tags = detOut.Tags
			}
		}

		destARNs, destTypes, destDenials, err := guardDutyPublishingDestinations(ctx, client, detectorID)
		if err != nil {
			return nil, err
		}
		denials = append(denials, destDenials...)
		if len(destARNs) > 0 {
			attrs["publishing_destination_arns"] = destARNs
		}
		if len(destTypes) > 0 {
			attrs["publishing_destination_types"] = destTypes
		}

		var findings []collector.SecurityFindingObservation
		if !findingsCfg.FindingsDisabled {
			var findingDenials []optionalDenial
			findings, findingDenials, err = guardDutyDetectorFindings(ctx, client, detectorID, region, identity, findingsCfg, budget, now, tally)
			if err != nil {
				return nil, err
			}
			denials = append(denials, findingDenials...)

			archivedByType, totalArchived, hasArchivedStats, statsDenials, statsErr := guardDutyArchivedFindingCounts(ctx, client, detectorID, identity.AccountID)
			if statsErr != nil {
				return nil, statsErr
			}
			denials = append(denials, statsDenials...)
			if hasArchivedStats {
				attrs["archived_finding_count"] = totalArchived
				if len(archivedByType) > 0 {
					attrs["archived_counts_by_type"] = archivedByType
				}
			}
		}

		row := record(detectorID, "guardduty", region, detectorID, "detector")
		row.Resource = &collector.LiveResource{
			Region:             region,
			ServiceKind:        "guardduty",
			ResourceType:       awsv1.ResourceTypeGuardDutyDetector,
			ResourceID:         detectorID,
			Name:               detectorID,
			ARN:                arn,
			State:              state,
			Tags:               tags,
			Attributes:         attrs,
			CorrelationAnchors: compactNonEmptyStrings(detectorID, arn),
			SourceRecordID:     detectorID,
		}
		row.SecurityFindings = findings
		row.TypedOnly = true
		records = append(records, row)
	}
	denials = appendDelegatedTruncationDenial(denials, "ListFindings", "region:"+region, tally)
	claim.commit(budget)
	return records, optionalReadDeniedFromSlice(denials)
}

func guardDutyDetectorARN(identity VerifiedIdentity, region, detectorID string) string {
	if strings.TrimSpace(identity.AccountID) == "" || strings.TrimSpace(identity.Partition) == "" {
		return ""
	}
	return "arn:" + identity.Partition + ":guardduty:" + region + ":" + identity.AccountID + ":detector/" + detectorID
}

func guardDutyPublishingDestinations(ctx context.Context, client *awsguardduty.Client, detectorID string) ([]string, []string, []optionalDenial, error) {
	var denials []optionalDenial
	var destIDs []string
	var nextToken *string
	seenTokens := make(map[string]struct{})
	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListPublishingDestinations", detectorID, maxLivePaginationPages))
			break
		}
		out, err := client.ListPublishingDestinations(ctx, &awsguardduty.ListPublishingDestinationsInput{
			DetectorId: aws.String(detectorID),
			MaxResults: aws.Int32(50),
			NextToken:  nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("ListPublishingDestinations", detectorID, "guardduty-destinations-unavailable", code))
				return nil, nil, denials, nil
			}
			return nil, nil, nil, fmt.Errorf("guardduty list publishing destinations: %w", err)
		}
		for _, dest := range out.Destinations {
			id := strings.TrimSpace(aws.ToString(dest.DestinationId))
			if id != "" {
				destIDs = append(destIDs, id)
			}
		}
		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListPublishingDestinations", detectorID))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}

	var arns []string
	var types []string
	for _, destID := range destIDs {
		desc, err := client.DescribePublishingDestination(ctx, &awsguardduty.DescribePublishingDestinationInput{
			DetectorId:    aws.String(detectorID),
			DestinationId: aws.String(destID),
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("DescribePublishingDestination", detectorID+"/"+destID, "guardduty-destination-detail-unavailable", code))
				continue
			}
			return nil, nil, nil, fmt.Errorf("guardduty describe publishing destination: %w", err)
		}
		if desc.DestinationProperties != nil {
			arns = append(arns, aws.ToString(desc.DestinationProperties.DestinationArn))
		}
		types = append(types, string(desc.DestinationType))
	}
	return compactNonEmptyStrings(arns...), compactNonEmptyStrings(types...), denials, nil
}
