// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsguardduty "github.com/aws/aws-sdk-go-v2/service/guardduty"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// guardDutyMaxSampleSkipPages bounds how many GetFindings batches that
// contained dropped sample findings one detector read may spend. It keeps a
// detector that holds only sample findings (and a server that ignored the
// sample criterion) from paging through every sample it ever generated.
const guardDutyMaxSampleSkipPages = 50

// guardDutyFindingCriteriaDelegated is guardDutyFindingCriteria with
// the delegated-admin account criterion: claim plus allowlisted
// members server side, or no accountId criterion (client-side
// admission) when the allowlist is empty. Archived statistics never
// use this builder and stay claim-account scoped.
func guardDutyFindingCriteriaDelegated(cfg GuardDutyFindingsConfig, claimAccount string, da DelegatedAdminFindingsConfig, now time.Time) *guarddutytypes.FindingCriteria {
	criteria := guardDutyFindingCriteria(cfg, "", now)
	if accounts, filtered := da.serverAccounts(claimAccount); filtered && len(accounts) > 0 {
		criteria.Criterion["accountId"] = guarddutytypes.Condition{Equals: accounts}
	}
	return criteria
}

func guardDutyFindingCriteria(cfg GuardDutyFindingsConfig, accountID string, now time.Time) *guarddutytypes.FindingCriteria {
	criterion := map[string]guarddutytypes.Condition{
		"service.archived": {Equals: []string{"false"}},
	}
	if !cfg.IncludeSampleFindings {
		// Sample findings (CreateSampleFindings) would otherwise spend the
		// MaxFindings cap on synthetic rows before any real finding is read.
		criterion[guardDutySampleCriterion] = guarddutytypes.Condition{NotEquals: []string{"true"}}
	}
	if strings.TrimSpace(accountID) != "" {
		criterion["accountId"] = guardDutyAccountCondition(accountID)
	}
	if cfg.MinSeverity != nil && *cfg.MinSeverity > 0 {
		floor := int64(math.Floor(*cfg.MinSeverity))
		criterion["severity"] = guarddutytypes.Condition{GreaterThanOrEqual: aws.Int64(floor)}
	}
	if cfg.LookbackDays > 0 {
		cutoff := now.UTC().AddDate(0, 0, -cfg.LookbackDays).UnixMilli()
		criterion["updatedAt"] = guarddutytypes.Condition{GreaterThanOrEqual: aws.Int64(cutoff)}
	}
	return &guarddutytypes.FindingCriteria{Criterion: criterion}
}

// guardDutyFindingLister issues ListFindings for one detector and owns the
// finding criteria for that read. AWS documents service.additionalInfo.sample
// as a ListFindings criterion, so it stays the default server-side filter. If
// a partition or API version rejects it with BadRequestException, the lister
// drops the criterion once, logs it, and keeps the client-side sample drop as
// the only filter instead of failing the region.
type guardDutyFindingLister struct {
	criteria     *guarddutytypes.FindingCriteria
	sortCriteria *guarddutytypes.SortCriteria
	fellBack     bool
}

func (l *guardDutyFindingLister) list(
	ctx context.Context,
	client *awsguardduty.Client,
	detectorID, region string,
	maxResults int32,
	nextToken *string,
) (*awsguardduty.ListFindingsOutput, error) {
	input := func() *awsguardduty.ListFindingsInput {
		return &awsguardduty.ListFindingsInput{
			DetectorId:      aws.String(detectorID),
			FindingCriteria: l.criteria,
			SortCriteria:    l.sortCriteria,
			MaxResults:      aws.Int32(maxResults),
			NextToken:       nextToken,
		}
	}
	out, err := client.ListFindings(ctx, input())
	if err == nil {
		return out, nil
	}
	var badRequest *guarddutytypes.BadRequestException
	// A rejected criterion fails the first page. A later page carries a token
	// bound to the old criteria, so changing criteria there would be wrong.
	if nextToken != nil || !errors.As(err, &badRequest) || !guardDutyCriteriaHasSample(l.criteria) {
		return nil, err
	}
	l.criteria = guardDutyCriteriaWithoutSample(l.criteria)
	l.fellBack = true
	loggerFromContext(ctx).WarnContext(ctx, "guardduty ListFindings rejected the sample criterion; retrying without it and dropping samples client-side",
		"detector_id", detectorID, "region", region, "criterion", guardDutySampleCriterion)
	return client.ListFindings(ctx, input())
}

func guardDutyCriteriaHasSample(criteria *guarddutytypes.FindingCriteria) bool {
	if criteria == nil {
		return false
	}
	_, ok := criteria.Criterion[guardDutySampleCriterion]
	return ok
}

func guardDutyCriteriaWithoutSample(criteria *guarddutytypes.FindingCriteria) *guarddutytypes.FindingCriteria {
	stripped := maps.Clone(criteria.Criterion)
	delete(stripped, guardDutySampleCriterion)
	return &guarddutytypes.FindingCriteria{Criterion: stripped}
}

// guardDutyDetectorHasAdditionalFindings reports whether a detector still has
// a finding past an exhausted claim budget. When the sample criterion was
// rejected, a listed id may be a sample, so the probe reads ids through
// GetFindings until it sees a non-sample finding or runs out of pages.
func guardDutyDetectorHasAdditionalFindings(
	ctx context.Context,
	client *awsguardduty.Client,
	detectorID, region string,
	criteria *guarddutytypes.FindingCriteria,
	sortCriteria *guarddutytypes.SortCriteria,
) (bool, []optionalDenial, error) {
	lister := &guardDutyFindingLister{criteria: criteria, sortCriteria: sortCriteria}
	out, err := lister.list(ctx, client, detectorID, region, 1, nil)
	if err != nil {
		if code, denied := apiAccessDeniedCode(err); denied {
			return false, []optionalDenial{newPermissionDenial("ListFindings", detectorID, "guardduty-findings-unavailable", code)}, nil
		}
		return false, nil, fmt.Errorf("guardduty list findings: %w", err)
	}
	ids := nonBlankFindingIDs(out.FindingIds)
	token := strings.TrimSpace(aws.ToString(out.NextToken))
	if !lister.fellBack {
		return len(ids) > 0 || token != "", nil, nil
	}
	return guardDutyProbeBeyondSamples(ctx, client, detectorID, region, lister, ids, token)
}

func guardDutyProbeBeyondSamples(
	ctx context.Context,
	client *awsguardduty.Client,
	detectorID, region string,
	lister *guardDutyFindingLister,
	ids []string,
	token string,
) (bool, []optionalDenial, error) {
	for page := 0; page < guardDutyMaxSampleSkipPages; page++ {
		if len(ids) > 0 {
			got, err := client.GetFindings(ctx, &awsguardduty.GetFindingsInput{
				DetectorId: aws.String(detectorID),
				FindingIds: ids,
			})
			if err != nil {
				if code, denied := apiAccessDeniedCode(err); denied {
					return false, []optionalDenial{newPermissionDenial("GetFindings", detectorID, "guardduty-findings-unavailable", code)}, nil
				}
				return false, nil, fmt.Errorf("guardduty get findings: %w", err)
			}
			for _, item := range got.Findings {
				if sample := guardDutySampleFlag(item); sample == nil || !*sample {
					return true, nil, nil
				}
			}
		}
		if token == "" {
			return false, nil, nil
		}
		next, err := lister.list(ctx, client, detectorID, region, guardDutyListFindingsPageSize, aws.String(token))
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				return false, []optionalDenial{newPermissionDenial("ListFindings", detectorID, "guardduty-findings-unavailable", code)}, nil
			}
			return false, nil, fmt.Errorf("guardduty list findings: %w", err)
		}
		ids = nonBlankFindingIDs(next.FindingIds)
		token = strings.TrimSpace(aws.ToString(next.NextToken))
	}
	// The page bound hit before the probe could prove the detector holds only
	// samples, so report that findings may remain rather than hide them.
	return true, nil, nil
}

func nonBlankFindingIDs(raw []string) []string {
	ids := make([]string, 0, len(raw))
	for _, id := range raw {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			ids = append(ids, trimmed)
		}
	}
	return ids
}

func guardDutySampleSkipTruncatedDenial(detectorID string, pages int) optionalDenial {
	return optionalDenial{
		operation:   "GetFindings",
		resource:    detectorID,
		effect:      "guardduty-sample-skip-truncated",
		message:     fmt.Sprintf("GuardDuty detector %s returned sample findings in %d batch(es); stopped reading before finding the remaining real findings", detectorID, pages),
		attributes:  map[string]any{"page_limit": pages},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}
