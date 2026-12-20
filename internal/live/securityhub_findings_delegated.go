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
)

// securityHubDelegatedHasAdditional is the exhausted-budget probe with
// delegated-admin collection on: any allowlisted account's finding
// proves more findings exist past the spent caps.
func securityHubDelegatedHasAdditional(
	ctx context.Context,
	client *awssecurityhub.Client,
	product, productResource string,
	filters *securityhubtypes.AwsSecurityFindingFilters,
	sortCriteria []securityhubtypes.SortCriterion,
	minSeverity string,
	admission *delegatedAdmission,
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
		if !admission.allowlisted(aws.ToString(item.AwsAccountId)) {
			continue
		}
		if !securityHubFindingMeetsMinSeverity(item, minSeverity) {
			continue
		}
		if strings.TrimSpace(aws.ToString(item.Id)) != "" {
			return true, nil, false, nil
		}
	}
	return strings.TrimSpace(aws.ToString(out.NextToken)) != "", nil, false, nil
}

// securityHubFindingFiltersDelegated is securityHubFindingFilters with
// the delegated-admin AwsAccountId filter: claim plus allowlisted
// members, or unfiltered past the filter limit / with no allowlist.
func securityHubFindingFiltersDelegated(product, claimAccount string, cfg SecurityHubFindingsConfig, now time.Time) *securityhubtypes.AwsSecurityFindingFilters {
	filters := securityHubFindingFilters(product, "", cfg, now)
	accounts, filtered := cfg.DelegatedAdmin.serverAccounts(claimAccount)
	filters.AwsAccountId = securityHubAccountFilters(accounts, filtered)
	return filters
}
