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
// delegated-admin collection on. It reports whether a claim-account
// finding exists past the spent caps (raising the claim cap denial);
// a member finding is counted on the tally instead, raising the
// delegated truncation denial rather than the claim one.
func securityHubDelegatedHasAdditional(
	ctx context.Context,
	client *awssecurityhub.Client,
	product, productResource string,
	filters *securityhubtypes.AwsSecurityFindingFilters,
	sortCriteria []securityhubtypes.SortCriterion,
	minSeverity string,
	admission *delegatedAdmission,
	tally *foreignAccountTally,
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
		if !securityHubFindingMeetsMinSeverity(item, minSeverity) {
			continue
		}
		if strings.TrimSpace(aws.ToString(item.Id)) == "" {
			continue
		}
		switch admission.classify(aws.ToString(item.AwsAccountId)) {
		case daClaim:
			return true, nil, false, nil
		case daMember:
			tally.dropMemberCap()
			return false, nil, false, nil
		case daExcess:
			tally.dropExcessAccount()
			return false, nil, false, nil
		case daForeign:
			continue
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
