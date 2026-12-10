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
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func listInspector2(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
	return listInspector2WithConfig(ctx, cfg, identity, defaultInspector2FindingsConfig(), time.Now().UTC())
}

func listInspector2WithConfig(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, findingsCfg Inspector2FindingsConfig, now time.Time) ([]collector.Record, error) {
	return listInspector2WithBudget(ctx, cfg, identity, findingsCfg, newInspector2FindingBudget(findingsCfg), now)
}

func listInspector2WithBudget(ctx context.Context, cfg aws.Config, identity VerifiedIdentity, findingsCfg Inspector2FindingsConfig, budget *findingBudget, now time.Time) ([]collector.Record, error) {
	client := awsinspector2.NewFromConfig(cfg)
	region := cfg.Region
	accountID := strings.TrimSpace(identity.AccountID)
	tally := &foreignAccountTally{}
	defer logForeignAccountSkips(ctx, "inspector2", region, identity.AccountID, tally)
	accountResource := "account:" + firstNonBlankString(accountID, region)

	statusIn := &awsinspector2.BatchGetAccountStatusInput{}
	if accountID != "" {
		statusIn.AccountIds = []string{accountID}
	}
	statusOut, err := client.BatchGetAccountStatus(ctx, statusIn)
	if err != nil {
		if code, skipped := isInspector2UnsubscribedError(err); skipped {
			return nil, &optionalReadDenied{denials: []optionalDenial{{
				operation:   "BatchGetAccountStatus",
				resource:    "region:" + region,
				effect:      "inspector2-not-subscribed",
				message:     fmt.Sprintf("Inspector v2 is not enabled in %s; skipping Inspector v2 collection", region),
				attributes:  map[string]any{"error_code": code},
				warningKind: awsv1.WarningKindServiceSkipped,
				errorClass:  awsv1.ErrorClassNotFound,
			}}}
		}
		if code, denied := apiAccessDeniedCode(err); denied {
			return nil, &optionalReadDenied{denials: []optionalDenial{
				newPermissionDenial("BatchGetAccountStatus", accountResource, "inspector2-account-status-unavailable", code),
			}}
		}
		return nil, fmt.Errorf("inspector2 batch get account status: %w", err)
	}

	acctState, failedAcct := selectInspector2AccountState(statusOut, accountID)
	if acctState == nil && failedAcct != nil {
		if failedAcct.ErrorCode == inspectortypes.ErrorCodeAccessDenied {
			return nil, &optionalReadDenied{denials: []optionalDenial{
				newPermissionDenial("BatchGetAccountStatus", accountResource, "inspector2-account-status-unavailable", string(failedAcct.ErrorCode)),
			}}
		}
		if failedAcct.Status != inspectortypes.StatusDisabled &&
			failedAcct.Status != inspectortypes.StatusDisabling &&
			failedAcct.ErrorCode != inspectortypes.ErrorCodeResourceNotFound {
			return nil, fmt.Errorf("inspector2 account status failed (%s)", failedAcct.ErrorCode)
		}
	}

	attrs := make(map[string]any)
	if accountID != "" {
		attrs["account_id"] = accountID
	}

	var rawStatus string
	if acctState != nil {
		if acctState.State != nil {
			rawStatus = strings.TrimSpace(string(acctState.State.Status))
		}
		enabledFeatures, scanFeatures := extractInspector2ScanFeatures(acctState.ResourceState)
		if len(enabledFeatures) > 0 {
			attrs["enabled_features"] = enabledFeatures
		}
		if len(scanFeatures) > 0 {
			attrs["scan_features"] = scanFeatures
		}
	} else {
		rawStatus = string(inspectortypes.StatusDisabled)
		if failedAcct != nil && failedAcct.ErrorCode != "" {
			attrs["error_code"] = string(failedAcct.ErrorCode)
		}
	}

	disabled := rawStatus == string(inspectortypes.StatusDisabled) ||
		rawStatus == string(inspectortypes.StatusDisabling) ||
		rawStatus == ""
	resourceStateStr := rawStatus
	if disabled {
		resourceStateStr = string(inspectortypes.StatusDisabled)
		if rawStatus == "" {
			rawStatus = string(inspectortypes.StatusDisabled)
		}
	}
	attrs["status"] = rawStatus

	var denials []optionalDenial
	var findings []collector.SecurityFindingObservation
	var postures []collector.VulnerabilityPostureObservation
	if !disabled {
		aggDenials, aggErr := inspector2FindingAggregations(ctx, client, accountID, accountResource, attrs)
		if aggErr != nil {
			return nil, aggErr
		}
		denials = append(denials, aggDenials...)

		acc := newInspector2PostureAccumulator(region, identity)
		covDenials, covErr := acc.seedFromCoverage(ctx, client, findingsCfg)
		if covErr != nil {
			return nil, covErr
		}
		denials = append(denials, covDenials...)

		var findingDenials []optionalDenial
		findings, findingDenials, err = inspector2StreamFindings(ctx, client, region, identity, findingsCfg, budget, acc, now, tally)
		if err != nil {
			return nil, err
		}
		denials = append(denials, findingDenials...)
		postures = dropForeignAccountPostures(acc.observations(now), accountID, tally)
	}

	resourceID := firstNonBlankString(inspector2AccountResourceID(region, accountID), "inspector2/"+region+"/account")
	name := firstNonBlankString(accountID, resourceID)
	row := record("", catalog.ServiceInspector2, region, name, "account")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        catalog.ServiceInspector2,
		ResourceType:       catalog.ResourceTypeInspector2Account,
		ResourceID:         resourceID,
		Name:               name,
		State:              resourceStateStr,
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(resourceID, accountID),
		SourceRecordID:     resourceID,
	}
	row.SecurityFindings = findings
	row.VulnerabilityPostures = postures
	row.TypedOnly = true

	return []collector.Record{row}, optionalReadDeniedFromSlice(denials)
}

func inspector2AccountResourceID(region, accountID string) string {
	if accountID == "" {
		return "inspector2/" + region + "/account"
	}
	return "inspector2/" + region + "/" + accountID
}

func selectInspector2AccountState(out *awsinspector2.BatchGetAccountStatusOutput, accountID string) (*inspectortypes.AccountState, *inspectortypes.FailedAccount) {
	if out == nil {
		return nil, nil
	}
	for i := range out.Accounts {
		acct := &out.Accounts[i]
		id := strings.TrimSpace(aws.ToString(acct.AccountId))
		if accountID == "" || id == "" || id == accountID {
			return acct, nil
		}
	}
	if len(out.Accounts) == 1 {
		return &out.Accounts[0], nil
	}
	for i := range out.FailedAccounts {
		fa := &out.FailedAccounts[i]
		id := strings.TrimSpace(aws.ToString(fa.AccountId))
		if accountID == "" || id == "" || id == accountID {
			return nil, fa
		}
	}
	if len(out.FailedAccounts) == 1 {
		return nil, &out.FailedAccounts[0]
	}
	return nil, nil
}

func extractInspector2ScanFeatures(rs *inspectortypes.ResourceState) ([]string, map[string]string) {
	if rs == nil {
		return nil, nil
	}
	entries := []struct {
		key   string
		state *inspectortypes.State
	}{
		{"ec2", rs.Ec2},
		{"ecr", rs.Ecr},
		{"lambda", rs.Lambda},
		{"lambda_code", rs.LambdaCode},
		{"code_repository", rs.CodeRepository},
	}
	scanFeatures := make(map[string]string, len(entries))
	var enabled []string
	for _, entry := range entries {
		if entry.state == nil {
			continue
		}
		status := strings.TrimSpace(string(entry.state.Status))
		if status == "" {
			continue
		}
		scanFeatures[entry.key] = status
		if status == string(inspectortypes.StatusEnabled) {
			enabled = append(enabled, entry.key)
		}
	}
	if len(scanFeatures) == 0 {
		return nil, nil
	}
	return enabled, scanFeatures
}

func inspector2FindingAggregations(ctx context.Context, client *awsinspector2.Client, accountID, accountResource string, attrs map[string]any) ([]optionalDenial, error) {
	var denials []optionalDenial
	var nextToken *string
	seenTokens := make(map[string]struct{})
	var accountFilters []inspectortypes.StringFilter
	if accountID != "" {
		accountFilters = []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(accountID),
		}}
	}

	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListFindingAggregations", accountResource, maxLivePaginationPages))
			break
		}
		out, err := client.ListFindingAggregations(ctx, &awsinspector2.ListFindingAggregationsInput{
			AggregationType: inspectortypes.AggregationTypeAccount,
			AccountIds:      accountFilters,
			NextToken:       nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("ListFindingAggregations", accountResource, "inspector2-finding-aggregations-unavailable", code))
				return denials, nil
			}
			return nil, fmt.Errorf("inspector2 list finding aggregations: %w", err)
		}

		for _, resp := range out.Responses {
			member, ok := resp.(*inspectortypes.AggregationResponseMemberAccountAggregation)
			if !ok {
				continue
			}
			aggAcct := strings.TrimSpace(aws.ToString(member.Value.AccountId))
			if aggAcct != "" && accountID != "" && aggAcct != accountID {
				continue
			}
			applyInspector2AccountAggregation(attrs, member.Value)
		}

		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListFindingAggregations", accountResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	return denials, nil
}

func applyInspector2AccountAggregation(attrs map[string]any, agg inspectortypes.AccountAggregationResponse) {
	if agg.FixAvailableCount != nil {
		attrs["fix_available_count"] = *agg.FixAvailableCount
	}
	if agg.ExploitAvailableCount != nil {
		attrs["exploit_available_count"] = *agg.ExploitAvailableCount
	}
	if agg.SeverityCounts == nil {
		return
	}
	sc := agg.SeverityCounts
	for _, item := range []struct {
		key string
		val *int64
	}{
		{"finding_counts_all", sc.All},
		{"finding_counts_critical", sc.Critical},
		{"finding_counts_high", sc.High},
		{"finding_counts_medium", sc.Medium},
		{"finding_counts_low", sc.Low},
		{"finding_counts_informational", sc.Informational},
		{"finding_counts_untriaged", sc.Untriaged},
	} {
		if item.val != nil {
			attrs[item.key] = *item.val
		}
	}
}

func isInspector2UnsubscribedError(err error) (string, bool) {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return "", false
	}
	code := strings.TrimSpace(apiErr.ErrorCode())
	switch code {
	case "ResourceNotFoundException", "InvalidAccessException":
		return code, true
	case "ValidationException":
		msg := strings.ToLower(apiErr.ErrorMessage())
		if strings.Contains(msg, "not enabled") || strings.Contains(msg, "not subscribed") || strings.Contains(msg, "enable inspector") {
			return code, true
		}
		return "", false
	default:
		return "", false
	}
}
