// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"

	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
)

type iamAccountAliasAPI interface {
	ListAccountAliases(context.Context, *awsiam.ListAccountAliasesInput, ...func(*awsiam.Options)) (*awsiam.ListAccountAliasesOutput, error)
}

// listIAMAccountAliasRecord reads the account's IAM alias via
// iam:ListAccountAliases and emits one aws_account LiveResource keyed by the
// account root ARN (arn:<partition>:iam::<account>:root) when a non-blank
// alias is configured. Downstream query hydration reads that node's name to
// display human-readable account names alongside 12-digit AWS account IDs.
//
// AccessDenied degrades cleanly to an *optionalReadDenied warning so roles
// without iam:ListAccountAliases keep every other IAM resource intact; other
// errors remain fatal so retry and dead-letter classification still see them.
func listIAMAccountAliasRecord(
	ctx context.Context,
	client iamAccountAliasAPI,
	region string,
	identity VerifiedIdentity,
) ([]collector.Record, *optionalReadDenied, error) {
	accountID := strings.TrimSpace(identity.AccountID)
	if accountID == "" {
		return nil, nil, nil
	}
	partition := strings.TrimSpace(identity.Partition)
	if partition == "" {
		partition = "aws"
	}
	accountARN := fmt.Sprintf("arn:%s:iam::%s:root", partition, accountID)

	out, err := client.ListAccountAliases(ctx, &awsiam.ListAccountAliasesInput{})
	if err != nil {
		if isIAMPolicyDenial(err) {
			return nil, &optionalReadDenied{
				denials: []optionalDenial{{
					operation: "ListAccountAliases",
					resource:  accountARN,
					effect:    "account-alias-unavailable",
				}},
			}, nil
		}
		return nil, nil, fmt.Errorf("iam list account aliases: %w", err)
	}
	if out == nil {
		return nil, nil, nil
	}
	alias := ""
	for _, candidate := range out.AccountAliases {
		if trimmed := strings.TrimSpace(candidate); trimmed != "" {
			alias = trimmed
			break
		}
	}
	if alias == "" {
		return nil, nil, nil
	}
	row := record(accountARN, "iam", region, alias, "account")
	row.TypedOnly = true
	row.Resource = &collector.LiveResource{
		Region:             "aws-global",
		ServiceKind:        "iam",
		ResourceType:       catalog.ResourceTypeAWSAccount,
		ResourceID:         accountARN,
		ARN:                accountARN,
		Name:               alias,
		Attributes:         map[string]any{"account_alias": alias},
		CorrelationAnchors: []string{accountARN, accountID, alias},
		SourceRecordID:     accountARN,
	}
	return []collector.Record{row}, nil, nil
}
