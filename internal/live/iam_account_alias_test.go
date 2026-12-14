// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"testing"

	awsiam "github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/smithy-go"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
)

type fakeIAMAccountAliasClient struct {
	out *awsiam.ListAccountAliasesOutput
	err error
}

func (f fakeIAMAccountAliasClient) ListAccountAliases(
	context.Context,
	*awsiam.ListAccountAliasesInput,
	...func(*awsiam.Options),
) (*awsiam.ListAccountAliasesOutput, error) {
	return f.out, f.err
}

func TestListIAMAccountAliasRecordEmitsAWSAccountNode(t *testing.T) {
	t.Parallel()
	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	records, denial, err := listIAMAccountAliasRecord(
		context.Background(),
		fakeIAMAccountAliasClient{out: &awsiam.ListAccountAliasesOutput{AccountAliases: []string{"  acme-prod  "}}},
		"us-east-1",
		identity,
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if denial != nil {
		t.Fatalf("unexpected denial: %+v", denial)
	}
	if len(records) != 1 {
		t.Fatalf("len(records) = %d, want 1", len(records))
	}
	if !records[0].TypedOnly {
		t.Fatal("records[0].TypedOnly = false, want true")
	}
	res := records[0].Resource
	if res == nil {
		t.Fatal("records[0].Resource = nil")
	}
	wantARN := "arn:aws:iam::123456789012:root"
	if res.ResourceType != catalog.ResourceTypeAWSAccount || res.ResourceID != wantARN || res.ARN != wantARN {
		t.Fatalf("resource identity = (%q, %q, %q), want (%q, %q, %q)", res.ResourceType, res.ResourceID, res.ARN, catalog.ResourceTypeAWSAccount, wantARN, wantARN)
	}
	if res.Name != "acme-prod" || res.Region != "aws-global" || res.ServiceKind != "iam" {
		t.Fatalf("resource metadata = (%q, %q, %q), want (acme-prod, aws-global, iam)", res.Name, res.Region, res.ServiceKind)
	}
	if got := res.Attributes["account_alias"]; got != "acme-prod" {
		t.Fatalf("account_alias attr = %v, want acme-prod", got)
	}
}

func TestListIAMAccountAliasRecordDegradesOnAccessDenied(t *testing.T) {
	t.Parallel()
	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws-us-gov"}
	records, denial, err := listIAMAccountAliasRecord(
		context.Background(),
		fakeIAMAccountAliasClient{err: &smithy.GenericAPIError{Code: "AccessDenied", Message: "denied"}},
		"us-gov-west-1",
		identity,
	)
	if err != nil {
		t.Fatalf("AccessDenied must degrade to optional denial, got error: %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("len(records) = %d, want 0", len(records))
	}
	if denial == nil || len(denial.denials) != 1 || denial.denials[0].operation != "ListAccountAliases" {
		t.Fatalf("denial = %+v, want ListAccountAliases optional denial", denial)
	}
	if denial.denials[0].resource != "arn:aws-us-gov:iam::123456789012:root" {
		t.Fatalf("denial resource = %q, want govcloud root ARN", denial.denials[0].resource)
	}
}

func TestListIAMAccountAliasRecordReturnsEmptyWhenNoAliasSet(t *testing.T) {
	t.Parallel()
	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	records, denial, err := listIAMAccountAliasRecord(
		context.Background(),
		fakeIAMAccountAliasClient{out: &awsiam.ListAccountAliasesOutput{AccountAliases: []string{"  "}}},
		"us-east-1",
		identity,
	)
	if err != nil || denial != nil || len(records) != 0 {
		t.Fatalf("got (%d records, %v denial, %v err), want (0, nil, nil)", len(records), denial, err)
	}
}

func TestListIAMAccountAliasRecordPropagatesNonDenialErrors(t *testing.T) {
	t.Parallel()
	boom := errors.New("throttled")
	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	_, denial, err := listIAMAccountAliasRecord(
		context.Background(),
		fakeIAMAccountAliasClient{err: boom},
		"us-east-1",
		identity,
	)
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want wrapped %v", err, boom)
	}
	if denial != nil {
		t.Fatalf("denial = %+v, want nil on non-denial error", denial)
	}
}
