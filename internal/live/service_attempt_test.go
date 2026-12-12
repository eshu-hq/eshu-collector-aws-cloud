// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func attemptsByPair(outcome Outcome) map[string]string {
	attempts := make(map[string]string, len(outcome.ServiceAttempts))
	for _, attempt := range outcome.ServiceAttempts {
		attempts[attempt.Boundary.ServiceKind+"/"+attempt.Boundary.Region] = attempt.Outcome
		if attempt.Boundary.AccountID != "111122223333" {
			attempts["__account__"] = attempt.Boundary.AccountID
		}
	}
	return attempts
}

// A clean empty GuardDuty read (zero detectors) is a succeeded attempt on a
// complete result: that is the whole point of #12522, because the result
// carries no finding facts at all.
func TestCollectReportGuardDutyZeroDetectorsAttemptSucceeded(t *testing.T) {
	t.Parallel()

	c := Collector{
		LoadConfig:     fakeConfig(&[]string{}),
		VerifyIdentity: verifiedIdentity,
		Loaders: map[string]Loader{
			"guardduty": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{}, nil
			},
		},
	}
	config := Config{AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"guardduty"}}
	outcome, err := c.CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if got := attemptsByPair(outcome); len(outcome.ServiceAttempts) != 1 ||
		got["guardduty/us-east-1"] != awsv1.AttemptOutcomeSucceeded {
		t.Fatalf("attempts = %+v, want one guardduty/us-east-1 succeeded", outcome.ServiceAttempts)
	}

	observedAt := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID: collector.ComponentID, InstanceID: "collector",
		CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
		Scope:       sdk.Scope{ID: "aws:111122223333:us-east-1", Kind: "component"},
		SourceRunID: "run", GenerationID: "g1", WorkItemID: "w1", FencingToken: "token",
		Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
	}
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1, State: sdk.ResultComplete,
		Claim: claim, Generation: sdk.Generation{ID: "g1", ObservedAt: observedAt},
		Statuses: []sdk.Status{{Class: sdk.StatusComplete}},
	}
	result, digest, err := AppendOutcomeFacts(result, outcome, "aws://111122223333/us-east-1", collector.DefaultResourceUse())
	if err != nil {
		t.Fatal(err)
	}
	if result.State != sdk.ResultComplete {
		t.Fatalf("state = %s, want complete", result.State)
	}
	if digest == "" {
		t.Fatal("typed digest empty, want the attempt fact covered")
	}
	var attempts []sdk.Fact
	for _, fact := range result.Facts {
		if fact.Kind == collector.AWSKindServiceAttempt {
			attempts = append(attempts, fact)
		}
	}
	if len(attempts) != 1 {
		t.Fatalf("attempt facts = %d, want 1 in %+v", len(attempts), result.Facts)
	}
	decoded, err := factschema.DecodeAWSServiceAttempt(factschema.Envelope{
		FactKind: attempts[0].Kind, SchemaVersion: attempts[0].SchemaVersion, Payload: attempts[0].Payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ServiceKind != "guardduty" || decoded.Outcome != awsv1.AttemptOutcomeSucceeded ||
		decoded.AccountID != "111122223333" || decoded.Region != "us-east-1" {
		t.Fatalf("decoded attempt = %+v", decoded)
	}
}

func TestCollectReportLoaderErrorAttemptFailed(t *testing.T) {
	t.Parallel()

	c := Collector{
		LoadConfig:     fakeConfig(&[]string{}),
		VerifyIdentity: verifiedIdentity,
		Loaders: map[string]Loader{
			"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
			},
			"sqs": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return nil, errors.New("AccessDenied: ListQueues is denied")
			},
		},
	}
	config := Config{AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"iam", "sqs"}}
	outcome, err := c.CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	got := attemptsByPair(outcome)
	if got["sqs/us-east-1"] != awsv1.AttemptOutcomeFailed ||
		got["iam/us-east-1"] != awsv1.AttemptOutcomeSucceeded {
		t.Fatalf("attempts = %+v, want sqs failed and iam succeeded", outcome.ServiceAttempts)
	}
}

func TestCollectReportOptionalDenialAttemptDegraded(t *testing.T) {
	t.Parallel()

	c := Collector{
		LoadConfig:     fakeConfig(&[]string{}),
		VerifyIdentity: verifiedIdentity,
		Loaders: map[string]Loader{
			"guardduty": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:detector", Name: "detector"}},
					&optionalReadDenied{denials: []optionalDenial{{
						operation: "ListFindings", resource: "region:us-east-1",
						effect: "findings-unavailable",
					}}}
			},
		},
	}
	config := Config{AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"guardduty"}}
	outcome, err := c.CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if got := attemptsByPair(outcome); got["guardduty/us-east-1"] != awsv1.AttemptOutcomeDegraded {
		t.Fatalf("attempts = %+v, want guardduty degraded", outcome.ServiceAttempts)
	}
}

// A pair never read because the claim budget was spent records failed,
// never succeeded, and a global service is attempted only in the first
// configured region.
func TestCollectReportBudgetExhaustedAttemptFailedAndGlobalOnce(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancelCause(context.Background())
	c := Collector{
		LoadConfig:     fakeConfig(&[]string{}),
		VerifyIdentity: verifiedIdentity,
		Loaders: map[string]Loader{
			"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
			},
			"sqs": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				cancel(context.DeadlineExceeded)
				return []collector.Record{{ID: "q", Name: "q"}}, nil
			},
		},
	}
	config := Config{
		AccountID: "111122223333",
		Regions:   []string{"us-east-1", "us-west-2"},
		Services:  []string{"iam", "sqs"},
	}
	outcome, err := c.CollectReport(ctx, config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	got := attemptsByPair(outcome)
	if len(outcome.ServiceAttempts) != 3 {
		t.Fatalf("attempts = %+v, want 3 (iam once, sqs twice)", outcome.ServiceAttempts)
	}
	if got["iam/us-east-1"] != awsv1.AttemptOutcomeSucceeded {
		t.Fatalf("iam attempt = %q, want succeeded in first region only: %+v", got["iam/us-east-1"], outcome.ServiceAttempts)
	}
	if _, ok := got["iam/us-west-2"]; ok {
		t.Fatalf("global iam claimed an attempt in us-west-2: %+v", outcome.ServiceAttempts)
	}
	if got["sqs/us-east-1"] != awsv1.AttemptOutcomeSucceeded {
		t.Fatalf("sqs/us-east-1 = %q, want succeeded", got["sqs/us-east-1"])
	}
	if got["sqs/us-west-2"] != awsv1.AttemptOutcomeFailed {
		t.Fatalf("sqs/us-west-2 = %q, want failed (ClaimBudgetExhausted, never succeeded)", got["sqs/us-west-2"])
	}
	for pair, outcomeValue := range got {
		if pair == "sqs/us-west-2" && outcomeValue == awsv1.AttemptOutcomeSucceeded {
			t.Fatal("budget-exhausted pair recorded succeeded")
		}
	}
}

func TestCollectReportGlobalServiceAttemptedOnceAcrossRegions(t *testing.T) {
	t.Parallel()

	c := Collector{
		LoadConfig:     fakeConfig(&[]string{}),
		VerifyIdentity: verifiedIdentity,
		Loaders: map[string]Loader{
			"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
			},
		},
	}
	config := Config{
		AccountID: "111122223333",
		Regions:   []string{"us-east-1", "eu-west-1"},
		Services:  []string{"iam"},
	}
	outcome, err := c.CollectReport(context.Background(), config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if len(outcome.ServiceAttempts) != 1 ||
		outcome.ServiceAttempts[0].Boundary.Region != "us-east-1" {
		t.Fatalf("attempts = %+v, want one iam attempt in us-east-1", outcome.ServiceAttempts)
	}
}

// A truncated Inspector2 posture read degrades the region's attempt even
// though the bounded Inspector2 loader itself succeeded.
func TestPostureTruncatedDegradesInspector2Attempt(t *testing.T) {
	t.Parallel()

	outcome := newEmptyOutcome()
	if failed := outcome.recordServiceResult(context.Background(), "111122223333",
		"inspector2", "us-east-1", nil, &foreignAccountTally{posturePending: true}, nil); failed {
		t.Fatal("bounded inspector2 read recorded as failed")
	}
	if got := attemptsByPair(outcome); got["inspector2/us-east-1"] != awsv1.AttemptOutcomeSucceeded {
		t.Fatalf("pre-posture attempts = %+v, want succeeded", outcome.ServiceAttempts)
	}
	outcome.recordPostureRead(context.Background(),
		Config{AccountID: "111122223333"}, "us-east-1",
		postureRead{cut: &postureCut{
			stream: postureStreamFindings, stopReason: stopClaimDeadline,
			errorClass: awsv1.ErrorClassNetworkTimeout, reason: reasonFindingsClaimBudget,
			pagesRead: 1, pageLimit: 1000,
		}})
	if got := attemptsByPair(outcome); got["inspector2/us-east-1"] != awsv1.AttemptOutcomeDegraded {
		t.Fatalf("attempts = %+v, want inspector2 degraded after posture-truncated", outcome.ServiceAttempts)
	}
	if len(outcome.ServiceAttempts) != 1 {
		t.Fatalf("attempts = %+v, want exactly one inspector2 attempt", outcome.ServiceAttempts)
	}
}
