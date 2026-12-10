// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

var errThrottled = &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow down"}

// flakyLoader fails with the queued errors in order, then succeeds with one
// record. It counts calls so tests can assert how many reads reached AWS.
type flakyLoader struct {
	failures []error
	calls    int
	record   string
}

func (f *flakyLoader) load(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
	f.calls++
	if f.calls <= len(f.failures) {
		return nil, f.failures[f.calls-1]
	}
	return []collector.Record{{ID: f.record, Name: f.record}}, nil
}

func retryPassCollector(loaders map[string]Loader, logs *bytes.Buffer) Collector {
	c := Collector{LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	if logs != nil {
		c.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	}
	return c
}

func retryPassConfig(services ...string) Config {
	return Config{AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: services}
}

// TestCollectReportRecoversThrottledServiceAtEndOfPass proves a service that
// throttles once is re-read after the rest of the pass and, when the retry
// succeeds, contributes facts and no warning.
func TestCollectReportRecoversThrottledServiceAtEndOfPass(t *testing.T) {
	t.Parallel()

	var order []string
	insp := &flakyLoader{failures: []error{errThrottled}, record: "inspector"}
	loaders := map[string]Loader{
		"inspector2": func(ctx context.Context, cfg aws.Config, id VerifiedIdentity) ([]collector.Record, error) {
			order = append(order, "inspector2")
			return insp.load(ctx, cfg, id)
		},
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			order = append(order, "iam")
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}
	var logs bytes.Buffer
	outcome, err := retryPassCollector(loaders, &logs).CollectReport(context.Background(), retryPassConfig("inspector2", "iam"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if len(outcome.Warnings) != 0 || len(outcome.WarningObservations) != 0 {
		t.Fatalf("warnings = %v / %v, want none after a recovered retry", outcome.Warnings, outcome.WarningObservations)
	}
	if len(outcome.Report.Records) != 2 || insp.calls != 2 {
		t.Fatalf("records = %d inspector calls = %d, want 2 records after one retry", len(outcome.Report.Records), insp.calls)
	}
	if got := strings.Join(order, ","); got != "inspector2,iam,inspector2" {
		t.Fatalf("call order = %s, want the retry after the first pass", got)
	}
	for _, want := range []string{`"msg":"throttled service retry attempted"`, `"msg":"throttled service retry recovered"`, `"service":"inspector2"`} {
		if !strings.Contains(logs.String(), want) {
			t.Fatalf("operator log missing %s:\n%s", want, logs.String())
		}
	}
}

// TestCollectReportPersistentThrottleWarnsOnce proves a service that keeps
// throttling is read exactly twice and then reports exactly one
// loader_failed (throttled) warning; sibling services are unaffected.
func TestCollectReportPersistentThrottleWarnsOnce(t *testing.T) {
	t.Parallel()

	insp := &flakyLoader{failures: []error{errThrottled, errThrottled, errThrottled}, record: "inspector"}
	loaders := map[string]Loader{
		"inspector2": insp.load,
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}
	var logs bytes.Buffer
	outcome, err := retryPassCollector(loaders, &logs).CollectReport(context.Background(), retryPassConfig("inspector2", "iam"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if insp.calls != 2 {
		t.Fatalf("inspector calls = %d, want one initial read and one retry", insp.calls)
	}
	if len(outcome.Warnings) != 1 || len(outcome.WarningObservations) != 1 {
		t.Fatalf("warnings = %v / %d observations, want exactly one", outcome.Warnings, len(outcome.WarningObservations))
	}
	got := outcome.WarningObservations[0]
	if got.WarningKind != "loader_failed" || got.ErrorClass != "throttled" || got.Boundary.ServiceKind != "inspector2" ||
		got.Boundary.AccountID != "111122223333" || got.Attributes["error_code"] != "ThrottlingException" {
		t.Fatalf("warning = %+v, want loader_failed/throttled for inspector2 with the real code", got)
	}
	if len(outcome.Report.Records) != 1 {
		t.Fatalf("records = %d, want the sibling service kept", len(outcome.Report.Records))
	}
	if !strings.Contains(logs.String(), `"msg":"throttled service retry exhausted"`) {
		t.Fatalf("operator log missing exhausted signal:\n%s", logs.String())
	}
}

// TestCollectReportWarnsWithLastFailureClass proves the single warning
// reports the retry's failure, not the first attempt's.
func TestCollectReportWarnsWithLastFailureClass(t *testing.T) {
	t.Parallel()

	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no"}
	insp := &flakyLoader{failures: []error{errThrottled, denied}}
	outcome, err := retryPassCollector(map[string]Loader{
		"inspector2": insp.load,
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}, nil).CollectReport(context.Background(), retryPassConfig("inspector2", "iam"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if len(outcome.WarningObservations) != 1 || outcome.WarningObservations[0].ErrorClass != "access_denied" {
		t.Fatalf("observations = %+v, want one access_denied from the last failure", outcome.WarningObservations)
	}
}

// TestCollectReportDoesNotRetryNonThrottleFailures proves only the throttled
// class earns the second read.
func TestCollectReportDoesNotRetryNonThrottleFailures(t *testing.T) {
	t.Parallel()

	for _, failure := range []error{
		&smithy.GenericAPIError{Code: "AccessDeniedException"},
		&smithy.GenericAPIError{Code: "ResourceNotFoundException"},
		errors.New("plain failure"),
	} {
		bad := &flakyLoader{failures: []error{failure, failure}}
		outcome, err := retryPassCollector(map[string]Loader{
			"sqs": bad.load,
			"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
			},
		}, nil).CollectReport(context.Background(), retryPassConfig("sqs", "iam"))
		if err != nil || bad.calls != 1 || len(outcome.WarningObservations) != 1 {
			t.Fatalf("%v: err=%v calls=%d observations=%d, want one read and one warning", failure, err, bad.calls, len(outcome.WarningObservations))
		}
	}
}

// TestCollectReportSkipsRetryWithoutBudget proves the end-of-pass retry only
// runs when the remaining claim budget covers twice the max backoff.
func TestCollectReportSkipsRetryWithoutBudget(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		remaining time.Duration
		backoff   int
		wantCalls int
	}{
		{"budget below twice default backoff", 30 * time.Second, 0, 1},
		{"budget below twice configured backoff", 59 * time.Second, 30, 1},
		{"budget covers twice configured backoff", 2 * time.Hour, 30, 2},
		{"budget just covers twice default backoff", time.Hour, 0, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			insp := &flakyLoader{failures: []error{errThrottled, errThrottled}}
			ctx, cancel := context.WithTimeout(context.Background(), tc.remaining)
			defer cancel()
			config := retryPassConfig("inspector2", "iam")
			config.Retry.MaxBackoffSeconds = tc.backoff
			outcome, err := retryPassCollector(map[string]Loader{
				"inspector2": insp.load,
				"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
					return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
				},
			}, nil).CollectReport(ctx, config)
			if err != nil {
				t.Fatalf("CollectReport error = %v", err)
			}
			if insp.calls != tc.wantCalls {
				t.Fatalf("inspector calls = %d, want %d", insp.calls, tc.wantCalls)
			}
			if len(outcome.WarningObservations) != 1 || outcome.WarningObservations[0].ErrorClass != "throttled" {
				t.Fatalf("observations = %+v, want exactly one throttled warning", outcome.WarningObservations)
			}
		})
	}
}

// TestCollectReportBudgetExhaustionReturnsPartialResult proves a deadline
// that fires mid-pass degrades to a partial outcome: the in-flight service
// reports DeadlineExceeded, services never attempted report
// ClaimBudgetExhausted, and everything already read is kept.
func TestCollectReportBudgetExhaustionReturnsPartialResult(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	unattempted := 0
	loaders := map[string]Loader{
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
		"lambda": func(ctx context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			<-ctx.Done()
			return nil, fmt.Errorf("operation error Lambda: ListFunctions, %w", ctx.Err())
		},
		"s3": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			unattempted++
			return nil, nil
		},
		"sqs": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			unattempted++
			return nil, nil
		},
	}
	outcome, err := retryPassCollector(loaders, nil).CollectReport(ctx, retryPassConfig("iam", "lambda", "s3", "sqs"))
	if err != nil {
		t.Fatalf("CollectReport error = %v, want a partial outcome", err)
	}
	if unattempted != 0 {
		t.Fatalf("%d loaders ran after the budget expired, want none", unattempted)
	}
	if len(outcome.Report.Records) != 1 {
		t.Fatalf("records = %d, want the pre-deadline service kept", len(outcome.Report.Records))
	}
	codes := map[string]string{}
	for _, warning := range outcome.WarningObservations {
		if warning.WarningKind != "loader_failed" || warning.ErrorClass != "network_timeout" {
			t.Fatalf("warning = %+v, want loader_failed/network_timeout", warning)
		}
		if warning.Attributes["effect"] != "loader-failed" {
			t.Fatalf("warning effect = %v, want loader-failed so core carry-forward sees it", warning.Attributes["effect"])
		}
		code, ok := warning.Attributes["error_code"].(string)
		if !ok {
			t.Fatalf("warning = %+v, want a string error_code", warning)
		}
		codes[warning.Boundary.ServiceKind] = code
	}
	want := map[string]string{"lambda": "DeadlineExceeded", "s3": "ClaimBudgetExhausted", "sqs": "ClaimBudgetExhausted"}
	if len(codes) != len(want) {
		t.Fatalf("codes = %v, want %v", codes, want)
	}
	for service, code := range want {
		if codes[service] != code {
			t.Fatalf("codes = %v, want %v", codes, want)
		}
	}
	if len(outcome.Warnings) != 3 {
		t.Fatalf("Warnings = %v, want one text warning per degraded service", outcome.Warnings)
	}
}

// TestCollectReportBudgetExhaustionSkipsLaterRegions proves an expired budget
// degrades every remaining region without touching AWS or failing the claim.
func TestCollectReportBudgetExhaustionSkipsLaterRegions(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancelCause(context.Background())
	var regions []string
	loaders := map[string]Loader{
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
		"sqs": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			cancel(context.DeadlineExceeded)
			return []collector.Record{{ID: "q", Name: "q"}}, nil
		},
	}
	c := Collector{LoadConfig: fakeConfig(&regions), VerifyIdentity: verifiedIdentity, Loaders: loaders}
	config := Config{AccountID: "111122223333", Regions: []string{"us-east-1", "us-west-2"}, Services: []string{"iam", "sqs"}}
	outcome, err := c.CollectReport(ctx, config)
	if err != nil {
		t.Fatalf("CollectReport error = %v, want partial outcome", err)
	}
	if len(regions) != 1 {
		t.Fatalf("LoadConfig regions = %v, want no AWS setup after the budget expired", regions)
	}
	if len(outcome.WarningObservations) != 1 || outcome.WarningObservations[0].Boundary.Region != "us-west-2" ||
		outcome.WarningObservations[0].Boundary.ServiceKind != "sqs" ||
		outcome.WarningObservations[0].Attributes["effect"] != "loader-failed" ||
		outcome.WarningObservations[0].Attributes["error_code"] != "ClaimBudgetExhausted" {
		t.Fatalf("observations = %+v, want sqs/us-west-2 ClaimBudgetExhausted (iam is global, read once)", outcome.WarningObservations)
	}
}

// TestCollectReportBudgetExhaustedEverywhereStillFails proves reading nothing
// is still a claim failure, so an empty report never retires good evidence.
func TestCollectReportBudgetExhaustedEverywhereStillFails(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := retryPassCollector(map[string]Loader{
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) { return nil, nil },
	}, nil).CollectReport(ctx, retryPassConfig("iam"))
	if err == nil || !strings.Contains(err.Error(), "read nothing") {
		t.Fatalf("CollectReport error = %v, want the read-nothing failure", err)
	}
}
