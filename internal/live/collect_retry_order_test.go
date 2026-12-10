// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestCollectReportEndOfPassRetryKeepsOriginalServiceOrder proves two
// throttled services are re-read in the order they first failed, so a
// reordered retry cannot hand the later service the earlier one's budget.
func TestCollectReportEndOfPassRetryKeepsOriginalServiceOrder(t *testing.T) {
	t.Parallel()

	var order []string
	flaky := func(name string) Loader {
		f := &flakyLoader{failures: []error{errThrottled}, record: name}
		return func(ctx context.Context, cfg aws.Config, id VerifiedIdentity) ([]collector.Record, error) {
			order = append(order, name)
			return f.load(ctx, cfg, id)
		}
	}
	loaders := map[string]Loader{
		"inspector2": flaky("inspector2"),
		"guardduty":  flaky("guardduty"),
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			order = append(order, "iam")
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}
	outcome, err := retryPassCollector(loaders, nil).CollectReport(context.Background(), retryPassConfig("inspector2", "guardduty", "iam"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if len(outcome.WarningObservations) != 0 {
		t.Fatalf("warnings = %+v, want none after both retries recover", outcome.WarningObservations)
	}
	if got, want := strings.Join(order, ","), "inspector2,guardduty,iam,inspector2,guardduty"; got != want {
		t.Fatalf("call order = %s, want %s", got, want)
	}
}

// TestCollectReportRetryDeadlineNamesServiceInFlightForLaterRegions proves a
// deadline that hits during the end-of-pass retry is remembered: the next
// region's "service not read" lines name the retried service as in flight.
func TestCollectReportRetryDeadlineNamesServiceInFlightForLaterRegions(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	blocking := func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		calls++
		if calls == 1 {
			return nil, errThrottled
		}
		cancel()
		return nil, fmt.Errorf("retry cut off: %w", context.DeadlineExceeded)
	}
	var logs bytes.Buffer
	config := retryPassConfig("inspector2", "sqs")
	config.Regions = []string{"us-east-1", "us-west-2"}
	_, err := retryPassCollector(map[string]Loader{
		"inspector2": blocking,
		"sqs": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:queue", Name: "queue"}}, nil
		},
	}, &logs).CollectReport(ctx, config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	var skipped int
	for _, line := range logLines(t, &logs) {
		if line["msg"] != "claim budget exhausted; service not read" || line["region"] != "us-west-2" {
			continue
		}
		skipped++
		if line["service_in_flight"] != "inspector2" {
			t.Fatalf("skip line = %v, want inspector2 named as in flight", line)
		}
	}
	if skipped != 2 {
		t.Fatalf("skipped lines in us-west-2 = %d, want 2", skipped)
	}
}

// TestCollectReportRetryLogOmitsRemainingBudgetWhenUnbounded proves a context
// without a deadline never logs a misleading remaining_budget_ms of zero,
// while a bounded one still logs the real remainder.
func TestCollectReportRetryLogOmitsRemainingBudgetWhenUnbounded(t *testing.T) {
	t.Parallel()

	run := func(ctx context.Context) []map[string]any {
		insp := &flakyLoader{failures: []error{errThrottled}, record: "inspector"}
		var logs bytes.Buffer
		if _, err := retryPassCollector(map[string]Loader{"inspector2": insp.load}, &logs).
			CollectReport(ctx, retryPassConfig("inspector2")); err != nil {
			t.Fatalf("CollectReport error = %v", err)
		}
		return logLines(t, &logs)
	}
	find := func(lines []map[string]any, msg string) map[string]any {
		for _, line := range lines {
			if line["msg"] == msg {
				return line
			}
		}
		t.Fatalf("no %q line in %v", msg, lines)
		return nil
	}

	unbounded := find(run(context.Background()), "throttled service retry attempted")
	if _, present := unbounded["remaining_budget_ms"]; present {
		t.Fatalf("unbounded retry line = %v, want no remaining_budget_ms", unbounded)
	}

	bounded, cancel := context.WithTimeout(context.Background(), 24*time.Hour)
	defer cancel()
	if line := find(run(bounded), "throttled service retry attempted"); line["remaining_budget_ms"] == nil {
		t.Fatalf("bounded retry line = %v, want remaining_budget_ms", line)
	}

	// A cancelled unbounded context skips the retry; that line also omits it.
	cancelled, stop := context.WithCancel(context.Background())
	defer stop()
	calls := 0
	var logs bytes.Buffer
	// Every pair fails, so CollectReport reports read-nothing; the skip line
	// is what this case inspects.
	_, err := retryPassCollector(map[string]Loader{"inspector2": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		calls++
		stop()
		return nil, errThrottled
	}}, &logs).CollectReport(cancelled, retryPassConfig("inspector2"))
	if err == nil || !strings.Contains(err.Error(), "read nothing") {
		t.Fatalf("CollectReport error = %v, want read-nothing", err)
	}
	if calls != 1 {
		t.Fatalf("inspector2 calls = %d, want only the first read", calls)
	}
	skip := find(logLines(t, &logs), "throttled service retry skipped: claim budget too small")
	if _, present := skip["remaining_budget_ms"]; present {
		t.Fatalf("skip line = %v, want no remaining_budget_ms for an unbounded context", skip)
	}
}

// TestCollectReportReadAndRetryLogsCarryAccountID proves every per-read and
// retry line names the account, so a multi-account fleet is searchable.
func TestCollectReportReadAndRetryLogsCarryAccountID(t *testing.T) {
	t.Parallel()

	insp := &flakyLoader{failures: []error{errThrottled}, record: "inspector"}
	var logs bytes.Buffer
	if _, err := retryPassCollector(map[string]Loader{"inspector2": insp.load}, &logs).
		CollectReport(context.Background(), retryPassConfig("inspector2")); err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	seen := 0
	for _, line := range logLines(t, &logs) {
		switch line["msg"] {
		case "service read", "throttled service retry attempted", "throttled service retry recovered":
			seen++
			if line["account_id"] != "111122223333" {
				t.Fatalf("%v line = %v, want account_id", line["msg"], line)
			}
		}
	}
	if seen != 4 {
		t.Fatalf("account-bearing lines = %d, want 4 (two reads, attempted, recovered)", seen)
	}
}
