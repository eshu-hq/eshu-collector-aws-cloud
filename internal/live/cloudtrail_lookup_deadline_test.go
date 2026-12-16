// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func deadlineWarningObserved(out Outcome) (collector.WarningObservation, bool) {
	for _, w := range out.WarningObservations {
		if w.Boundary.ServiceKind == "cloudtrail" && w.Attributes["stop_reason"] == stopClaimDeadline {
			return w, true
		}
	}
	return collector.WarningObservation{}, false
}

func cloudTrailCollector(fake *fakeLookupClient, findings []collector.SecurityFindingObservation, factoryCalls *int, onLoad func()) Collector {
	var regions []string
	return Collector{
		LoadConfig: fakeConfig(&regions), VerifyIdentity: verifiedIdentity,
		LookupGetenv: func(string) string { return "true" },
		CloudTrailLookupFactory: func(_ context.Context, _ aws.Config, _, _ string) ActivityLookupClient {
			if factoryCalls != nil {
				*factoryCalls++
			}
			return fake
		},
		Loaders: map[string]Loader{
			"guardduty": func(_ context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
				if onLoad != nil {
					onLoad()
				}
				return []collector.Record{{ID: "r1", Name: "f", SecurityFindings: findings}}, nil
			},
		},
	}
}

func cloudTrailConfig() Config {
	return Config{AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"guardduty"}, CloudTrailLookup: CloudTrailLookupConfig{Enabled: true}}
}

// switchableDeadlineCtx is a deterministic context whose Err() transitions to
// context.DeadlineExceeded on expire(), without relying on wall-clock timers.
type switchableDeadlineCtx struct {
	context.Context
	mu      sync.Mutex
	done    chan struct{}
	expired bool
}

func newSwitchableDeadlineCtx() (*switchableDeadlineCtx, func()) {
	c := &switchableDeadlineCtx{Context: context.Background(), done: make(chan struct{})}
	return c, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.expired {
			c.expired = true
			close(c.done)
		}
	}
}

func (c *switchableDeadlineCtx) Done() <-chan struct{} { return c.done }

func (c *switchableDeadlineCtx) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.expired {
		return context.DeadlineExceeded
	}
	return nil
}

// TestCollectReportCloudTrailDeadlineBeforeEnrichment proves a context whose
// deadline has already expired when CloudTrail enrichment starts makes zero
// lookup calls, records a deadline warning, and still succeeds with the
// findings and records collected earlier in the claim.
func TestCollectReportCloudTrailDeadlineBeforeEnrichment(t *testing.T) {
	t.Parallel()
	ctx, expire := newSwitchableDeadlineCtx()
	finding := gdFinding("gd-1", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIAEXAMPLE")})
	fake := &fakeLookupClient{}
	factoryCalls := 0
	c := cloudTrailCollector(fake, []collector.SecurityFindingObservation{finding}, &factoryCalls, expire)
	out, err := c.CollectReport(ctx, cloudTrailConfig())
	if err != nil {
		t.Fatalf("CollectReport error = %v, want nil (deadline must degrade, not fail the claim)", err)
	}
	if factoryCalls != 0 || fake.count() != 0 {
		t.Fatalf("lookup calls: factory=%d client=%d, want 0/0 before enrichment", factoryCalls, fake.count())
	}
	if len(out.SecurityFindings) != 1 || len(out.Report.Records) != 1 {
		t.Fatalf("collected evidence lost: findings=%d records=%d", len(out.SecurityFindings), len(out.Report.Records))
	}
	if len(out.CloudTrailActivitySummaries) != 0 {
		t.Fatalf("summaries = %d, want 0", len(out.CloudTrailActivitySummaries))
	}
	w, ok := deadlineWarningObserved(out)
	if !ok {
		t.Fatalf("no deadline warning in %+v", out.WarningObservations)
	}
	if w.WarningKind != awsv1.WarningKindLoaderFailed || w.ErrorClass != awsv1.ErrorClassNetworkTimeout ||
		w.Boundary.AccountID != "111122223333" || w.Boundary.Region != "us-east-1" ||
		w.Attributes["operation"] != "LookupEvents" {
		t.Fatalf("deadline warning = %+v", w)
	}
}

// TestCollectReportCloudTrailDeadlineMidEnrichment proves a deadline that
// lands after the first anchor keeps that anchor's summary and the earlier
// findings, stops the remaining anchors, and still succeeds.
func TestCollectReportCloudTrailDeadlineMidEnrichment(t *testing.T) {
	t.Parallel()
	ctx, expire := newSwitchableDeadlineCtx()
	findings := []collector.SecurityFindingObservation{
		gdFinding("gd-1", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA111")}),
		gdFinding("gd-2", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA222")}),
		gdFinding("gd-3", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA333")}),
	}
	calls := 0
	fake := &fakeLookupClient{fn: func(ActivityLookupRequest) (ActivityLookupResult, error) {
		calls++
		if calls == 1 {
			return ActivityLookupResult{Events: []awsv1.CloudTrailActivityEvent{{
				EventID: "ev-1", EventTime: "2026-01-01T01:00:00Z", EventSource: "s3.amazonaws.com", EventName: "GetObject", AWSRegion: "us-east-1",
			}}}, nil
		}
		expire()
		return ActivityLookupResult{}, fmt.Errorf("lookup: %w", context.DeadlineExceeded)
	}}
	c := cloudTrailCollector(fake, findings, nil, nil)
	out, err := c.CollectReport(ctx, cloudTrailConfig())
	if err != nil {
		t.Fatalf("CollectReport error = %v, want nil", err)
	}
	if fake.count() != 2 {
		t.Fatalf("lookup calls = %d, want 2 (third anchor must not be attempted)", fake.count())
	}
	if len(out.CloudTrailActivitySummaries) != 1 {
		t.Fatalf("summaries = %d, want first anchor preserved", len(out.CloudTrailActivitySummaries))
	}
	if len(out.SecurityFindings) != 3 || len(out.Report.Records) != 1 {
		t.Fatalf("collected evidence lost: findings=%d records=%d", len(out.SecurityFindings), len(out.Report.Records))
	}
	if _, ok := deadlineWarningObserved(out); !ok {
		t.Fatalf("no deadline warning in %+v", out.WarningObservations)
	}
}

// TestCollectReportCloudTrailCanceledMidEnrichmentFailsClaim proves a shutdown
// or lease-loss cancellation propagates context.Canceled and fails the claim
// rather than turning into a partial claim_deadline warning.
func TestCollectReportCloudTrailCanceledMidEnrichmentFailsClaim(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	findings := []collector.SecurityFindingObservation{
		gdFinding("gd-1", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA111")}),
		gdFinding("gd-2", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA222")}),
	}
	calls := 0
	fake := &fakeLookupClient{fn: func(ActivityLookupRequest) (ActivityLookupResult, error) {
		calls++
		if calls == 1 {
			return ActivityLookupResult{Events: []awsv1.CloudTrailActivityEvent{{
				EventID: "ev-1", EventTime: "2026-01-01T01:00:00Z", EventSource: "s3.amazonaws.com", EventName: "GetObject", AWSRegion: "us-east-1",
			}}}, nil
		}
		cancel()
		return ActivityLookupResult{}, fmt.Errorf("lookup: %w", context.Canceled)
	}}
	c := cloudTrailCollector(fake, findings, nil, nil)
	_, err := c.CollectReport(ctx, cloudTrailConfig())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("CollectReport error = %v, want wrapped context.Canceled", err)
	}
}

// TestAppendOutcomeFactsCloudTrailPermissionDeniedWarning proves a
// permission_denied lookup outcome flows end to end through
// AppendOutcomeFacts into an aws_warning fact whose decoded payload carries
// the exact fields core's LookupPermissionDenied predicates match on.
func TestAppendOutcomeFactsCloudTrailPermissionDeniedWarning(t *testing.T) {
	t.Parallel()
	finding := gdFinding("gd-1", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIAEXAMPLE")})
	fake := &fakeLookupClient{fn: func(ActivityLookupRequest) (ActivityLookupResult, error) {
		return ActivityLookupResult{}, fmt.Errorf("x: %w", ErrLookupPermissionDenied)
	}}
	c := cloudTrailCollector(fake, []collector.SecurityFindingObservation{finding}, nil, nil)
	out, err := c.CollectReport(context.Background(), cloudTrailConfig())
	if err != nil {
		t.Fatal(err)
	}
	sourceURI := "aws://111122223333/us-east-1"
	limits := collector.DefaultResourceUse()
	opts := collector.CollectOptions{ObservedAt: time.Now().UTC(), SourceURI: sourceURI, Limits: limits}
	result, err := collector.CollectPartial(testLiveClaim("111122223333"), out.Report, opts, strings.Join(out.Warnings, "; "))
	if err != nil {
		t.Fatal(err)
	}
	result, _, err = AppendOutcomeFacts(result, out, sourceURI, limits)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != sdk.ResultPartial {
		t.Fatalf("state = %s, want partial", result.State)
	}
	var warningFacts []sdk.Fact
	for _, fact := range result.Facts {
		if fact.Kind == collector.AWSKindWarning {
			warningFacts = append(warningFacts, fact)
		}
	}
	if len(warningFacts) != 1 {
		t.Fatalf("aws_warning facts = %d, want 1 in %+v", len(warningFacts), result.Facts)
	}
	encoded, err := json.Marshal(warningFacts[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		AccountID   string         `json:"account_id"`
		Region      string         `json:"region"`
		WarningKind string         `json:"warning_kind"`
		Attributes  map[string]any `json:"attributes"`
	}
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("decode warning payload %s: %v", encoded, err)
	}
	if decoded.AccountID != "111122223333" || decoded.Region != "us-east-1" ||
		decoded.WarningKind != "permission_denied" || decoded.Attributes["operation"] != "LookupEvents" {
		t.Fatalf("decoded warning = %+v payload=%s", decoded, encoded)
	}
}
