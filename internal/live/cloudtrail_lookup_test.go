// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscloudtrail "github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/smithy-go"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func strPtr(s string) *string { return &s }

func gdFinding(id, sev string, actor *securityfindingv1.ActorSummary) collector.SecurityFindingObservation {
	return collector.SecurityFindingObservation{
		Boundary: collector.Boundary{AccountID: "111122223333", Region: "us-east-1", ServiceKind: "guardduty"},
		Provider: "aws", SourceService: "guardduty", FindingID: id, DedupKey: "dk-" + id,
		FindingType: "T", SeverityLabel: sev, RecordState: "ACTIVE",
		FirstSeenAt: "2026-01-01T00:00:00Z", LastSeenAt: "2026-01-01T01:00:00Z",
		ActorSummary: actor,
	}
}

type fakeLookupClient struct {
	mu    sync.Mutex
	calls []ActivityLookupRequest
	fn    func(ActivityLookupRequest) (ActivityLookupResult, error)
}

func (f *fakeLookupClient) LookupActivity(_ context.Context, req ActivityLookupRequest) (ActivityLookupResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(req)
	}
	return ActivityLookupResult{Events: []awsv1.CloudTrailActivityEvent{{
		EventID: "ev-1", EventTime: "2026-01-01T01:00:00Z", EventSource: "s3.amazonaws.com", EventName: "GetObject", AWSRegion: "us-east-1",
	}}}, nil
}

func (f *fakeLookupClient) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

func testBoundary() collector.Boundary {
	return collector.Boundary{AccountID: "111122223333", Region: "us-east-1", ServiceKind: "cloudtrail", ObservedAt: time.Date(2026, 1, 1, 2, 0, 0, 0, time.UTC)}
}

func TestLookupEnvAndDualOptIn(t *testing.T) {
	t.Parallel()
	if v, err := ParseLookupEnvEnabled(func(string) string { return "" }); err != nil || v {
		t.Fatalf("unset = %v %v", v, err)
	}
	if _, err := ParseLookupEnvEnabled(func(string) string { return "yes-please" }); err == nil || !strings.Contains(err.Error(), EnvAWSCloudTrailLookupEnabled) {
		t.Fatalf("bad env err = %v", err)
	}
	if IsLookupEnabled(CloudTrailLookupConfig{Enabled: true}, false) || IsLookupEnabled(CloudTrailLookupConfig{}, true) || !IsLookupEnabled(CloudTrailLookupConfig{Enabled: true}, true) {
		t.Fatal("dual opt-in matrix wrong")
	}
	// Enricher off in each single-off case: zero client calls.
	anchors := []FindingAnchor{{FindingUID: "f1", UpdatedAt: "u1", AnchorKind: awsv1.CloudTrailAnchorKindAccessKeyID, AnchorValue: "AKIA1", WindowStart: time.Now(), WindowEnd: time.Now()}}
	for _, tc := range []struct {
		cfg bool
		env bool
	}{{false, false}, {true, false}, {false, true}} {
		fake := &fakeLookupClient{}
		e := &ActivityEnricher{Client: fake, TargetConfig: CloudTrailLookupConfig{Enabled: tc.cfg}, EnvEnabled: tc.env}
		s, w, err := e.Enrich(context.Background(), testBoundary(), anchors)
		if err != nil || s != nil || w != nil || fake.count() != 0 {
			t.Fatalf("off case %+v: calls=%d err=%v", tc, fake.count(), err)
		}
	}
}

func TestLookupConfigParse(t *testing.T) {
	t.Parallel()
	base := func(extra map[string]any) map[string]any {
		cfg := map[string]any{
			"target_scopes":    []any{map[string]any{"account_id": "111122223333", "allowed_regions": []any{"us-east-1"}, "allowed_services": []any{"guardduty"}}},
			"allowed_regions":  []any{"us-east-1"},
			"allowed_services": []any{"guardduty"},
		}
		for k, v := range extra {
			cfg[k] = v
		}
		return cfg
	}
	parsed, err := ParseConfig(base(map[string]any{"cloudtrail_lookup": map[string]any{"enabled": true}}))
	if err != nil || !parsed.CloudTrailLookup.Enabled {
		t.Fatalf("enabled parse: %+v %v", parsed.CloudTrailLookup, err)
	}
	for _, bad := range []map[string]any{
		{"cloudtrail_lookup": map[string]any{"enabled": "true"}},
		{"cloudtrail_lookup": "on"},
		{"cloudtrail_lookup": nil},
	} {
		if _, err := ParseConfig(base(bad)); err == nil {
			t.Fatalf("bad config %v accepted", bad)
		}
	}
	// Scope singleton shape.
	scopeCfg := map[string]any{"target_scopes": []any{map[string]any{
		"account_id": "111122223333", "allowed_regions": []any{"us-east-1"}, "allowed_services": []any{"guardduty"},
		"cloudtrail_lookup": map[string]any{"enabled": true},
	}}}
	parsed, err = ParseConfig(scopeCfg)
	if err != nil || !parsed.CloudTrailLookup.Enabled {
		t.Fatalf("scope parse: %+v %v", parsed.CloudTrailLookup, err)
	}
}

func TestExtractAnchorsRulesAndWindowCap(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC)
	sample := true
	findings := []collector.SecurityFindingObservation{
		gdFinding("both", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA1"), PrincipalARN: strPtr("arn:aws:iam::111122223333:user/alice")}),
		gdFinding("arnonly", "CRITICAL", &securityfindingv1.ActorSummary{PrincipalARN: strPtr("arn:aws:iam::111122223333:user/bob")}),
		gdFinding("low", "LOW", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA2")}),
		gdFinding("both", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA1")}), // dup (uid,updated)
	}
	findings = append(findings, gdFinding("sample", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA3")}))
	findings[len(findings)-1].IsSample = &sample
	other := gdFinding("sh", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA4")})
	other.SourceService = "securityhub"
	findings = append(findings, other)
	// Long window >24h clamped preserving most recent.
	long := gdFinding("long", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIA5")})
	long.FirstSeenAt = "2026-01-01T00:00:00Z"
	long.LastSeenAt = "2026-01-03T00:00:00Z"
	findings = append(findings, long)

	anchors := ExtractGuardDutyAnchors(findings, now)
	if len(anchors) != 3 {
		t.Fatalf("anchors = %d %+v", len(anchors), anchors)
	}
	byUID := map[string]FindingAnchor{}
	for _, a := range anchors {
		byUID[a.FindingUID] = a
	}
	if byUID["both"].AnchorKind != awsv1.CloudTrailAnchorKindAccessKeyID {
		t.Fatalf("access key must win: %+v", byUID["both"])
	}
	if byUID["arnonly"].AnchorKind != awsv1.CloudTrailAnchorKindPrincipalARN {
		t.Fatalf("arn anchor: %+v", byUID["arnonly"])
	}
	if got := byUID["long"].WindowEnd.Sub(byUID["long"].WindowStart); got != 24*time.Hour {
		t.Fatalf("window = %v want 24h", got)
	}
	wantEnd := time.Date(2026, 1, 3, 1, 0, 0, 0, time.UTC)
	if !byUID["long"].WindowEnd.Equal(wantEnd) {
		t.Fatalf("window end = %v want %v", byUID["long"].WindowEnd, wantEnd)
	}
	if anchors[0].FindingUID != "arnonly" {
		t.Fatalf("CRITICAL must sort first: %v", anchors[0].FindingUID)
	}
}

func enabledEnricher(fake *fakeLookupClient, logger *slog.Logger) *ActivityEnricher {
	return &ActivityEnricher{Client: fake, TargetConfig: CloudTrailLookupConfig{Enabled: true}, EnvEnabled: true, Logger: logger}
}

func makeAnchors(n int) []FindingAnchor {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	out := make([]FindingAnchor, n)
	for i := range out {
		out[i] = FindingAnchor{
			FindingUID: fmt.Sprintf("f%02d", i), UpdatedAt: "2026-01-01T01:00:00Z", SeverityLabel: "HIGH",
			AnchorKind: awsv1.CloudTrailAnchorKindAccessKeyID, AnchorValue: fmt.Sprintf("AKIA%02d", i), WindowStart: start, WindowEnd: start.Add(2 * time.Hour),
		}
	}
	return out
}

func TestEnrichCapsAndWarnings(t *testing.T) {
	t.Parallel()
	// 21 anchors -> 20 + cap warning; 60 events -> 50 truncated.
	many := make([]awsv1.CloudTrailActivityEvent, 60)
	for i := range many {
		many[i] = awsv1.CloudTrailActivityEvent{EventID: fmt.Sprintf("e%d", i), EventTime: "2026-01-01T01:00:00Z", EventSource: "s3.amazonaws.com", EventName: "GetObject", AWSRegion: "us-east-1"}
	}
	fake := &fakeLookupClient{fn: func(ActivityLookupRequest) (ActivityLookupResult, error) {
		return ActivityLookupResult{Events: many}, nil
	}}
	summaries, warnings, err := enabledEnricher(fake, nil).Enrich(context.Background(), testBoundary(), makeAnchors(21))
	if err != nil {
		t.Fatal(err)
	}
	if fake.count() != 20 || len(summaries) != 20 {
		t.Fatalf("calls=%d summaries=%d want 20", fake.count(), len(summaries))
	}
	if len(summaries[0].Events) != 50 || !summaries[0].Truncated {
		t.Fatalf("events=%d truncated=%v want 50/true", len(summaries[0].Events), summaries[0].Truncated)
	}
	kinds := map[string]int{}
	for _, w := range warnings {
		kinds[w.WarningKind]++
		if w.Attributes["operation"] == "" || w.Attributes["resource"] == "" || w.Attributes["effect"] == "" {
			t.Fatalf("warning missing identity attrs: %+v", w)
		}
	}
	if kinds[WarningKindCloudTrailLookupCapped] != 2 {
		t.Fatalf("warnings = %v want 2 capped", kinds)
	}
}

func TestEnrichPermissionDeniedAndThrottled(t *testing.T) {
	t.Parallel()
	fake := &fakeLookupClient{fn: func(ActivityLookupRequest) (ActivityLookupResult, error) {
		return ActivityLookupResult{}, fmt.Errorf("wrap: %w", ErrLookupPermissionDenied)
	}}
	summaries, warnings, err := enabledEnricher(fake, nil).Enrich(context.Background(), testBoundary(), makeAnchors(3))
	if err != nil || len(summaries) != 0 || fake.count() != 1 {
		t.Fatalf("denied: err=%v summaries=%d calls=%d want break after 1", err, len(summaries), fake.count())
	}
	if len(warnings) != 1 || warnings[0].WarningKind != awsv1.WarningKindPermissionDenied || warnings[0].ErrorClass != awsv1.ErrorClassAccessDenied {
		t.Fatalf("warnings = %+v", warnings)
	}
	fake2 := &fakeLookupClient{fn: func(ActivityLookupRequest) (ActivityLookupResult, error) {
		return ActivityLookupResult{}, fmt.Errorf("wrap: %w", ErrLookupThrottled)
	}}
	_, warnings, err = enabledEnricher(fake2, nil).Enrich(context.Background(), testBoundary(), makeAnchors(2))
	if err != nil || fake2.count() != 2 || len(warnings) != 1 || warnings[0].ErrorClass != awsv1.ErrorClassThrottled {
		t.Fatalf("throttled: err=%v calls=%d warnings=%+v", err, fake2.count(), warnings)
	}
}

// fake SDK API for adapter tests.
type fakeLookupAPI struct {
	mu    sync.Mutex
	calls []*awscloudtrail.LookupEventsInput
	pages []*awscloudtrail.LookupEventsOutput
	err   error
}

func (f *fakeLookupAPI) LookupEvents(_ context.Context, in *awscloudtrail.LookupEventsInput, _ ...func(*awscloudtrail.Options)) (*awscloudtrail.LookupEventsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, in)
	if f.err != nil {
		return nil, f.err
	}
	idx := len(f.calls) - 1
	if idx < len(f.pages) {
		return f.pages[idx], nil
	}
	return &awscloudtrail.LookupEventsOutput{}, nil
}

func ctEvent(id, body string, resources ...string) cttypes.Event {
	tm := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	ev := cttypes.Event{EventId: aws.String(id), EventTime: &tm, EventSource: aws.String("s3.amazonaws.com"), EventName: aws.String("GetObject"), CloudTrailEvent: aws.String(body)}
	for _, r := range resources {
		ev.Resources = append(ev.Resources, cttypes.Resource{ResourceName: aws.String(r)})
	}
	return ev
}

func fastLimiter() *PacedLookupLimiter {
	return NewPacedLookupLimiter(time.Nanosecond, time.Now, func(context.Context, time.Duration) error { return nil })
}

func TestAdapterRedactionPrincipalFilterAndCaps(t *testing.T) {
	t.Parallel()
	secret := "CANARY-SECRET-VALUE"
	longUA := strings.Repeat("x", 300)
	goodBody := fmt.Sprintf(`{"eventID":"e1","eventTime":"2026-01-01T01:00:00Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","awsRegion":"us-east-1","sourceIPAddress":"1.2.3.4","userAgent":%q,"errorMessage":%q,"requestParameters":{"password":%q},"responseElements":{"token":%q},"additionalEventData":%q,"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/alice","principalId":"P1","accessKeyId":"AKIA1"},"resources":[{"ARN":"arn:aws:s3:::b/k"}]}`, longUA, secret, secret, secret, secret)
	mismatchBody := `{"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111122223333:user/mallory"}}`
	var resources []string
	for i := 0; i < 12; i++ {
		resources = append(resources, fmt.Sprintf("arn:aws:s3:::b/%d", i))
	}
	resources = append(resources, "not-an-arn", "plain-name")
	api := &fakeLookupAPI{pages: []*awscloudtrail.LookupEventsOutput{
		{Events: []cttypes.Event{ctEvent("e1", goodBody, resources...), ctEvent("e2", mismatchBody), ctEvent("e3", "{not-json")}},
	}}
	client := newLookupClientWithAPI(api, "us-east-1", fastLimiter())
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	res, err := client.LookupActivity(context.Background(), ActivityLookupRequest{
		AnchorKind: awsv1.CloudTrailAnchorKindPrincipalARN, AnchorValue: "arn:aws:iam::111122223333:user/alice",
		WindowStart: start, WindowEnd: start.Add(2 * time.Hour), MaxEvents: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("events = %+v want only matching principal", res.Events)
	}
	ev := res.Events[0]
	if ev.UserAgent == nil || len([]rune(*ev.UserAgent)) != 256 {
		t.Fatalf("UA runes not capped at 256")
	}
	if len(ev.ResourceARNs) != 10 {
		t.Fatalf("resource_arns = %d want 10 arn-only: %v", len(ev.ResourceARNs), ev.ResourceARNs)
	}
	encoded, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secret) {
		t.Fatalf("canary leaked: %s", encoded)
	}
	// Username lookup attribute derived from ARN.
	if got := api.calls[0].LookupAttributes[0]; aws.ToString(got.AttributeValue) != "alice" {
		t.Fatalf("username attr = %+v", got)
	}
	if aws.ToInt32(api.calls[0].MaxResults) != 50 {
		t.Fatalf("MaxResults = %v want 50", aws.ToInt32(api.calls[0].MaxResults))
	}
}

func TestAdapterPageCapAndErrorClassification(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	req := ActivityLookupRequest{AnchorKind: awsv1.CloudTrailAnchorKindAccessKeyID, AnchorValue: "AKIA1", WindowStart: start, WindowEnd: start.Add(time.Hour), MaxEvents: 50}
	// 6 pages available -> stop at 5, truncated.
	var pages []*awscloudtrail.LookupEventsOutput
	for i := 0; i < 6; i++ {
		pages = append(pages, &awscloudtrail.LookupEventsOutput{
			Events:    []cttypes.Event{ctEvent(fmt.Sprintf("e%d", i), `{"awsRegion":"us-east-1"}`)},
			NextToken: aws.String(fmt.Sprintf("tok%d", i)),
		})
	}
	api := &fakeLookupAPI{pages: pages}
	res, err := newLookupClientWithAPI(api, "us-east-1", fastLimiter()).LookupActivity(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(api.calls) != 5 || !res.Truncated || len(res.Events) != 5 {
		t.Fatalf("calls=%d truncated=%v events=%d want 5/true/5", len(api.calls), res.Truncated, len(res.Events))
	}
	// AccessDenied smithy error.
	for _, code := range []string{"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "UnauthorizedException"} {
		apiErr := &fakeLookupAPI{err: &smithy.GenericAPIError{Code: code, Message: "nope"}}
		_, err := newLookupClientWithAPI(apiErr, "us-east-1", fastLimiter()).LookupActivity(context.Background(), req)
		if !errors.Is(err, ErrLookupPermissionDenied) {
			t.Fatalf("code %s: err = %v want permission denied", code, err)
		}
	}
	apiErr := &fakeLookupAPI{err: &smithy.GenericAPIError{Code: "ThrottlingException", Message: "slow"}}
	_, err = newLookupClientWithAPI(apiErr, "us-east-1", fastLimiter()).LookupActivity(context.Background(), req)
	if !errors.Is(err, ErrLookupThrottled) {
		t.Fatalf("throttle err = %v", err)
	}
}

func TestSharedLimiterRegistryAndConcurrency(t *testing.T) {
	t.Parallel()
	a1 := sharedLookupLimiter("999988887777", "eu-west-1")
	a2 := sharedLookupLimiter("999988887777", "eu-west-1")
	b := sharedLookupLimiter("999988887777", "eu-central-1")
	if a1 != a2 || a1 == b {
		t.Fatal("registry must share per (account,region) and split by region")
	}
	// Concurrent Wait race-safety with zero-delay sleep.
	lim := NewPacedLookupLimiter(time.Second, func() time.Time { return time.Unix(0, 0) }, func(context.Context, time.Duration) error { return nil })
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := lim.Wait(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

func TestCollectReportCloudTrailWiring(t *testing.T) {
	t.Parallel()
	finding := gdFinding("gd-1", "HIGH", &securityfindingv1.ActorSummary{AccessKeyID: strPtr("AKIAEXAMPLE")})
	newCollector := func(fake *fakeLookupClient, env string) Collector {
		var regions []string
		return Collector{
			LoadConfig: fakeConfig(&regions), VerifyIdentity: verifiedIdentity,
			LookupGetenv:            func(string) string { return env },
			CloudTrailLookupFactory: func(_ context.Context, _ aws.Config, _, _ string) ActivityLookupClient { return fake },
			Loaders: map[string]Loader{
				"guardduty": func(_ context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
					return []collector.Record{{ID: "r1", Name: "f", SecurityFindings: []collector.SecurityFindingObservation{finding}}}, nil
				},
			},
		}
	}
	cfgOn := Config{AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"guardduty"}, CloudTrailLookup: CloudTrailLookupConfig{Enabled: true}}
	// Both on.
	fake := &fakeLookupClient{}
	out, err := newCollector(fake, "true").CollectReport(context.Background(), cfgOn)
	if err != nil {
		t.Fatal(err)
	}
	if fake.count() != 1 || len(out.CloudTrailActivitySummaries) != 1 {
		t.Fatalf("calls=%d summaries=%d", fake.count(), len(out.CloudTrailActivitySummaries))
	}
	if fake.calls[0].AnchorKind != awsv1.CloudTrailAnchorKindAccessKeyID || fake.calls[0].AnchorValue != "AKIAEXAMPLE" {
		t.Fatalf("call = %+v", fake.calls[0])
	}
	// Env off.
	fake2 := &fakeLookupClient{}
	out, err = newCollector(fake2, "").CollectReport(context.Background(), cfgOn)
	if err != nil || fake2.count() != 0 || len(out.CloudTrailActivitySummaries) != 0 {
		t.Fatalf("env off: err=%v calls=%d", err, fake2.count())
	}
	// Scope off.
	cfgOff := cfgOn
	cfgOff.CloudTrailLookup = CloudTrailLookupConfig{}
	fake3 := &fakeLookupClient{}
	if _, err = newCollector(fake3, "true").CollectReport(context.Background(), cfgOff); err != nil || fake3.count() != 0 {
		t.Fatalf("scope off: err=%v calls=%d", err, fake3.count())
	}
	// Bad env fails the claim naming the var.
	if _, err = newCollector(&fakeLookupClient{}, "banana").CollectReport(context.Background(), cfgOn); err == nil || !strings.Contains(err.Error(), EnvAWSCloudTrailLookupEnabled) {
		t.Fatalf("bad env err = %v", err)
	}
	// AccessDenied -> warning, claim still succeeds.
	fakeDenied := &fakeLookupClient{fn: func(ActivityLookupRequest) (ActivityLookupResult, error) {
		return ActivityLookupResult{}, fmt.Errorf("x: %w", ErrLookupPermissionDenied)
	}}
	out, err = newCollector(fakeDenied, "true").CollectReport(context.Background(), cfgOn)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range out.WarningObservations {
		if w.WarningKind == awsv1.WarningKindPermissionDenied {
			found = true
		}
	}
	if !found || len(out.Warnings) == 0 {
		t.Fatalf("denied outcome warnings = %+v / %v", out.WarningObservations, out.Warnings)
	}
	// Throttled -> warning, claim still succeeds.
	fakeThr := &fakeLookupClient{fn: func(ActivityLookupRequest) (ActivityLookupResult, error) {
		return ActivityLookupResult{}, fmt.Errorf("x: %w", ErrLookupThrottled)
	}}
	out, err = newCollector(fakeThr, "true").CollectReport(context.Background(), cfgOn)
	if err != nil || len(out.Warnings) == 0 {
		t.Fatalf("throttled outcome: err=%v warnings=%v", err, out.Warnings)
	}
}

func TestEnrichAuditLogHashedOnly(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	fake := &fakeLookupClient{}
	_, _, err := enabledEnricher(fake, logger).Enrich(context.Background(), testBoundary(), makeAnchors(1))
	if err != nil {
		t.Fatal(err)
	}
	log := buf.String()
	if strings.Contains(log, "AKIA00") {
		t.Fatalf("raw anchor leaked in log: %s", log)
	}
	if !strings.Contains(log, "anchor_hash="+hashLookupAnchor(awsv1.CloudTrailAnchorKindAccessKeyID, "AKIA00")) {
		t.Fatalf("log missing anchor hash: %s", log)
	}
	if !strings.Contains(log, "outcome=ok") || !strings.Contains(log, "event_count=1") {
		t.Fatalf("log missing outcome/count: %s", log)
	}
}
