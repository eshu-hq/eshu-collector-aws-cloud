// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsguardduty "github.com/aws/aws-sdk-go-v2/service/guardduty"
	awssecurityhub "github.com/aws/aws-sdk-go-v2/service/securityhub"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func attemptFactOutcome(t *testing.T, result sdk.Result) string {
	t.Helper()
	for _, fact := range result.Facts {
		if fact.Kind != collector.AWSKindServiceAttempt {
			continue
		}
		decoded, err := factschema.DecodeAWSServiceAttempt(factschema.Envelope{
			FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		return decoded.Outcome
	}
	t.Fatal("no attempt fact")
	return ""
}

func digestForAttempt(t *testing.T, generation, outcome string) string {
	t.Helper()
	observedAt := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID: collector.ComponentID, InstanceID: "collector",
		CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
		Scope:       sdk.Scope{ID: "aws:111122223333:us-east-1", Kind: "component"},
		SourceRunID: "run", GenerationID: generation, WorkItemID: "w1", FencingToken: "token",
		Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
	}
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1, State: sdk.ResultComplete,
		Claim: claim, Generation: sdk.Generation{ID: generation, ObservedAt: observedAt},
		Statuses: []sdk.Status{{Class: sdk.StatusComplete}},
	}
	outcomeObs := newEmptyOutcome()
	outcomeObs.recordServiceAttempt("111122223333", "guardduty", "us-east-1", outcome)
	_, digest, err := AppendOutcomeFacts(result, outcomeObs, "aws://111122223333/us-east-1", collector.DefaultResourceUse())
	if err != nil {
		t.Fatal(err)
	}
	if digest == "" {
		t.Fatal("empty digest for attempt")
	}
	return digest
}

// A clean attempt is generation-invariant in the digest, but its outcome
// transitions always bust it.
func TestTypedDigestGenerationInvariantOutcomeBound(t *testing.T) {
	t.Parallel()
	g1 := digestForAttempt(t, "g1", awsv1.AttemptOutcomeSucceeded)
	g2 := digestForAttempt(t, "g2", awsv1.AttemptOutcomeSucceeded)
	if g1 != g2 {
		t.Fatalf("digest churns across generations: %q vs %q", g1, g2)
	}
	degraded := digestForAttempt(t, "g1", awsv1.AttemptOutcomeDegraded)
	failed := digestForAttempt(t, "g1", awsv1.AttemptOutcomeFailed)
	if degraded == g1 || failed == g1 || degraded == failed {
		t.Fatalf("outcome transitions must bust digest: ok=%q degraded=%q failed=%q", g1, degraded, failed)
	}
}

func TestRecordServiceAttemptPrecedenceFailClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		first, second, want string
	}{
		{awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeFailed, awsv1.AttemptOutcomeFailed},
		{awsv1.AttemptOutcomeFailed, awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeFailed},
		{awsv1.AttemptOutcomeDegraded, awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeDegraded},
		{awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeDegraded, awsv1.AttemptOutcomeDegraded},
	} {
		o := newEmptyOutcome()
		o.recordServiceAttempt("111122223333", "sqs", "us-east-1", tc.first)
		o.recordServiceAttempt("111122223333", "sqs", "us-east-1", tc.second)
		if len(o.ServiceAttempts) != 1 || o.ServiceAttempts[0].Outcome != tc.want {
			t.Fatalf("%s then %s = %+v, want %s", tc.first, tc.second, o.ServiceAttempts, tc.want)
		}
	}
}

// max_findings: 0 disables finding reads, so coverage is degraded.
func TestFindingsDisabledAttemptsDegraded(t *testing.T) {
	t.Parallel()
	gdCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-1"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/publishingDestination"):
			serveJSON(t, `{"destinations":[]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	shCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	inCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
		case r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.URL.Path == "/findings/list":
			serveJSON(t, `{"findings":[]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	for _, tc := range []struct {
		service string
		cfg     aws.Config
		extra   map[string]any
	}{
		{"guardduty", gdCfg, map[string]any{"guardduty": map[string]any{"findings": map[string]any{"max_findings": 0.0}}}},
		{"securityhub", shCfg, map[string]any{"securityhub": map[string]any{"findings": map[string]any{"max_findings": 0.0}}}},
		{"inspector2", inCfg, map[string]any{"inspector2": map[string]any{"findings": map[string]any{"max_findings": 0.0}}}},
	} {
		raw := map[string]any{
			"target_scopes":    map[string]any{"account_id": "123456789012"},
			"allowed_regions":  []any{"us-east-1"},
			"allowed_services": []any{tc.service},
		}
		for k, v := range tc.extra {
			raw[k] = v
		}
		parsed, err := ParseConfig(raw)
		if err != nil {
			t.Fatalf("%s ParseConfig: %v", tc.service, err)
		}
		cfg := tc.cfg
		reader := Collector{
			LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
			VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
				return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
			},
			Now: cfgTimeFixed,
		}
		outcome, err := reader.CollectReport(context.Background(), parsed)
		if err != nil {
			t.Fatalf("%s CollectReport: %v", tc.service, err)
		}
		if got := attemptsByPair(outcome); got[tc.service+"/us-east-1"] != awsv1.AttemptOutcomeDegraded {
			t.Fatalf("%s max_findings=0 attempt = %q, want degraded: %+v", tc.service, got[tc.service+"/us-east-1"], outcome.ServiceAttempts)
		}
	}
}

// GuardDuty cap hit with every kept finding filtered out by min_severity
// is still truncated coverage.
func TestGuardDutyCapTruncatedWhenFilteredToZero(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/findings/get"):
			serveJSON(t, mustFindingsResponse([]string{"f1"}))(w, r)
		case strings.HasSuffix(r.URL.Path, "/findings"):
			serveJSON(t, `{"findingIds":["f1","f2"]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	client := awsguardduty.NewFromConfig(cfg)
	minSev := 9.0
	findingsCfg := GuardDutyFindingsConfig{MaxFindings: 1, MinSeverity: &minSev}
	findings, denials, err := guardDutyDetectorFindings(context.Background(), client, "det-1", "us-east-1",
		VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, findingsCfg, newGuardDutyFindingBudget(findingsCfg), cfgTimeFixed(), &foreignAccountTally{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("findings = %d, want 0 filtered", len(findings))
	}
	found := false
	for _, d := range denials {
		if d.effect == "guardduty-findings-cap-truncated" {
			found = true
		}
	}
	if !found {
		t.Fatalf("denials = %+v, want cap-truncated denial", denials)
	}
}

// Security Hub probe: empty page with a NextToken still means more findings.
func TestSecurityHubProbeEmptyPageWithNextToken(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSON(t, `{"Findings":[],"NextToken":"more"}`)(w, r)
	}))
	client := awssecurityhub.NewFromConfig(cfg)
	filters := securityHubFindingFilters("GuardDuty", "123456789012", SecurityHubFindingsConfig{}, cfgTimeFixed())
	hasMore, _, _, err := securityHubProductHasAdditionalFindings(context.Background(), client, "GuardDuty",
		"product:GuardDuty", "123456789012", filters, securityHubSortCriteria(), "")
	if err != nil {
		t.Fatal(err)
	}
	if !hasMore {
		t.Fatal("empty page with NextToken reported no more findings")
	}
}

// Payload-budget posture drop degrades the emitted attempt without
// mutating the caller's attempt slice.
func TestInspectorPayloadDropDegradesAttemptWithoutMutatingCaller(t *testing.T) {
	t.Parallel()
	small := payloadPosture("i-small")
	limits := collector.DefaultResourceUse()
	limits.MaxPayloadBytes = posturePayloadSize(t, small) + 512
	outcome := payloadOutcome(small, payloadPosture("i-oversized", oversizedTags(200)...))
	outcome.recordServiceAttempt(payloadTestAccountID, "inspector2", "us-east-1", awsv1.AttemptOutcomeSucceeded)
	result := budgetClaim(t, outcome, limits)
	if got := attemptFactOutcome(t, result); got != awsv1.AttemptOutcomeDegraded {
		t.Fatalf("attempt fact = %q, want degraded after payload drop", got)
	}
	if outcome.ServiceAttempts[0].Outcome != awsv1.AttemptOutcomeSucceeded {
		t.Fatalf("caller attempt mutated to %q, want succeeded", outcome.ServiceAttempts[0].Outcome)
	}
}

// Posture-read denial degrades the region attempt.
func TestPostureReadDenialDegradesAttempt(t *testing.T) {
	t.Parallel()
	outcome := newEmptyOutcome()
	outcome.recordServiceAttempt("111122223333", "inspector2", "us-east-1", awsv1.AttemptOutcomeSucceeded)
	outcome.recordPostureRead(context.Background(), Config{AccountID: "111122223333"}, "us-east-1",
		postureRead{denials: []optionalDenial{newPermissionDenial("ListFindings", "region:us-east-1", "inspector2-findings-unavailable", "AccessDenied")}})
	if got := attemptsByPair(outcome); got["inspector2/us-east-1"] != awsv1.AttemptOutcomeDegraded {
		t.Fatalf("attempt = %q, want degraded after posture denial", got["inspector2/us-east-1"])
	}
}

// A clean empty succeeded attempt is evidence: another failing service
// must not discard the whole claim as read-nothing.
func TestCollectReportKeepsCleanEmptyAttemptBesideFailure(t *testing.T) {
	t.Parallel()
	c := Collector{
		LoadConfig:     fakeConfig(&[]string{}),
		VerifyIdentity: verifiedIdentity,
		Loaders: map[string]Loader{
			"guardduty": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return []collector.Record{}, nil
			},
			"sqs": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
				return nil, errors.New("AccessDenied: ListQueues is denied")
			},
		},
	}
	outcome, err := c.CollectReport(context.Background(), Config{
		AccountID: "111122223333", Regions: []string{"us-east-1"}, Services: []string{"guardduty", "sqs"},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v, want partial outcome kept", err)
	}
	got := attemptsByPair(outcome)
	if got["guardduty/us-east-1"] != awsv1.AttemptOutcomeSucceeded || got["sqs/us-east-1"] != awsv1.AttemptOutcomeFailed {
		t.Fatalf("attempts = %+v", outcome.ServiceAttempts)
	}
}
