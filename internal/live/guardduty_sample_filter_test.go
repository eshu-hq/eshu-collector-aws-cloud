// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const sampleCriterionKey = "service.additionalInfo.sample"

func TestParseConfigGuardDutyIncludeSampleFindings(t *testing.T) {
	t.Parallel()

	defaults, err := ParseConfig(hostConfig())
	if err != nil {
		t.Fatalf("ParseConfig(defaults) error = %v", err)
	}
	if defaults.GuardDutyFindings.IncludeSampleFindings {
		t.Fatal("IncludeSampleFindings defaults to true, want false")
	}

	for name, section := range map[string]map[string]any{
		"snake case": {"include_sample_findings": true},
		"camel case": {"includeSampleFindings": true},
	} {
		cfg := hostConfig()
		cfg["guardduty"] = map[string]any{"findings": section}
		parsed, err := ParseConfig(cfg)
		if err != nil {
			t.Fatalf("ParseConfig(%s) error = %v", name, err)
		}
		if !parsed.GuardDutyFindings.IncludeSampleFindings {
			t.Fatalf("%s: IncludeSampleFindings = false, want true", name)
		}
	}

	explicitFalse := hostConfig()
	explicitFalse["guardduty"] = map[string]any{"findings": map[string]any{"include_sample_findings": false}}
	parsed, err := ParseConfig(explicitFalse)
	if err != nil || parsed.GuardDutyFindings.IncludeSampleFindings {
		t.Fatalf("explicit false: parsed=%+v err=%v, want false/nil", parsed.GuardDutyFindings, err)
	}
}

func TestParseConfigRejectsNonBooleanIncludeSampleFindings(t *testing.T) {
	t.Parallel()

	for name, value := range map[string]any{"string": "true", "number": 1.0, "list": []any{true}} {
		value := value
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			cfg["guardduty"] = map[string]any{"findings": map[string]any{"include_sample_findings": value}}
			_, err := ParseConfig(cfg)
			if err == nil || !strings.Contains(err.Error(), "include_sample_findings") || !strings.Contains(err.Error(), "boolean") {
				t.Fatalf("ParseConfig(%s) error = %v, want include_sample_findings boolean failure", name, err)
			}
		})
	}
}

func TestGuardDutyFindingCriteriaExcludesSamplesUnlessIncluded(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	excluded := guardDutyFindingCriteria(GuardDutyFindingsConfig{MaxFindings: 10}, "123456789012", now)
	cond, ok := excluded.Criterion[sampleCriterionKey]
	if !ok || len(cond.NotEquals) != 1 || cond.NotEquals[0] != "true" || len(cond.Equals) != 0 {
		t.Fatalf("default criterion %q = %+v (present=%v), want NotEquals [true]", sampleCriterionKey, cond, ok)
	}
	if _, ok := excluded.Criterion["service.archived"]; !ok {
		t.Fatal("service.archived criterion dropped")
	}

	included := guardDutyFindingCriteria(GuardDutyFindingsConfig{MaxFindings: 10, IncludeSampleFindings: true}, "123456789012", now)
	if _, ok := included.Criterion[sampleCriterionKey]; ok {
		t.Fatalf("include_sample_findings=true still sends %q", sampleCriterionKey)
	}
}

const (
	sampleFindingJSON = `{"id":"f-sample","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-s/finding/f-sample","accountId":"123456789012","region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"sample","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false,"count":1,"additionalInfo":{"type":"default","value":"{\"sample\":true}"}}}`
	realFindingJSON   = `{"id":"f-real","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-s/finding/f-real","accountId":"123456789012","region":"us-east-1","type":"Recon:IAMUser/UserPermissions","title":"real","severity":5.0,"createdAt":"2026-12-08T17:00:00Z","updatedAt":"2026-12-08T17:10:00Z","service":{"archived":false,"count":1,"action":{"actionType":"AWS_API_CALL","awsApiCallAction":{"api":"ListUsers","serviceName":"iam","callerType":"Remote IP"}}},"resource":{"accessKeyDetails":{"accessKeyId":"ASIAEXAMPLE","principalId":"AROA123456:alice@example.com","userName":"AWSReservedSSO_Admin_abc123","userType":"AssumedRole"}}}`
)

// collectSampleScenario runs a GuardDuty claim against a stub that lists a
// sample finding followed by a realObs one, and returns the ListFindings
// criteria the collector sent plus the emitted findings keyed by finding id.
func collectSampleScenario(t *testing.T, cfg GuardDutyFindingsConfig) (map[string]any, map[string]collector.SecurityFindingObservation) {
	t.Helper()
	var criteria map[string]any
	outcome := collectSampleOutcome(t, cfg, &criteria)
	byID := make(map[string]collector.SecurityFindingObservation, len(outcome.SecurityFindings))
	for _, f := range outcome.SecurityFindings {
		byID[f.FindingID] = f
	}
	return criteria, byID
}

// collectSampleOutcome is collectSampleScenario's collector run; when
// criteriaOut is non-nil it receives the last ListFindings criteria sent.
func collectSampleOutcome(t *testing.T, cfg GuardDutyFindingsConfig, criteriaOut *map[string]any) Outcome {
	t.Helper()
	var mu sync.Mutex
	awsCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-s"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-s":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-s/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-s/findings":
			var body struct {
				FindingCriteria map[string]any `json:"findingCriteria"`
			}
			mustDecodeJSON(t, r, &body)
			mu.Lock()
			if criteriaOut != nil {
				*criteriaOut = body.FindingCriteria
			}
			mu.Unlock()
			serveJSON(t, `{"findingIds":["f-sample","f-real"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-s/findings/get":
			serveJSON(t, `{"findings":[`+sampleFindingJSON+`,`+realFindingJSON+`]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-s/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return awsCfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC) },
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: cfg,
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	return outcome
}

func criterionFor(t *testing.T, criteria map[string]any, key string) (map[string]any, bool) {
	t.Helper()
	root, ok := criteria["criterion"].(map[string]any)
	if !ok {
		t.Fatalf("ListFindings criteria = %#v, want a criterion map", criteria)
	}
	raw, ok := root[key]
	if !ok {
		return nil, false
	}
	cond, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("criterion %q = %#v, want a condition map", key, raw)
	}
	return cond, true
}

func TestGuardDutyDefaultCollectionSendsSampleExclusionAndDropsSamples(t *testing.T) {
	t.Parallel()

	criteria, findings := collectSampleScenario(t, GuardDutyFindingsConfig{MaxFindings: 10})
	cond, ok := criterionFor(t, criteria, sampleCriterionKey)
	if !ok {
		t.Fatalf("ListFindings criteria %#v lack %q", criteria, sampleCriterionKey)
	}
	raw, err := json.Marshal(cond)
	if err != nil {
		t.Fatalf("json.Marshal(sample criterion) error = %v", err)
	}
	if string(raw) != `{"notEquals":["true"]}` {
		t.Fatalf("sample criterion = %s, want {\"notEquals\":[\"true\"]}", raw)
	}
	if _, ok := findings["f-sample"]; ok {
		t.Fatal("sample finding emitted despite include_sample_findings=false")
	}
	realObs, ok := findings["f-real"]
	if !ok || len(findings) != 1 {
		t.Fatalf("findings = %v, want only f-real", findings)
	}
	if realObs.IsSample != nil {
		t.Fatalf("real finding IsSample = %v, want nil (GuardDuty did not report it)", *realObs.IsSample)
	}
}

func TestGuardDutyIncludeSamplesOmitsExclusionAndStampsIsSample(t *testing.T) {
	t.Parallel()

	criteria, findings := collectSampleScenario(t, GuardDutyFindingsConfig{MaxFindings: 10, IncludeSampleFindings: true})
	if _, ok := criterionFor(t, criteria, sampleCriterionKey); ok {
		t.Fatalf("criteria %#v still carry %q with include_sample_findings=true", criteria, sampleCriterionKey)
	}
	sample, ok := findings["f-sample"]
	if !ok || sample.IsSample == nil || !*sample.IsSample {
		t.Fatalf("sample finding = %+v (present=%v), want IsSample=true", sample.IsSample, ok)
	}
	realObs, ok := findings["f-real"]
	if !ok || realObs.IsSample != nil {
		t.Fatalf("real finding present=%v IsSample=%v, want present with nil", ok, realObs.IsSample)
	}
}

func TestGuardDutyCollectionEmitsSessionIdentityAndSampleFlagOnFacts(t *testing.T) {
	t.Parallel()

	outcome := collectSampleOutcome(t, GuardDutyFindingsConfig{MaxFindings: 10, IncludeSampleFindings: true}, nil)
	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}

	byID := make(map[string]securityfindingv1.CloudSecurityFinding)
	for _, f := range res.Facts {
		if f.Kind != collector.CloudKindSecurityFinding {
			continue
		}
		decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
			FactKind: f.Kind, SchemaVersion: f.SchemaVersion, Payload: f.Payload,
		})
		if err != nil {
			t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
		}
		byID[decoded.FindingID] = decoded
	}
	if len(byID) != 2 {
		t.Fatalf("cloud_security_finding facts = %d, want 2", len(byID))
	}
	if got := byID["f-sample"].IsSample; got == nil || !*got {
		t.Fatalf("f-sample IsSample = %v, want true", got)
	}
	realFinding := byID["f-real"]
	if realFinding.IsSample != nil {
		t.Fatalf("f-real IsSample = %v, want nil", *realFinding.IsSample)
	}
	actor := realFinding.ActorSummary
	if actor == nil {
		t.Fatal("f-real ActorSummary = nil")
	}
	assertStrPtr(t, "PrincipalARN", actor.PrincipalARN, "arn:aws:iam::123456789012:role/AWSReservedSSO_Admin_abc123")
	assertStrPtr(t, "PrincipalID", actor.PrincipalID, "AROA123456:alice@example.com")
	assertStrPtr(t, "RoleSessionName", actor.RoleSessionName, "alice@example.com")
	assertStrPtr(t, "UserName", actor.UserName, "AWSReservedSSO_Admin_abc123")
}

// TestGuardDutyDroppedSampleDoesNotConsumeClaimWideCap proves the claim-wide
// budget is spent only on emitted findings. A sample that slips past the
// server-side criterion takes a per-detector id slot but must not take the
// claim's only finding slot, or the next detector's real finding would be cut.
func TestGuardDutyDroppedSampleDoesNotConsumeClaimWideCap(t *testing.T) {
	t.Parallel()

	awsCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-1","det-2"]}`)(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/detector/") && !strings.HasSuffix(r.URL.Path, "/publishingDestination"):
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/publishingDestination"):
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings":
			serveJSON(t, `{"findingIds":["f-sample"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-2/findings":
			serveJSON(t, `{"findingIds":["f-real"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/get":
			serveJSON(t, `{"findings":[`+sampleFindingJSON+`]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-2/findings/get":
			serveJSON(t, `{"findings":[`+realFindingJSON+`]}`)(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/findings/statistics"):
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return awsCfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC) },
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 1},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if len(outcome.SecurityFindings) != 1 || outcome.SecurityFindings[0].FindingID != "f-real" {
		t.Fatalf("SecurityFindings = %+v, want only f-real", outcome.SecurityFindings)
	}
	for _, w := range outcome.WarningObservations {
		if w.Attributes["effect"] == "guardduty-findings-cap-truncated" {
			t.Fatalf("unexpected cap-truncated warning: %+v", w)
		}
	}
}
