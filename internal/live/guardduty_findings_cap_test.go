// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestGuardDutyMaxFindingsZeroDisablesFindingCollection(t *testing.T) {
	t.Parallel()

	var listFindingsCalls atomic.Int32
	var getFindingsCalls atomic.Int32
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-disabled-findings"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-disabled-findings":
			serveJSON(t, `{"status":"ENABLED","findingPublishingFrequency":"SIX_HOURS"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-disabled-findings/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/findings"):
			listFindingsCalls.Add(1)
			t.Errorf("ListFindings called when max_findings=0: %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/findings/get"):
			getFindingsCalls.Add(1)
			t.Errorf("GetFindings called when max_findings=0: %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		default:
			t.Errorf("unexpected guardduty request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	parsed, err := ParseConfig(map[string]any{
		"target_scopes":    map[string]any{"account_id": "123456789012"},
		"allowed_regions":  []any{"us-east-1"},
		"allowed_services": []any{"guardduty"},
		"guardduty":        map[string]any{"findings": map[string]any{"max_findings": 0.0}},
	})
	if err != nil {
		t.Fatalf("ParseConfig error = %v", err)
	}

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC) },
	}
	outcome, err := reader.CollectReport(context.Background(), parsed)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if listFindingsCalls.Load() != 0 || getFindingsCalls.Load() != 0 {
		t.Fatalf("calls list=%d get=%d, want 0 and 0", listFindingsCalls.Load(), getFindingsCalls.Load())
	}
	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if res.State != sdk.ResultComplete {
		t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultComplete)
	}
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeGuardDutyDetector)) != 1 {
		t.Fatal("expected aws_guardduty_detector resource fact when findings are disabled")
	}
	for _, f := range res.Facts {
		if f.Kind == collector.CloudKindSecurityFinding {
			t.Fatal("unexpected cloud_security_finding fact when max_findings=0")
		}
	}
}

func TestGuardDutyClaimWideCapAcrossRegionsAndDetectors(t *testing.T) {
	t.Parallel()

	eastCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-e1","det-e2"]}`)(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/detector/") && !strings.Contains(r.URL.Path, "/publishingDestination"):
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/publishingDestination"):
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-e1/findings":
			serveJSON(t, `{"findingIds":["e1-f1","e1-f2"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-e2/findings":
			serveJSON(t, `{"findingIds":["e2-f1","e2-f2"]}`)(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/findings/get"):
			var body struct {
				FindingIds []string `json:"findingIds"`
			}
			mustDecodeJSON(t, r, &body)
			serveJSON(t, mustFindingsResponse(body.FindingIds))(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/findings/statistics"):
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	westCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-w1","det-w2"]}`)(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/detector/") && !strings.Contains(r.URL.Path, "/publishingDestination"):
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/publishingDestination"):
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-w1/findings":
			var body struct {
				MaxResults int32 `json:"maxResults"`
			}
			mustDecodeJSON(t, r, &body)
			if body.MaxResults != 1 {
				t.Errorf("det-w1 probe MaxResults = %d, want 1", body.MaxResults)
			}
			serveJSON(t, `{"findingIds":["w1-f1"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-w2/findings":
			serveJSON(t, `{"findingIds":[]}`)(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/findings/get"):
			t.Errorf("unexpected GetFindings in exhausted region: %s", r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/findings/statistics"):
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	euCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-eu1"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-eu1":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-eu1/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-eu1/findings":
			serveJSON(t, `{"findingIds":["eu1-f1","eu1-f2","eu1-f3"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-eu1/findings/get":
			var body struct {
				FindingIds []string `json:"findingIds"`
			}
			mustDecodeJSON(t, r, &body)
			serveJSON(t, mustFindingsResponse(body.FindingIds))(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-eu1/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	reader := Collector{
		LoadConfig: func(_ context.Context, region string) (aws.Config, error) {
			switch region {
			case "us-east-1":
				return eastCfg, nil
			case "us-west-2":
				return westCfg, nil
			default:
				return euCfg, nil
			}
		},
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC) },
	}

	// Case 1: us-east-1 consumes 4/4 exactly (2 detectors x 2 findings); us-west-2
	// has det-w1 (has 1 finding -> emits truncation warning) and det-w2 (empty -> no warning).
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"us-east-1", "us-west-2"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 4},
	})
	if err != nil {
		t.Fatalf("CollectReport(multi-region) error = %v", err)
	}
	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if res.State != sdk.ResultPartial {
		t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultPartial)
	}
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeGuardDutyDetector)) != 4 {
		t.Fatalf("detectors = %d, want 4", len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeGuardDutyDetector)))
	}
	var count int
	for _, f := range res.Facts {
		if f.Kind == collector.CloudKindSecurityFinding {
			count++
		}
	}
	if count != 4 {
		t.Fatalf("cloud_security_finding facts = %d, want 4", count)
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 {
		t.Fatalf("warnings = %d, want 1 (only det-w1 with findings): %+v", len(warnings), warnings)
	}
	attrs := nestedAttributesFromFact(t, warnings[0])
	if attrs["operation"] != "ListFindings" || attrs["resource"] != "det-w1" || attrs["effect"] != "guardduty-findings-cap-truncated" || attrs["finding_limit"] != float64(4) {
		t.Fatalf("unexpected truncation warning attrs: %+v", attrs)
	}

	// Case 2: eu-west-1 (3 findings) + us-east-1 (4 findings across 2 detectors) with claim cap 5.
	splitOutcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"eu-west-1", "us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 5},
	})
	if err != nil {
		t.Fatalf("CollectReport(split cap) error = %v", err)
	}
	if len(splitOutcome.SecurityFindings) != 5 {
		t.Fatalf("split SecurityFindings = %d, want 5", len(splitOutcome.SecurityFindings))
	}
	if len(splitOutcome.WarningObservations) != 1 {
		t.Fatalf("split warnings = %d, want 1 (det-e2): %+v", len(splitOutcome.WarningObservations), splitOutcome.WarningObservations)
	}
	w := splitOutcome.WarningObservations[0]
	if w.Attributes["operation"] != "ListFindings" || w.Attributes["resource"] != "det-e2" || w.Attributes["effect"] != "guardduty-findings-cap-truncated" || w.Attributes["finding_limit"] != 5 {
		t.Fatalf("unexpected split warning: %+v", w)
	}
}

func TestGuardDutyGetFindingsAccessDeniedAfterCappedListFindings(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-denied-batch0"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-denied-batch0":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-denied-batch0/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-denied-batch0/findings":
			serveJSON(t, `{"findingIds":["f1","f2","f3","f4"],"nextToken":"more"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-denied-batch0/findings/get":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-denied-batch0/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 2},
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 {
		t.Fatalf("warnings = %d, want 1 (only guardduty-findings-unavailable): %+v", len(warnings), warnings)
	}
	attrs := nestedAttributesFromFact(t, warnings[0])
	if attrs["operation"] != "GetFindings" || attrs["effect"] != "guardduty-findings-unavailable" {
		t.Fatalf("unexpected warning attrs = %+v, want GetFindings guardduty-findings-unavailable", attrs)
	}
}

func TestGuardDutySeverityScoreNormalizationAndMinSeverityNil(t *testing.T) {
	t.Parallel()

	f64 := func(v float64) *float64 { return &v }
	scoreCases := []struct {
		in      *float64
		wantNil bool
		want    float64
	}{
		{nil, true, 0},
		{f64(math.NaN()), true, 0},
		{f64(math.Inf(1)), true, 0},
		{f64(0.0), false, 0.0},
		{f64(-2.0), false, 0.0},
		{f64(0.1), false, 1.0},
		{f64(4.12), false, 41.2},
		{f64(8.9), false, 89.0},
		{f64(10.0), false, 100.0},
		{f64(12.5), false, 100.0},
	}
	for _, tc := range scoreCases {
		got := normalizeGuardDutySeverityScore(tc.in)
		if tc.wantNil {
			if got != nil {
				t.Fatalf("normalizeGuardDutySeverityScore(%v) = %v, want nil", tc.in, *got)
			}
			continue
		}
		if got == nil || *got != tc.want {
			t.Fatalf("normalizeGuardDutySeverityScore(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-nilsev"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-nilsev":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-nilsev/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-nilsev/findings":
			serveJSON(t, `{"findingIds":["f-nil","f-low","f-high"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-nilsev/findings/get":
			serveJSON(t, `{"findings":[`+
				`{"id":"f-nil","type":"Recon:EC2/Portscan","title":"nil severity"},`+
				`{"id":"f-low","type":"Recon:EC2/Portscan","title":"below min","severity":4.2},`+
				`{"id":"f-high","type":"Recon:EC2/Portscan","title":"above min","severity":4.5}`+
				`]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-nilsev/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	minSev := 4.5
	rows, err := listGuardDutyWithConfig(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, GuardDutyFindingsConfig{
		MaxFindings: 10,
		MinSeverity: &minSev,
	}, time.Now().UTC())
	if err != nil {
		t.Fatalf("listGuardDutyWithConfig error = %v", err)
	}
	if len(rows) != 1 || len(rows[0].SecurityFindings) != 1 || rows[0].SecurityFindings[0].FindingID != "f-high" {
		t.Fatalf("got findings = %+v, want only f-high", rows[0].SecurityFindings)
	}

	// Verify leading slash trimming on IAM principal ARNs.
	if got := guardDutyIAMPrincipalARN(&guarddutytypes.AccessKeyDetails{
		UserName: aws.String("///app-role/session"),
		UserType: aws.String("AssumedRole"),
	}, "aws", "123456789012"); got != "arn:aws:iam::123456789012:role/app-role" {
		t.Fatalf("AssumedRole leading slash ARN = %q", got)
	}
	if got := guardDutyIAMPrincipalARN(&guarddutytypes.AccessKeyDetails{
		UserName: aws.String("/"),
		UserType: aws.String("IAMUser"),
	}, "aws", "123456789012"); got != "" {
		t.Fatalf("slash-only IAMUser ARN = %q, want empty", got)
	}
}
