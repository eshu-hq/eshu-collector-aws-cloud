// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestGuardDutyDetectorsAndPublishingDestinationsWithEmptyFindings(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			if r.URL.Query().Get("nextToken") == "" {
				serveJSON(t, `{"detectorIds":["det-111"],"nextToken":"p2"}`)(w, r)
				return
			}
			serveJSON(t, `{"detectorIds":["det-222"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-111":
			serveJSON(t, `{"status":"ENABLED","findingPublishingFrequency":"FIFTEEN_MINUTES","tags":{"team":"secops"}}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-222":
			serveJSON(t, `{"status":"DISABLED","findingPublishingFrequency":"SIX_HOURS"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-111/publishingDestination":
			serveJSON(t, `{"destinations":[{"destinationId":"dest-1","destinationType":"S3","status":"PUBLISHING"}]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-222/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-111/publishingDestination/dest-1":
			serveJSON(t, `{"destinationId":"dest-1","destinationType":"S3","status":"PUBLISHING","destinationProperties":{"destinationArn":"arn:aws:s3:::gd-findings-export"}}`)(w, r)
		case r.Method == http.MethodPost && (r.URL.Path == "/detector/det-111/findings" || r.URL.Path == "/detector/det-222/findings"):
			serveJSON(t, `{"findingIds":[]}`)(w, r)
		case r.Method == http.MethodPost && (r.URL.Path == "/detector/det-111/findings/statistics" || r.URL.Path == "/detector/det-222/findings/statistics"):
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			t.Errorf("unexpected guardduty request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "guardduty", "us-east-1", cfg, listGuardDuty)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	facts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeGuardDutyDetector)
	if len(facts) != 2 {
		t.Fatalf("got %d guardduty facts, want 2", len(facts))
	}

	decoded1, err := awsv1.DecodeResourceGuardDutyDetectorAttributes(decodeFactResource(t, facts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceGuardDutyDetectorAttributes(0) = %v", err)
	}
	if decoded1.Status != "ENABLED" || decoded1.FindingPublishingFrequency != "FIFTEEN_MINUTES" {
		t.Fatalf("detector 0 attrs = %+v", decoded1)
	}
	if len(decoded1.PublishingDestinationARNs) != 1 || decoded1.PublishingDestinationARNs[0] != "arn:aws:s3:::gd-findings-export" {
		t.Fatalf("detector 0 dest ARNs = %v", decoded1.PublishingDestinationARNs)
	}
	if len(decoded1.PublishingDestinationTypes) != 1 || decoded1.PublishingDestinationTypes[0] != "S3" {
		t.Fatalf("detector 0 dest types = %v", decoded1.PublishingDestinationTypes)
	}
}

func TestGuardDutyOptionalDenialsDegradeCleanly(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-denied"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-denied":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-denied/publishingDestination":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-denied/findings":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-denied/findings/statistics":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			t.Errorf("unexpected guardduty request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "guardduty", "us-east-1", cfg, listGuardDuty)
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeGuardDutyDetector)) != 1 {
		t.Fatal("expected bare guardduty detector fact on optional denials")
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 4 {
		t.Fatalf("got %d warnings, want 4 (GetDetector, ListPublishingDestinations, ListFindings, GetFindingsStatistics)", len(warnings))
	}
}

func TestGuardDutyDescribeDestinationDenialAndFatalErrors(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-1"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1/publishingDestination":
			serveJSON(t, `{"destinations":[{"destinationId":"dest-1","destinationType":"S3","status":"PUBLISHING"}]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-1/publishingDestination/dest-1":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings":
			serveJSON(t, `{"findingIds":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-1/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			serveJSONError(t, w, http.StatusInternalServerError, "InternalErrorException")
		}
	}))
	_, res := collectSingleServiceOutcome(t, "guardduty", "us-east-1", cfg, listGuardDuty)
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeGuardDutyDetector)) != 1 {
		t.Fatal("expected detector fact despite DescribePublishingDestination denial")
	}
	if len(findWarningFacts(res.Facts)) != 1 {
		t.Fatalf("expected 1 DescribePublishingDestination denial warning")
	}

	fatalCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusInternalServerError, "InternalServerErrorException")
	}))
	if _, err := listGuardDuty(context.Background(), fatalCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}); err == nil {
		t.Fatal("expected fatal GuardDuty error")
	}
}

func TestGuardDutyDuplicatePaginationTokensEmitWarnings(t *testing.T) {
	t.Parallel()

	detCalls := 0
	destCalls := 0
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			detCalls++
			if detCalls == 1 {
				serveJSON(t, `{"detectorIds":["det-dup"],"nextToken":"same-tok"}`)(w, r)
				return
			}
			serveJSON(t, `{"detectorIds":[],"nextToken":"same-tok"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-dup":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-dup/publishingDestination":
			destCalls++
			serveJSON(t, `{"destinations":[],"nextToken":"same-dest-tok"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-dup/findings":
			serveJSON(t, `{"findingIds":[],"nextToken":"same-find-tok"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-dup/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			t.Errorf("unexpected guardduty request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "guardduty", "us-east-1", cfg, listGuardDuty)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if res.State != sdk.ResultPartial {
		t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultPartial)
	}
	if detCalls != 2 || destCalls != 2 {
		t.Fatalf("calls det=%d dest=%d, want 2 each", detCalls, destCalls)
	}
	warnings := findWarningFacts(res.Facts)
	gotOps := make(map[string]string, len(warnings))
	for _, wf := range warnings {
		if wf.Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || wf.Payload["error_class"] != awsv1.ErrorClassLoaderError {
			t.Fatalf("unexpected warning taxonomy: %+v", wf.Payload)
		}
		attrs := nestedAttributesFromFact(t, wf)
		gotOps[fmt.Sprint(attrs["operation"])] = fmt.Sprint(attrs["effect"])
	}
	for _, op := range []string{"ListDetectors", "ListPublishingDestinations", "ListFindings"} {
		if gotOps[op] != "pagination-token-cycle" {
			t.Errorf("operation %s effect = %q, want pagination-token-cycle (all=%v)", op, gotOps[op], gotOps)
		}
	}
}

func TestGuardDutyFindingsBatchingCapAndFilters(t *testing.T) {
	t.Parallel()

	var listPayloads []map[string]any
	var getBatchSizes []int
	listPage := 0
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-batch"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-batch":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-batch/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-batch/findings":
			var body map[string]any
			mustDecodeJSON(t, r, &body)
			listPayloads = append(listPayloads, body)
			listPage++
			switch listPage {
			case 1:
				serveJSON(t, mustFindingIDsPage(1, 50, "p2"))(w, r)
			case 2:
				serveJSON(t, mustFindingIDsPage(51, 50, "p3"))(w, r)
			default:
				serveJSON(t, mustFindingIDsPage(101, 20, ""))(w, r)
			}
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-batch/findings/get":
			var body struct {
				FindingIds []string `json:"findingIds"`
			}
			mustDecodeJSON(t, r, &body)
			getBatchSizes = append(getBatchSizes, len(body.FindingIds))
			serveJSON(t, mustFindingsResponse(body.FindingIds))(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-batch/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			t.Errorf("unexpected guardduty request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	minSev := 4.5
	now := time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
	records, err := listGuardDutyWithConfig(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, GuardDutyFindingsConfig{
		MaxFindings:  200,
		MinSeverity:  &minSev,
		LookbackDays: 7,
	}, now)
	if err != nil {
		t.Fatalf("listGuardDutyWithConfig() error = %v", err)
	}
	if len(records) != 1 || len(records[0].SecurityFindings) != 120 {
		t.Fatalf("got %d records / %d findings, want 1 / 120", len(records), len(records[0].SecurityFindings))
	}
	if len(getBatchSizes) != 3 || getBatchSizes[0] != 50 || getBatchSizes[1] != 50 || getBatchSizes[2] != 20 {
		t.Fatalf("GetFindings batch sizes = %v, want [50 50 20]", getBatchSizes)
	}
	rawCriteria, err := json.Marshal(listPayloads[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"service.archived"`, `"false"`, `"updatedAt"`, `"DESC"`, `"severity"`, `"greaterThanOrEqual":4`, fmt.Sprintf(`"greaterThanOrEqual":%d`, now.Add(-7*24*time.Hour).UnixMilli())} {
		if !strings.Contains(string(rawCriteria), want) {
			t.Fatalf("ListFindings request missing %s: %s", want, rawCriteria)
		}
	}
}

func TestGuardDutyFindingsCapWarningAndGetFindingsDenial(t *testing.T) {
	t.Parallel()

	capCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-cap"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-cap":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-cap/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-cap/findings":
			serveJSON(t, `{"findingIds":["f1","f2","f3","f4","f5"],"nextToken":"more"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-cap/findings/get":
			var body struct {
				FindingIds []string `json:"findingIds"`
			}
			mustDecodeJSON(t, r, &body)
			serveJSON(t, mustFindingsResponse(body.FindingIds))(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-cap/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	rows, err := listGuardDutyWithConfig(context.Background(), capCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, GuardDutyFindingsConfig{MaxFindings: 3}, time.Now().UTC())
	if err == nil {
		t.Fatal("expected optionalReadDenied truncation warning, got nil error")
	}
	var denied *optionalReadDenied
	if !errors.As(err, &denied) {
		t.Fatalf("expected *optionalReadDenied, got %T: %v", err, err)
	}
	if len(denied.denials) != 1 {
		t.Fatalf("denials count = %d, want 1: %+v", len(denied.denials), denied.denials)
	}
	gotDenial := denied.denials[0]
	if gotDenial.operation != "ListFindings" || gotDenial.resource != "det-cap" || gotDenial.effect != "guardduty-findings-cap-truncated" {
		t.Fatalf("unexpected denial identity = %+v", gotDenial)
	}
	if gotDenial.attributes["finding_limit"] != 3 {
		t.Fatalf("denial finding_limit = %v, want 3", gotDenial.attributes["finding_limit"])
	}
	if gotDenial.warningKind != awsv1.WarningKindLoaderFailed || gotDenial.errorClass != awsv1.ErrorClassLoaderError {
		t.Fatalf("unexpected denial taxonomy: kind=%q class=%q", gotDenial.warningKind, gotDenial.errorClass)
	}
	if len(rows) != 1 || len(rows[0].SecurityFindings) != 3 {
		t.Fatalf("rows/findings = %d / %d, want 1 / 3", len(rows), len(rows[0].SecurityFindings))
	}

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return capCfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC) },
	}
	capOutcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 3},
	})
	if err != nil {
		t.Fatalf("CollectReport(cap) error = %v", err)
	}
	capRes := appendOutcomeToSDKResult(t, "123456789012", capOutcome)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(capRes); err != nil {
		t.Fatalf("ValidateResult(cap) = %v", err)
	}
	if capRes.State != sdk.ResultPartial {
		t.Fatalf("capRes.State = %q, want %q", capRes.State, sdk.ResultPartial)
	}
	if len(findResourceFactsByType(capRes.Facts, awsv1.ResourceTypeGuardDutyDetector)) != 1 {
		t.Fatal("expected 1 aws_guardduty_detector fact in capRes")
	}
	var findingFactCount int
	for _, f := range capRes.Facts {
		if f.Kind == collector.CloudKindSecurityFinding {
			findingFactCount++
		}
	}
	if findingFactCount != 3 {
		t.Fatalf("cloud_security_finding count = %d, want 3", findingFactCount)
	}
	capWarnings := findWarningFacts(capRes.Facts)
	if len(capWarnings) != 1 {
		t.Fatalf("cap warnings = %d, want 1", len(capWarnings))
	}
	if capWarnings[0].Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || capWarnings[0].Payload["error_class"] != awsv1.ErrorClassLoaderError {
		t.Fatalf("unexpected cap warning taxonomy: %+v", capWarnings[0].Payload)
	}
	capAttrs := nestedAttributesFromFact(t, capWarnings[0])
	if capAttrs["operation"] != "ListFindings" || capAttrs["resource"] != "det-cap" || capAttrs["effect"] != "guardduty-findings-cap-truncated" || capAttrs["finding_limit"] != float64(3) {
		t.Fatalf("unexpected cap warning attributes: %+v", capAttrs)
	}

	getDeniedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-gd"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-gd":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-gd/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-gd/findings":
			serveJSON(t, `{"findingIds":["f1"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-gd/findings/get":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-gd/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	_, res := collectSingleServiceOutcome(t, "guardduty", "us-east-1", getDeniedCfg, listGuardDuty)
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeGuardDutyDetector)) != 1 {
		t.Fatal("expected detector fact despite GetFindings denial")
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 || nestedAttributesFromFact(t, warnings[0])["operation"] != "GetFindings" {
		t.Fatalf("unexpected GetFindings denial warnings: %+v", warnings)
	}

	listErrCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-err"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-err":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-err/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		default:
			serveJSONError(t, w, http.StatusInternalServerError, "InternalServerErrorException")
		}
	}))
	if _, err := listGuardDuty(context.Background(), listErrCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}); err == nil {
		t.Fatal("expected fatal error on ListFindings 500")
	}

	getErrCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-get-err"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-get-err":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-get-err/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-get-err/findings":
			serveJSON(t, `{"findingIds":["f1"]}`)(w, r)
		default:
			serveJSONError(t, w, http.StatusInternalServerError, "InternalServerErrorException")
		}
	}))
	if _, err := listGuardDuty(context.Background(), getErrCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}); err == nil {
		t.Fatal("expected fatal error on GetFindings 500")
	}
}

func mustFindingIDsPage(start, count int, nextToken string) string {
	ids := make([]string, 0, count)
	for i := 0; i < count; i++ {
		ids = append(ids, fmt.Sprintf("gd-%03d", start+i))
	}
	out := map[string]any{"findingIds": ids}
	if nextToken != "" {
		out["nextToken"] = nextToken
	}
	raw, err := json.Marshal(out)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

func mustFindingsResponse(ids []string) string {
	items := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		items = append(items, map[string]any{
			"id":        id,
			"arn":       "arn:aws:guardduty:us-east-1:123456789012:detector/det-batch/finding/" + id,
			"accountId": "123456789012",
			"region":    "us-east-1",
			"type":      "Recon:EC2/PortProbeUnprotectedPort",
			"title":     "Unprotected port probe",
			"severity":  5.0,
			"createdAt": "2026-12-08T17:00:00Z",
			"updatedAt": "2026-12-08T17:10:00Z",
			"service":   map[string]any{"archived": false, "count": 1},
		})
	}
	raw, err := json.Marshal(map[string]any{"findings": items})
	if err != nil {
		panic(err)
	}
	return string(raw)
}
