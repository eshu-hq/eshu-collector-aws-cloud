// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestGuardDutyDetectorsAndPublishingDestinationsWithoutFindings(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "findings"):
			t.Fatalf("GuardDuty loader must never call finding APIs: %s %s", r.Method, r.URL.Path)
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
	if len(warnings) != 2 {
		t.Fatalf("got %d warnings, want 2", len(warnings))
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
	for _, op := range []string{"ListDetectors", "ListPublishingDestinations"} {
		if gotOps[op] != "pagination-token-cycle" {
			t.Errorf("operation %s effect = %q, want pagination-token-cycle (all=%v)", op, gotOps[op], gotOps)
		}
	}
}
