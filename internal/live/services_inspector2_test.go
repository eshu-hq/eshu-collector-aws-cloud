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
	"sync/atomic"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestInspector2AccountFeaturesAndFleetAggregationTotals(t *testing.T) {
	t.Parallel()

	var aggReqCount atomic.Int32
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			var body struct {
				AccountIDs []string `json:"accountIds"`
			}
			mustDecodeJSON(t, r, &body)
			if len(body.AccountIDs) != 1 || body.AccountIDs[0] != "123456789012" {
				t.Errorf("BatchGetAccountStatus accountIds = %v, want [123456789012]", body.AccountIDs)
			}
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"},"lambda":{"status":"ENABLED"},"lambdaCode":{"status":"DISABLED"},"codeRepository":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			aggReqCount.Add(1)
			var body struct {
				AggregationType string `json:"aggregationType"`
			}
			mustDecodeJSON(t, r, &body)
			if body.AggregationType != "ACCOUNT" {
				t.Errorf("aggregationType = %q, want ACCOUNT", body.AggregationType)
			}
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"123456789012","severityCounts":{"all":2450123,"critical":42,"high":1850,"medium":41000,"low":400000,"informational":7231},"fixAvailableCount":120000,"exploitAvailableCount":19}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, `{"findings":[]}`)(w, r)
		default:
			t.Errorf("unexpected inspector2 request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	outcome, res := collectSingleServiceOutcome(t, "inspector2", "us-east-1", cfg, listInspector2)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if len(outcome.Report.Records) != 0 {
		t.Fatalf("expected TypedOnly account record, got %d transitional records", len(outcome.Report.Records))
	}
	if aggReqCount.Load() != 1 {
		t.Fatalf("ListFindingAggregations calls = %d, want 1", aggReqCount.Load())
	}

	facts := findResourceFactsByType(res.Facts, catalog.ResourceTypeInspector2Account)
	if len(facts) != 1 {
		t.Fatalf("got %d aws_inspector2_account facts, want 1", len(facts))
	}
	if facts[0].Payload["state"] != "ENABLED" {
		t.Fatalf("resource state = %v, want ENABLED", facts[0].Payload["state"])
	}
	attrs := nestedAttributesFromFact(t, facts[0])
	if attrs["status"] != "ENABLED" || attrs["account_id"] != "123456789012" {
		t.Fatalf("unexpected status/account attrs: %+v", attrs)
	}
	if attrs["finding_counts_all"] != float64(2450123) ||
		attrs["finding_counts_critical"] != float64(42) ||
		attrs["finding_counts_high"] != float64(1850) ||
		attrs["finding_counts_medium"] != float64(41000) {
		t.Fatalf("unexpected severity totals on aws_inspector2_account: %+v", attrs)
	}
	raw, err := json.Marshal(attrs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"ec2"`, `"ecr"`, `"lambda"`, `"code_repository"`, `"lambda_code"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("account attrs missing %s: %s", want, raw)
		}
	}
	enabledRaw, err := json.Marshal(attrs["enabled_features"])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(enabledRaw), `"lambda_code"`) {
		t.Fatalf("disabled lambda_code leaked into enabled_features: %s", enabledRaw)
	}
}

func TestInspector2DisabledAndDisablingSkipFindingsWithoutFailing(t *testing.T) {
	t.Parallel()

	for _, status := range []string{"DISABLED", "DISABLING"} {
		status := status
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			var listFindingsCalls, aggCalls atomic.Int32
			cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
					serveJSON(t, fmt.Sprintf(`{"accounts":[{"accountId":"123456789012","state":{"status":%q,"errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"DISABLED"},"ecr":{"status":"DISABLED"}}}]}`, status))(w, r)
				case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
					aggCalls.Add(1)
					w.WriteHeader(http.StatusBadRequest)
				case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
					listFindingsCalls.Add(1)
					w.WriteHeader(http.StatusBadRequest)
				default:
					w.WriteHeader(http.StatusBadRequest)
				}
			}))

			_, res := collectSingleServiceOutcome(t, "inspector2", "us-west-2", cfg, listInspector2)
			if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
				t.Fatalf("ValidateResult = %v", err)
			}
			if res.State != sdk.ResultComplete {
				t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultComplete)
			}
			if listFindingsCalls.Load() != 0 || aggCalls.Load() != 0 {
				t.Fatalf("unexpected calls when %s: agg=%d list=%d", status, aggCalls.Load(), listFindingsCalls.Load())
			}
			facts := findResourceFactsByType(res.Facts, catalog.ResourceTypeInspector2Account)
			if len(facts) != 1 || facts[0].Payload["state"] != "DISABLED" {
				t.Fatalf("facts = %+v, want 1 DISABLED account resource", facts)
			}
		})
	}
}

func TestInspector2GracefulDegradationOnUnsubscribedAndAccessDenied(t *testing.T) {
	t.Parallel()

	// Unsubscribed ResourceNotFoundException on BatchGetAccountStatus -> service_skipped.
	unsubscribedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/status/batch/get" {
			serveJSONError(t, w, http.StatusNotFound, "ResourceNotFoundException")
			return
		}
		t.Errorf("unexpected call after unsubscribed: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	_, unsubRes := collectSingleServiceOutcome(t, "inspector2", "us-west-2", unsubscribedCfg, listInspector2)
	if unsubRes.State != sdk.ResultPartial {
		t.Fatalf("unsubRes.State = %q, want %q", unsubRes.State, sdk.ResultPartial)
	}
	unsubWarnings := findWarningFacts(unsubRes.Facts)
	if len(unsubWarnings) != 1 || unsubWarnings[0].Payload["warning_kind"] != awsv1.WarningKindServiceSkipped {
		t.Fatalf("unsubscribed warnings = %+v, want 1 service_skipped", unsubWarnings)
	}

	// AccessDeniedException on BatchGetAccountStatus -> permission_denied without failing single-service claim.
	deniedStatusCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/status/batch/get" {
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
			return
		}
		t.Errorf("unexpected call after BatchGetAccountStatus AccessDenied: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusBadRequest)
	}))
	_, deniedStatusRes := collectSingleServiceOutcome(t, "inspector2", "us-east-1", deniedStatusCfg, listInspector2)
	if deniedStatusRes.State != sdk.ResultPartial {
		t.Fatalf("deniedStatusRes.State = %q, want %q", deniedStatusRes.State, sdk.ResultPartial)
	}
	statusWarnings := findWarningFacts(deniedStatusRes.Facts)
	if len(statusWarnings) != 1 ||
		statusWarnings[0].Payload["warning_kind"] != awsv1.WarningKindPermissionDenied ||
		statusWarnings[0].Payload["error_class"] != awsv1.ErrorClassAccessDenied {
		t.Fatalf("denied status warnings = %+v", statusWarnings)
	}

	// AccessDenied on ListFindingAggregations, ListCoverage, and ListFindings still emits aws_inspector2_account.
	partialCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	_, partialRes := collectSingleServiceOutcome(t, "inspector2", "us-east-1", partialCfg, listInspector2)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(partialRes); err != nil {
		t.Fatalf("ValidateResult(partial) = %v", err)
	}
	if len(findResourceFactsByType(partialRes.Facts, catalog.ResourceTypeInspector2Account)) != 1 {
		t.Fatal("expected aws_inspector2_account despite aggregation/coverage/findings denials")
	}
	partialWarnings := findWarningFacts(partialRes.Facts)
	if len(partialWarnings) != 4 {
		t.Fatalf("got %d warnings, want 4 (ListFindingAggregations, emission ListFindings, ListCoverage, posture ListFindings)", len(partialWarnings))
	}
	for _, wf := range partialWarnings {
		if wf.Payload["warning_kind"] != awsv1.WarningKindPermissionDenied || wf.Payload["error_class"] != awsv1.ErrorClassAccessDenied {
			t.Fatalf("unexpected denial taxonomy: %+v", wf.Payload)
		}
	}
}

func TestInspector2FatalErrorsAndDuplicatePaginationTokens(t *testing.T) {
	t.Parallel()

	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}

	errStatusCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
	}))
	rows, err := listInspector2(context.Background(), errStatusCfg, id)
	if err == nil || len(rows) != 0 {
		t.Fatalf("BatchGetAccountStatus 500 = (%d, %v), want fatal error", len(rows), err)
	}
	var opt *optionalReadDenied
	if errors.As(err, &opt) {
		t.Fatalf("BatchGetAccountStatus 500 must not degrade to *optionalReadDenied: %v", err)
	}

	dupCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[],"nextToken":"dup-agg"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[],"nextToken":"dup-cov"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, `{"findings":[],"nextToken":"dup-find"}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	_, dupRes := collectSingleServiceOutcome(t, "inspector2", "us-east-1", dupCfg, listInspector2)
	warnings := findWarningFacts(dupRes.Facts)
	gotOps := make(map[string]string, len(warnings))
	for _, wf := range warnings {
		if wf.Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || wf.Payload["error_class"] != awsv1.ErrorClassLoaderError {
			t.Fatalf("unexpected duplicate-token warning taxonomy: %+v", wf.Payload)
		}
		attrs := nestedAttributesFromFact(t, wf)
		gotOps[fmt.Sprint(attrs["operation"])] = fmt.Sprint(attrs["effect"])
	}
	for _, op := range []string{"ListFindingAggregations", "ListCoverage", "ListFindings"} {
		if gotOps[op] != "pagination-token-cycle" {
			t.Errorf("operation %s effect = %q, want pagination-token-cycle (all=%v)", op, gotOps[op], gotOps)
		}
	}

	// FailedAccounts variants, empty accounts, ValidationException unsubscribed vs fatal, and aggregation/findings 500s.
	failedNotFoundCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSON(t, `{"accounts":[],"failedAccounts":[{"accountId":"123456789012","errorCode":"RESOURCE_NOT_FOUND","errorMessage":"not found","status":"DISABLED"}]}`)(w, r)
	}))
	rows, err = listInspector2(context.Background(), failedNotFoundCfg, id)
	if err != nil || len(rows) != 1 || rows[0].Resource.State != "DISABLED" {
		t.Fatalf("failedAccounts RESOURCE_NOT_FOUND = (%+v, %v), want DISABLED", rows, err)
	}

	failedDeniedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSON(t, `{"accounts":[],"failedAccounts":[{"accountId":"123456789012","errorCode":"ACCESS_DENIED","errorMessage":"denied"}]}`)(w, r)
	}))
	if _, err := listInspector2(context.Background(), failedDeniedCfg, id); !errors.As(err, &opt) {
		t.Fatalf("failedAccounts ACCESS_DENIED err = %v, want *optionalReadDenied", err)
	}

	failedInternalCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSON(t, `{"accounts":[],"failedAccounts":[{"accountId":"123456789012","errorCode":"INTERNAL_ERROR","errorMessage":"boom"}]}`)(w, r)
	}))
	if _, err := listInspector2(context.Background(), failedInternalCfg, id); err == nil || errors.As(err, &opt) {
		t.Fatalf("failedAccounts INTERNAL_ERROR err = %v, want fatal", err)
	}

	emptyAcctsCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSON(t, `{"accounts":[]}`)(w, r)
	}))
	emptyRows, emptyErr := listInspector2(context.Background(), emptyAcctsCfg, VerifiedIdentity{})
	if emptyErr != nil || len(emptyRows) != 1 || emptyRows[0].Resource.State != "DISABLED" || emptyRows[0].Resource.ResourceID != "inspector2/us-east-1/account" {
		t.Fatalf("empty accounts = (%+v, %v)", emptyRows, emptyErr)
	}

	valUnsubCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Amzn-ErrorType", "ValidationException")
		w.WriteHeader(http.StatusBadRequest)
		if _, werr := w.Write([]byte(`{"__type":"ValidationException","message":"Account is not enabled for Inspector"}`)); werr != nil {
			t.Errorf("write body: %v", werr)
		}
	}))
	if _, err := listInspector2(context.Background(), valUnsubCfg, id); !errors.As(err, &opt) {
		t.Fatalf("ValidationException not enabled err = %v, want *optionalReadDenied", err)
	}

	valFatalCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJSONError(t, w, http.StatusBadRequest, "ValidationException")
	}))
	if _, err := listInspector2(context.Background(), valFatalCfg, id); err == nil || errors.As(err, &opt) {
		t.Fatalf("ValidationException other err = %v, want fatal", err)
	}

	aggErrCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status/batch/get" {
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
			return
		}
		serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
	}))
	if _, err := listInspector2(context.Background(), aggErrCfg, id); err == nil {
		t.Fatal("expected fatal error on ListFindingAggregations 500")
	}

	listErrCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"999999999999","severityCounts":{"all":99}}},{"accountAggregation":{"accountId":"123456789012","severityCounts":{"all":1,"critical":1}}}]}`)(w, r)
		case "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		default:
			serveJSONError(t, w, http.StatusInternalServerError, "InternalServerException")
		}
	}))
	if _, err := listInspector2(context.Background(), listErrCfg, id); err == nil {
		t.Fatal("expected fatal error on ListFindings 500")
	}
}
