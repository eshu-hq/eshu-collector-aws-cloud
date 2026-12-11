// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestInspector2PostureDeadlineTruncatesOnlyThePosture proves the claim
// deadline landing in the posture stream costs the posture rows only. The
// services after inspector2 are read first, the account row and the emitted
// findings survive, the posture rows already folded survive marked truncated,
// and one posture-truncated warning says where the read stopped. Before the
// posture moved to the end of the claim, the same budget lost every inspector2
// fact and skipped every later service (eshu-hq/eshu-collector-aws-cloud#105).
func TestInspector2PostureDeadlineTruncatesOnlyThePosture(t *testing.T) {
	t.Parallel()

	ctx := newExpiringContext()
	defer ctx.expire()
	var posturePages atomic.Int32
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			request := decodeFindingsRequest(t, r)
			if !request.isPosture() {
				if len(request.FilterCriteria.Severity) == 1 && request.FilterCriteria.Severity[0].Value == "HIGH" {
					serveJSON(t, stubFindingsDoc(postureFindingJSON(t, "emitted", "HIGH", "i-0emitted")))(w, r)
					return
				}
				serveJSON(t, `{"findings":[]}`)(w, r)
				return
			}
			if posturePages.Add(1) == 1 {
				serveJSON(t, `{"findings":[`+postureFindingJSON(t, "folded", "HIGH", "i-0folded")+`],"nextToken":"p2"}`)(w, r)
				return
			}
			// The claim budget dies while posture page 2 is in flight.
			ctx.expire()
			holdUntilClientGivesUp(r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	var lambdaRead atomic.Bool
	config := Config{
		AccountID: "123456789012", Regions: []string{"us-east-1"}, Services: []string{"iam", "inspector2", "lambda"},
		Limits: collector.DefaultResourceUse(), Retry: RetryConfig{MaxAttempts: 1},
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 100},
	}
	registry := configureInspector2Loader(map[string]Loader{
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
		"lambda": func(ctx context.Context, _ aws.Config, _ VerifiedIdentity) ([]collector.Record, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			lambdaRead.Store(true)
			return []collector.Record{{ID: "arn:function", Name: "function"}}, nil
		},
	}, config, cfgTimeFixed)
	c := findingRetryCollector(cfg)
	c.Loaders = registry

	outcome, err := c.CollectReport(ctx, config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if !lambdaRead.Load() {
		t.Error("lambda was not read: the posture spent the budget before the later services")
	}
	for _, w := range outcome.WarningObservations {
		if w.Attributes["error_code"] == "ClaimBudgetExhausted" {
			t.Errorf("claim budget warning for %s: no service may be skipped for the posture", w.Boundary.ServiceKind)
		}
	}
	if posturePages.Load() != 2 {
		t.Fatalf("posture pages requested = %d, want the deadline to land on page 2", posturePages.Load())
	}

	var accountRows int
	for _, resource := range outcome.Resources {
		if resource.Boundary.ServiceKind == "inspector2" {
			accountRows++
		}
	}
	if accountRows != 1 {
		t.Errorf("inspector2 account rows = %d, want 1", accountRows)
	}
	if len(outcome.SecurityFindings) != 1 {
		t.Errorf("emitted findings = %d, want the HIGH emission finding", len(outcome.SecurityFindings))
	}
	if len(outcome.VulnerabilityPostures) != 1 {
		t.Fatalf("postures = %+v, want the one folded before the deadline", outcome.VulnerabilityPostures)
	}
	posture := outcome.VulnerabilityPostures[0]
	if posture.ResourceID != "i-0folded" || posture.ScanStatus != "TRUNCATED" ||
		posture.ScanStatusReason != "FINDINGS_CLAIM_BUDGET_TRUNCATED" ||
		posture.Truncated == nil || !*posture.Truncated {
		t.Errorf("posture = %+v, want i-0folded truncated by the claim budget", posture)
	}

	warning := onlyWarning(t, outcome, "inspector2")
	if warning.WarningKind != "loader_failed" || warning.ErrorClass != "network_timeout" {
		t.Errorf("warning taxonomy = %s/%s, want loader_failed/network_timeout", warning.WarningKind, warning.ErrorClass)
	}
	for key, want := range map[string]any{
		"effect": "posture-truncated", "error_code": "FINDINGS_CLAIM_BUDGET_TRUNCATED",
		"stream": "findings", "pages_read": 1, "page_limit": 1000, "stop_reason": "claim_deadline",
		"operation": "ListFindings", "resource": "region:us-east-1",
	} {
		if got := warning.Attributes[key]; got != want {
			t.Errorf("warning attribute %s = %#v, want %#v", key, got, want)
		}
	}
	if len(outcome.Warnings) != 1 {
		t.Errorf("warning lines = %v, want one so the claim reports partial", outcome.Warnings)
	}
}

// TestInspector2DeadlineDuringEmissionFailsTheWholeRead proves the bounded part
// of inspector2 keeps its failure shape: a claim deadline that lands while an
// emission stream is in flight degrades the whole service-region read to one
// loader_failed / network_timeout warning with effect loader-failed, leaves no
// inspector2 fact, and starts no posture read for the failed region.
func TestInspector2DeadlineDuringEmissionFailsTheWholeRead(t *testing.T) {
	t.Parallel()

	ctx := newExpiringContext()
	defer ctx.expire()
	stub := newTailStub(t, func(_ http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind != "emission:HIGH" {
			return false
		}
		ctx.expire()
		holdUntilClientGivesUp(r)
		return true
	})
	outcome, err := tailClaim{}.run(ctx, t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	warnings := inspector2Warnings(outcome)
	if len(warnings) != 1 {
		t.Fatalf("inspector2 warnings = %+v, want exactly one", warnings)
	}
	warning := warnings[0]
	if warning.WarningKind != "loader_failed" || warning.ErrorClass != "network_timeout" ||
		warning.Attributes["effect"] != "loader-failed" || warning.Attributes["error_code"] != "DeadlineExceeded" {
		t.Errorf("warning = %+v, want loader_failed/network_timeout/DeadlineExceeded with effect loader-failed", warning)
	}
	if n := len(outcome.SecurityFindings) + len(outcome.VulnerabilityPostures); n != 0 {
		t.Errorf("inspector2 findings and postures = %d, want none after the deadline", n)
	}
	for _, resource := range outcome.Resources {
		if resource.Boundary.ServiceKind == "inspector2" {
			t.Errorf("partial inspector2 resource %+v survived the deadline", resource)
		}
	}
	if slices.Contains(stub.events(), "us-east-1 coverage") || slices.Contains(stub.events(), "us-east-1 posture") {
		t.Errorf("events = %v, want no posture read for a failed region", stub.events())
	}
}
