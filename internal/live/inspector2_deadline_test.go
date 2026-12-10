// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestInspector2DeadlineDuringFindingsPageYieldsWarningAndNoFacts proves a
// claim deadline that lands while a later ListFindings page is in flight
// degrades the whole service-region read: exactly one loader_failed /
// network_timeout warning with effect loader-failed, and no Inspector2 record
// from the pages already read (no partial records).
func TestInspector2DeadlineDuringFindingsPageYieldsWarningAndNoFacts(t *testing.T) {
	t.Parallel()

	var findingPages atomic.Int32
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			if findingPages.Add(1) == 1 {
				serveJSON(t, mustInspector2FindingsResponse("us-east-1", 3, "p2"))(w, r)
				return
			}
			// Drain the body so the server notices the client abort.
			if _, err := io.Copy(io.Discard, r.Body); err != nil {
				t.Errorf("drain request body: %v", err)
			}
			// Page 2 never answers: hold it until the client gives up.
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	config := Config{
		AccountID: "123456789012", Regions: []string{"us-east-1"}, Services: []string{"iam", "inspector2"},
		Limits: collector.DefaultResourceUse(), Retry: RetryConfig{MaxAttempts: 1},
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 100, MaxFindingPages: 5, MaxCoveragePages: 5},
	}
	registry := configureInspector2Loader(map[string]Loader{
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}, config, cfgTimeFixed)
	c := findingRetryCollector(cfg)
	c.Loaders = registry

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	outcome, err := c.CollectReport(ctx, config)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	if findingPages.Load() < 2 {
		t.Fatalf("ListFindings pages requested = %d, want the deadline to land on page 2", findingPages.Load())
	}
	warning := onlyWarning(t, outcome, "inspector2")
	if warning.WarningKind != "loader_failed" || warning.ErrorClass != "network_timeout" ||
		warning.Attributes["effect"] != "loader-failed" || warning.Attributes["error_code"] != "DeadlineExceeded" {
		t.Fatalf("warning = %+v, want loader_failed/network_timeout/DeadlineExceeded with effect loader-failed", warning)
	}
	if len(outcome.SecurityFindings) != 0 || len(outcome.VulnerabilityPostures) != 0 {
		t.Fatalf("inspector2 findings=%d postures=%d, want none after the deadline", len(outcome.SecurityFindings), len(outcome.VulnerabilityPostures))
	}
	for _, resource := range outcome.Resources {
		if resource.Boundary.ServiceKind == "inspector2" {
			t.Fatalf("partial inspector2 resource %+v survived the deadline", resource)
		}
	}
}
