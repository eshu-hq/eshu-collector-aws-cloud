// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestTrustedAdvisorDuplicatePaginationTokensAndPillarAndCapBounds(t *testing.T) {
	t.Parallel()

	// Duplicate pagination tokens on ListRecommendations and ListRecommendationResources emit warnings without looping.
	dupCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/recommendations" {
			serveJSON(t, `{
				"nextToken": "dup-rec-token",
				"recommendationSummaries": [{
					"id": "rec-dup",
					"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-dup",
					"name": "Dup Token Check",
					"source": "ta_check",
					"status": "warning",
					"type": "standard",
					"pillars": ["security"],
					"awsServices": ["s3"],
					"resourcesAggregates": {"errorCount": 0, "warningCount": 1, "okCount": 0}
				}]
			}`)(w, r)
			return
		}
		serveJSON(t, `{
			"nextToken": "dup-res-token",
			"recommendationResourceSummaries": [{
				"id": "res-dup",
				"arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-dup/res-dup",
				"recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-dup",
				"awsResourceId": "dup-bucket",
				"regionCode": "us-east-1",
				"status": "warning",
				"metadata": {"region": "us-east-1"}
			}]
		}`)(w, r)
	}))
	_, dupRes := collectSingleServiceOutcome(t, "trustedadvisor", "us-east-1", dupCfg, listTrustedAdvisor)
	warnings := findWarningFacts(dupRes.Facts)
	gotOps := make(map[string]string, len(warnings))
	for _, wf := range warnings {
		if wf.Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || wf.Payload["error_class"] != awsv1.ErrorClassLoaderError {
			t.Fatalf("unexpected duplicate-token warning taxonomy: %+v", wf.Payload)
		}
		attrs := nestedAttributesFromFact(t, wf)
		gotOps[fmt.Sprint(attrs["operation"])] = fmt.Sprint(attrs["effect"])
	}
	for _, op := range []string{"ListRecommendations", "ListRecommendationResources"} {
		if gotOps[op] != "pagination-token-cycle" {
			t.Errorf("operation %s effect = %q, want pagination-token-cycle (all=%v)", op, gotOps[op], gotOps)
		}
	}

	// Pillar filter + IncludeOKResources=false + MaxResourcesPerCheck cap.
	var listResCalls atomic.Int32
	filterCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/recommendations" {
			serveJSON(t, `{
				"recommendationSummaries": [
					{
						"id": "rec-sec",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-sec",
						"name": "Security Check",
						"source": "ta_check",
						"status": "error",
						"type": "standard",
						"pillars": ["security"],
						"awsServices": ["ec2"],
						"resourcesAggregates": {"errorCount": 2, "warningCount": 0, "okCount": 1}
					},
					{
						"id": "rec-cost",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-cost",
						"name": "Cost Only Check",
						"source": "cost_optimization_hub",
						"status": "warning",
						"type": "standard",
						"pillars": ["cost_optimizing"],
						"awsServices": ["ec2"],
						"resourcesAggregates": {"errorCount": 0, "warningCount": 1, "okCount": 0}
					}
				]
			}`)(w, r)
			return
		}
		listResCalls.Add(1)
		if !strings.Contains(r.URL.Path, "rec-sec") {
			t.Errorf("unexpected resource fetch for filtered recommendation %s", r.URL.Path)
		}
		serveJSON(t, `{
			"recommendationResourceSummaries": [
				{"id": "res-ok", "arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-sec/res-ok", "recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-sec", "awsResourceId": "sg-00000000000000001", "regionCode": "us-east-1", "status": "ok", "metadata": {}},
				{"id": "res-err-1", "arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-sec/res-err-1", "recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-sec", "awsResourceId": "sg-00000000000000002", "regionCode": "us-east-1", "status": "error", "metadata": {"port": "22"}},
				{"id": "res-err-2", "arn": "arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-sec/res-err-2", "recommendationArn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-sec", "awsResourceId": "sg-00000000000000003", "regionCode": "us-east-1", "status": "error", "metadata": {"port": "3389"}}
			]
		}`)(w, r)
	}))

	taCfg := TrustedAdvisorConfig{
		MaxChecks:            10,
		MaxResources:         10,
		MaxResourcesPerCheck: 1,
		IncludeOKResources:   false,
		Pillars:              []string{"security", "fault_tolerance"},
	}
	rows, err := listTrustedAdvisorWithConfig(context.Background(), filterCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, taCfg)
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1 (security pillar only)", len(rows))
	}
	if len(rows[0].TrustedAdvisorResources) != 1 || rows[0].TrustedAdvisorResources[0].ResourceID != "res-err-1" {
		t.Fatalf("resources = %+v, want single capped non-OK res-err-1", rows[0].TrustedAdvisorResources)
	}
	if listResCalls.Load() != 1 {
		t.Fatalf("ListRecommendationResources calls = %d, want 1", listResCalls.Load())
	}
	if err == nil {
		t.Fatal("expected cap-truncation *optionalReadDenied warning")
	}

	// Verify ResourcesDisabled skips ListRecommendationResources while keeping checks.
	taNoRes := defaultTrustedAdvisorConfig()
	taNoRes.ResourcesDisabled = true
	taNoRes.MaxResourcesPerCheck = 0
	listResCalls.Store(0)
	rowsNoRes, errNoRes := listTrustedAdvisorWithConfig(context.Background(), filterCfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, taNoRes)
	if errNoRes != nil || len(rowsNoRes) != 2 || listResCalls.Load() != 0 {
		t.Fatalf("ResourcesDisabled = (rows=%d, calls=%d, err=%v), want 2 checks, 0 resource calls, nil err", len(rowsNoRes), listResCalls.Load(), errNoRes)
	}
	var totalChecks int
	for _, r := range rowsNoRes {
		totalChecks += len(r.TrustedAdvisorChecks)
		if len(r.TrustedAdvisorResources) != 0 {
			t.Fatalf("unexpected resources when ResourcesDisabled: %+v", r.TrustedAdvisorResources)
		}
	}
	if totalChecks != 2 {
		t.Fatalf("totalChecks = %d, want 2", totalChecks)
	}
	_ = collector.CloudKindTrustedAdvisorCheck
}
