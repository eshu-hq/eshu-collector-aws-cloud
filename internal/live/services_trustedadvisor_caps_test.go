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

func TestTrustedAdvisorPaginationCapPageSizeAndDedupAndResourceNotFound(t *testing.T) {
	t.Parallel()

	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}

	// 1) !IncludeOKResources must keep maxResults=200 (never 1 or remaining+1),
	// skip blank/control-char-only IDs and deduplicate across pages BEFORE cap check,
	// and finish cleanly with no cap warning when page 2 only contains duplicates/OK rows.
	t.Run("filter_no_shrink_and_dedup_before_cap", func(t *testing.T) {
		t.Parallel()
		var maxResultsSeen []string
		var resCalls atomic.Int32
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/recommendations" {
				serveJSON(t, `{
					"recommendationSummaries": [{
						"id": "rec-dedup",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-dedup",
						"name": "Dedup Check",
						"source": "ta_check",
						"status": "error",
						"type": "standard",
						"pillars": ["security"],
						"awsServices": ["ec2"],
						"resourcesAggregates": {"errorCount": 2, "warningCount": 0, "okCount": 3}
					}]
				}`)(w, r)
				return
			}
			resCalls.Add(1)
			maxResultsSeen = append(maxResultsSeen, r.URL.Query().Get("maxResults"))
			if r.URL.Query().Get("nextToken") == "" {
				serveJSON(t, `{
					"nextToken": "page-2",
					"recommendationResourceSummaries": [
						{"id": "", "arn": "", "awsResourceId": "", "status": "error"},
						{"id": "\u0000\u0001", "arn": "", "awsResourceId": "", "status": "error"},
						{"id": "res-ok-1", "awsResourceId": "sg-00000000000000000", "regionCode": "us-east-1", "status": "ok"},
						{"id": "res-e1", "awsResourceId": "sg-00000000000000001", "regionCode": "us-east-1", "status": "error"},
						{"id": "res-e2", "awsResourceId": "sg-00000000000000002", "regionCode": "us-east-1", "status": "error"}
					]
				}`)(w, r)
				return
			}
			serveJSON(t, `{
				"recommendationResourceSummaries": [
					{"id": "res-e1", "awsResourceId": "sg-00000000000000001", "regionCode": "us-east-1", "status": "error"},
					{"id": "res-ok-2", "awsResourceId": "sg-00000000000000003", "regionCode": "us-east-1", "status": "ok"}
				]
			}`)(w, r)
		}))

		taCfg := TrustedAdvisorConfig{
			MaxChecks:            10,
			MaxResources:         10,
			MaxResourcesPerCheck: 2,
			IncludeOKResources:   false,
		}
		rows, err := listTrustedAdvisorWithConfig(context.Background(), cfg, id, taCfg)
		if err != nil {
			t.Fatalf("unexpected error/warning: %v", err)
		}
		if resCalls.Load() != 2 {
			t.Fatalf("ListRecommendationResources calls = %d, want 2", resCalls.Load())
		}
		for i, mr := range maxResultsSeen {
			if mr != "200" {
				t.Fatalf("call %d maxResults = %q, want 200 (all=%v)", i+1, mr, maxResultsSeen)
			}
		}
		if len(rows) != 1 || len(rows[0].TrustedAdvisorResources) != 2 {
			t.Fatalf("got %d rows / %d resources, want 1 row with 2 deduplicated non-OK resources", len(rows), len(rows[0].TrustedAdvisorResources))
		}
	})

	// 2) !IncludeOKResources with check.ErrorCount+WarningCount > limit and nextToken != ""
	// emits cap denial immediately without an extra round-trip.
	t.Run("filter_short_circuit_on_aggregates_exceeding_limit", func(t *testing.T) {
		t.Parallel()
		var resCalls atomic.Int32
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/recommendations" {
				serveJSON(t, `{
					"recommendationSummaries": [{
						"id": "rec-agg",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-agg",
						"name": "Aggregate Short-Circuit",
						"source": "ta_check",
						"status": "error",
						"type": "standard",
						"pillars": ["security"],
						"awsServices": ["ec2"],
						"resourcesAggregates": {"errorCount": 5, "warningCount": 0, "okCount": 0}
					}]
				}`)(w, r)
				return
			}
			resCalls.Add(1)
			if got := r.URL.Query().Get("maxResults"); got != "200" {
				t.Errorf("maxResults = %q, want 200", got)
			}
			serveJSON(t, `{
				"nextToken": "page-2",
				"recommendationResourceSummaries": [
					{"id": "res-1", "awsResourceId": "sg-00000000000000001", "regionCode": "us-east-1", "status": "error"}
				]
			}`)(w, r)
		}))

		taCfg := TrustedAdvisorConfig{
			MaxChecks:            10,
			MaxResources:         10,
			MaxResourcesPerCheck: 1,
			IncludeOKResources:   false,
		}
		rows, err := listTrustedAdvisorWithConfig(context.Background(), cfg, id, taCfg)
		if err == nil {
			t.Fatal("expected cap-truncation warning")
		}
		if resCalls.Load() != 1 {
			t.Fatalf("ListRecommendationResources calls = %d, want 1 (no extra round-trip)", resCalls.Load())
		}
		if len(rows) != 1 || len(rows[0].TrustedAdvisorResources) != 1 {
			t.Fatalf("unexpected rows: %+v", rows)
		}
	})

	// 3) IncludeOKResources=true with len(outList)==limit and nextToken != ""
	// emits cap denial immediately without a MaxResults=1 follow-up call.
	t.Run("include_ok_short_circuit_no_maxresults_1_roundtrip", func(t *testing.T) {
		t.Parallel()
		var resCalls atomic.Int32
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/recommendations" {
				serveJSON(t, `{
					"recommendationSummaries": [{
						"id": "rec-inc-ok",
						"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-inc-ok",
						"name": "Include OK Cap",
						"source": "ta_check",
						"status": "warning",
						"type": "standard",
						"pillars": ["security"],
						"awsServices": ["ec2"],
						"resourcesAggregates": {"errorCount": 0, "warningCount": 1, "okCount": 5}
					}]
				}`)(w, r)
				return
			}
			resCalls.Add(1)
			serveJSON(t, `{
				"nextToken": "page-2",
				"recommendationResourceSummaries": [
					{"id": "res-1", "awsResourceId": "sg-00000000000000001", "regionCode": "us-east-1", "status": "warning"}
				]
			}`)(w, r)
		}))

		taCfg := TrustedAdvisorConfig{
			MaxChecks:            10,
			MaxResources:         10,
			MaxResourcesPerCheck: 1,
			IncludeOKResources:   true,
		}
		rows, err := listTrustedAdvisorWithConfig(context.Background(), cfg, id, taCfg)
		if err == nil {
			t.Fatal("expected cap-truncation warning")
		}
		if resCalls.Load() != 1 {
			t.Fatalf("ListRecommendationResources calls = %d, want 1 (no extra round-trip)", resCalls.Load())
		}
		if len(rows) != 1 || len(rows[0].TrustedAdvisorResources) != 1 {
			t.Fatalf("unexpected rows: %+v", rows)
		}
	})

	// 4) ResourceNotFoundException mid-pagination preserves page-1 resources, emits
	// durable WarningKindServiceSkipped / ErrorClassNotFound warning, and continues
	// listing subsequent recommendations.
	t.Run("resource_not_found_emits_warning_and_preserves_rows", func(t *testing.T) {
		t.Parallel()
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/recommendations" {
				serveJSON(t, `{
					"recommendationSummaries": [
						{
							"id": "rec-a-vanish",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-a-vanish",
							"name": "Vanishing Rec",
							"source": "ta_check",
							"status": "error",
							"type": "standard",
							"pillars": ["security"],
							"awsServices": ["s3"],
							"resourcesAggregates": {"errorCount": 2, "warningCount": 0, "okCount": 0}
						},
						{
							"id": "rec-b-keep",
							"arn": "arn:aws:trustedadvisor::123456789012:recommendation/rec-b-keep",
							"name": "Surviving Rec",
							"source": "ta_check",
							"status": "error",
							"type": "standard",
							"pillars": ["security"],
							"awsServices": ["s3"],
							"resourcesAggregates": {"errorCount": 1, "warningCount": 0, "okCount": 0}
						}
					]
				}`)(w, r)
				return
			}
			if strings.Contains(r.URL.Path, "rec-a-vanish") {
				if r.URL.Query().Get("nextToken") == "" {
					serveJSON(t, `{
						"nextToken": "vanish-p2",
						"recommendationResourceSummaries": [
							{"id": "res-p1", "awsResourceId": "arn:aws:s3:::bucket-p1", "regionCode": "us-east-1", "status": "error"}
						]
					}`)(w, r)
					return
				}
				serveJSONError(t, w, http.StatusNotFound, "ResourceNotFoundException")
				return
			}
			serveJSON(t, `{
				"recommendationResourceSummaries": [
					{"id": "res-keep", "awsResourceId": "arn:aws:s3:::bucket-keep", "regionCode": "us-east-1", "status": "error"}
				]
			}`)(w, r)
		}))

		_, res := collectSingleServiceOutcome(t, "trustedadvisor", "us-east-1", cfg, listTrustedAdvisor)
		warnings := findWarningFacts(res.Facts)
		if len(warnings) != 1 {
			t.Fatalf("got %d warnings, want 1 for ResourceNotFoundException (state=%s)", len(warnings), res.State)
		}
		if warnings[0].Payload["warning_kind"] != awsv1.WarningKindServiceSkipped || warnings[0].Payload["error_class"] != awsv1.ErrorClassNotFound {
			t.Fatalf("warning taxonomy = %+v, want (%s, %s)", warnings[0].Payload, awsv1.WarningKindServiceSkipped, awsv1.ErrorClassNotFound)
		}
		attrs := nestedAttributesFromFact(t, warnings[0])
		if attrs["resource"] != "recommendation:rec-a-vanish" || attrs["error_code"] != "ResourceNotFoundException" {
			t.Fatalf("warning attrs = %+v", attrs)
		}
		var checkCount, resCount int
		for _, f := range res.Facts {
			switch f.Kind {
			case collector.CloudKindTrustedAdvisorCheck:
				checkCount++
			case collector.CloudKindTrustedAdvisorResource:
				resCount++
			}
		}
		if checkCount != 2 || resCount != 2 {
			t.Fatalf("preserved facts = (checks=%d, resources=%d), want (2, 2)", checkCount, resCount)
		}
	})
}
