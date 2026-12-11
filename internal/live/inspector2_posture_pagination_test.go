// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func TestInspector2MultiPageOver2500FindingsRollupWithoutTruncation(t *testing.T) {
	t.Parallel()

	const (
		totalPages    = 27
		pageSize      = 100
		totalFindings = totalPages * pageSize // 2,700 > 2,500
	)
	var coverageCalls, findingCalls atomic.Int32
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"},"lambda":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"111122223333","severityCounts":{"all":2700,"critical":900,"high":900,"medium":900}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			call := coverageCalls.Add(1)
			if call == 1 {
				serveJSON(t, `{"coveredResources":[{"accountId":"111122223333","resourceId":"i-0pagehost","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}],"nextToken":"cov-2"}`)(w, r)
				return
			}
			serveJSON(t, `{"coveredResources":[{"accountId":"111122223333","resourceId":"sha256:1111222233334444","resourceType":"AWS_ECR_CONTAINER_IMAGE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"},"resourceMetadata":{"ecrRepository":{"name":"svc/api"},"ecrImage":{"tags":["latest"]}}},{"accountId":"111122223333","resourceId":"arn:aws:lambda:us-east-1:111122223333:function:fn-1","resourceType":"AWS_LAMBDA_FUNCTION","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"},"resourceMetadata":{"lambdaFunction":{"functionName":"fn-1","runtime":"PYTHON_3_11"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			var body findingsRequest
			mustDecodeJSON(t, r, &body)
			pageIdx := 0
			if body.NextToken != "" {
				n, err := strconv.Atoi(body.NextToken)
				if err != nil {
					t.Fatalf("bad nextToken %q: %v", body.NextToken, err)
				}
				pageIdx = n
			}
			// Only the posture stream has to read every page; each emission
			// stream stops once the finding cap is met.
			if body.isPosture() {
				findingCalls.Add(1)
			}
			serveJSON(t, buildBulkInspector2FindingsPage(pageIdx, pageSize, totalPages))(w, r)
		default:
			t.Errorf("unexpected inspector2 request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 10, 16, 0, 0, 0, time.UTC) },
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:          "111122223333",
		Regions:            []string{"us-east-1"},
		Services:           []string{"inspector2"},
		Limits:             collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 50, MinSeverity: securityfindingv1.SeverityLabelHigh},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if coverageCalls.Load() != 2 {
		t.Fatalf("ListCoverage calls = %d, want 2", coverageCalls.Load())
	}
	if findingCalls.Load() != totalPages {
		t.Fatalf("posture ListFindings calls = %d, want %d (no silent 2,500 truncation)", findingCalls.Load(), totalPages)
	}
	if len(outcome.SecurityFindings) != 50 {
		t.Fatalf("raw SecurityFindings = %d, want bounded 50", len(outcome.SecurityFindings))
	}

	res := appendOutcomeToSDKResult(t, "111122223333", outcome)
	postures := decodePostureFactsByKey(t, res.Facts)
	if len(postures) != 3 {
		t.Fatalf("got %d postures, want 3", len(postures))
	}
	var sumTotal int64
	for _, p := range postures {
		if p.ScanStatus != securityfindingv1.ScanStatusActive {
			t.Fatalf("posture %s/%s ScanStatus = %q, want ACTIVE", p.ResourceType, p.ResourceID, p.ScanStatus)
		}
		if p.Truncated == nil || *p.Truncated {
			t.Fatalf("posture %s/%s Truncated = %v, want false", p.ResourceType, p.ResourceID, p.Truncated)
		}
		sumTotal += p.TotalFindingsCount
	}
	if sumTotal != totalFindings {
		t.Fatalf("sum(TotalFindingsCount) = %d, want %d", sumTotal, totalFindings)
	}
	ec2 := mustPosture(t, postures, "aws_ec2_instance", "i-0pagehost")
	if ec2.CriticalCount != 900 || ec2.TotalFindingsCount != 900 || ec2.FixOSUpdate != 900 {
		t.Fatalf("ec2 rollup = %+v, want 900 critical + 900 fix_os_update", ec2)
	}
	ecr := mustPosture(t, postures, "aws_ecr_image", "svc/api@sha256:1111222233334444")
	if ecr.HighCount != 900 || ecr.TotalFindingsCount != 900 || ecr.FixAppDep != 900 {
		t.Fatalf("ecr rollup = %+v, want 900 high + 900 fix_app_dep", ecr)
	}
	lam := mustPosture(t, postures, "aws_lambda_function", "arn:aws:lambda:us-east-1:111122223333:function:fn-1")
	if lam.MediumCount != 900 || lam.TotalFindingsCount != 900 || lam.NoFixYet != 900 {
		t.Fatalf("lambda rollup = %+v, want 900 medium + 900 no_fix_yet", lam)
	}
}

func TestInspector2PaginationTruncationSetsExplicitTruncatedPostureStatus(t *testing.T) {
	t.Parallel()

	t.Run("findings page budget hit marks posture TRUNCATED", func(t *testing.T) {
		t.Parallel()
		var page atomic.Int32
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/status/batch/get":
				serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
			case "/findings/aggregation/list":
				serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
			case "/coverage/list":
				serveJSON(t, `{"coveredResources":[{"accountId":"111122223333","resourceId":"i-0trunc","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}]}`)(w, r)
			case "/findings/list":
				n := page.Add(1)
				serveJSON(t, fmt.Sprintf(`{"findings":[{"awsAccountId":"111122223333","findingArn":"arn:aws:inspector2:us-east-1:111122223333:finding/f-%d","type":"PACKAGE_VULNERABILITY","severity":"HIGH","status":"ACTIVE","resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0trunc","region":"us-east-1"}]}],"nextToken":"tok-%d"}`, n, n))(w, r)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))

		rows, err := listInspector2WithPosture(context.Background(), cfg, VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, Inspector2FindingsConfig{
			MaxFindings:     50,
			MaxFindingPages: 2,
		}, cfgTimeFixed())
		if err == nil {
			t.Fatal("expected *optionalReadDenied warning on ListFindings page budget hit")
		}
		if len(rows) != 1 || len(rows[0].VulnerabilityPostures) != 1 {
			t.Fatalf("rows/postures = %d/%+v, want 1 posture", len(rows), rows)
		}
		p := rows[0].VulnerabilityPostures[0]
		if p.ScanStatus != securityfindingv1.ScanStatusTruncated || p.Truncated == nil || !*p.Truncated || p.ScanStatusReason == "" {
			t.Fatalf("expected TRUNCATED posture metadata, got %+v", p)
		}
		if p.TotalFindingsCount != 2 {
			t.Fatalf("TotalFindingsCount = %d, want 2 (from 2 read pages before budget stop)", p.TotalFindingsCount)
		}
	})

	t.Run("coverage page budget hit marks posture TRUNCATED", func(t *testing.T) {
		t.Parallel()
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/status/batch/get":
				serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
			case "/findings/aggregation/list":
				serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
			case "/coverage/list":
				serveJSON(t, `{"coveredResources":[{"accountId":"111122223333","resourceId":"i-0covtrunc","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}],"nextToken":"more-cov"}`)(w, r)
			case "/findings/list":
				serveJSON(t, `{"findings":[]}`)(w, r)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))

		rows, err := listInspector2WithPosture(context.Background(), cfg, VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, Inspector2FindingsConfig{
			MaxFindings:      50,
			MaxCoveragePages: 1,
		}, cfgTimeFixed())
		if err == nil {
			t.Fatal("expected *optionalReadDenied warning on ListCoverage page budget hit")
		}
		if len(rows) != 1 || len(rows[0].VulnerabilityPostures) != 1 {
			t.Fatalf("rows = %+v, want 1 posture", rows)
		}
		p := rows[0].VulnerabilityPostures[0]
		if p.ScanStatus != securityfindingv1.ScanStatusTruncated || p.Truncated == nil || !*p.Truncated || p.ScanStatusReason == "" {
			t.Fatalf("expected TRUNCATED posture on coverage truncation, got %+v", p)
		}
	})

	t.Run("findings access denied marks covered posture TRUNCATED", func(t *testing.T) {
		t.Parallel()
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/status/batch/get":
				serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
			case "/findings/aggregation/list":
				serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
			case "/coverage/list":
				serveJSON(t, `{"coveredResources":[{"accountId":"111122223333","resourceId":"i-0denied","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}]}`)(w, r)
			case "/findings/list":
				serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))

		rows, err := listInspector2WithPosture(context.Background(), cfg, VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, defaultInspector2FindingsConfig(), cfgTimeFixed())
		if err == nil || len(rows) != 1 || len(rows[0].VulnerabilityPostures) != 1 {
			t.Fatalf("rows=%+v err=%v", rows, err)
		}
		p := rows[0].VulnerabilityPostures[0]
		if p.ScanStatus != securityfindingv1.ScanStatusTruncated || p.Truncated == nil || !*p.Truncated || p.ScanStatusReason != "FINDINGS_ACCESS_DENIED" {
			t.Fatalf("expected TRUNCATED/FINDINGS_ACCESS_DENIED posture, got %+v", p)
		}
	})

	t.Run("findings token cycle marks covered posture TRUNCATED", func(t *testing.T) {
		t.Parallel()
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/status/batch/get":
				serveJSON(t, `{"accounts":[{"accountId":"111122223333","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
			case "/findings/aggregation/list":
				serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
			case "/coverage/list":
				serveJSON(t, `{"coveredResources":[{"accountId":"111122223333","resourceId":"i-0cycle","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}]}`)(w, r)
			case "/findings/list":
				serveJSON(t, `{"findings":[],"nextToken":"loop-tok"}`)(w, r)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))

		rows, err := listInspector2WithPosture(context.Background(), cfg, VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, defaultInspector2FindingsConfig(), cfgTimeFixed())
		if err == nil || len(rows) != 1 || len(rows[0].VulnerabilityPostures) != 1 {
			t.Fatalf("rows=%+v err=%v", rows, err)
		}
		p := rows[0].VulnerabilityPostures[0]
		if p.ScanStatus != securityfindingv1.ScanStatusTruncated || p.Truncated == nil || !*p.Truncated || p.ScanStatusReason != "FINDINGS_PAGINATION_TOKEN_CYCLE" {
			t.Fatalf("expected TRUNCATED/FINDINGS_PAGINATION_TOKEN_CYCLE posture, got %+v", p)
		}
	})
}

func TestInspector2CriticalWithExploitAndFixPartialInvariant(t *testing.T) {
	t.Parallel()

	acc := newInspector2PostureAccumulator("us-east-1", VerifiedIdentity{AccountID: "111122223333", Partition: "aws"})
	res := []inspectortypes.Resource{{Type: inspectortypes.ResourceTypeAwsEc2Instance, Id: aws.String("i-0partial"), Region: aws.String("us-east-1")}}
	acc.observeFinding(inspectortypes.Finding{
		Severity:         inspectortypes.SeverityCritical,
		ExploitAvailable: inspectortypes.ExploitAvailableYes,
		FixAvailable:     inspectortypes.FixAvailablePartial,
		PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
			VulnerablePackages: []inspectortypes.VulnerablePackage{{
				Name: aws.String("openssl"), PackageManager: inspectortypes.PackageManagerOs, FixedInVersion: aws.String("1.1.1w"),
			}},
		},
		Resources: res,
	})
	acc.observeFinding(inspectortypes.Finding{
		Severity:         inspectortypes.SeverityCritical,
		ExploitAvailable: inspectortypes.ExploitAvailableYes,
		FixAvailable:     inspectortypes.FixAvailablePartial,
		PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
			VulnerablePackages: []inspectortypes.VulnerablePackage{{
				Name: aws.String("bash"), PackageManager: inspectortypes.PackageManagerOs, FixedInVersion: aws.String("NotAvailable"),
			}},
		},
		Resources: res,
	})
	obs := acc.observations(time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC))
	if len(obs) != 1 {
		t.Fatalf("got %d postures, want 1", len(obs))
	}
	got := obs[0]
	if got.CriticalCount != 2 || got.PublicExploitCount != 2 || got.FixOSUpdate != 1 || got.NoFixYet != 1 || got.CriticalWithExploitAndFixCount != 1 {
		t.Fatalf("partial fix posture counts = %+v, want critical=2 exploit=2 os=1 nofix=1 critExploitFix=1", got)
	}
}

func buildBulkInspector2FindingsPage(pageIdx, pageSize, totalPages int) string {
	items := make([]map[string]any, 0, pageSize)
	base := pageIdx * pageSize
	for i := 0; i < pageSize; i++ {
		idx := base + i
		var sev, fix, pm, pkgName string
		var res map[string]any
		switch idx % 3 {
		case 0:
			sev, fix, pm, pkgName = "CRITICAL", "YES", "OS", "openssl"
			res = map[string]any{"type": "AWS_EC2_INSTANCE", "id": "i-0pagehost", "region": "us-east-1"}
		case 1:
			sev, fix, pm, pkgName = "HIGH", "YES", "NPM", "express"
			res = map[string]any{
				"type":   "AWS_ECR_CONTAINER_IMAGE",
				"id":     "arn:aws:ecr:us-east-1:111122223333:repository/svc/api/sha256:1111222233334444",
				"region": "us-east-1",
				"details": map[string]any{
					"awsEcrContainerImage": map[string]any{
						"registry":       "111122223333",
						"repositoryName": "svc/api",
						"imageHash":      "sha256:1111222233334444",
					},
				},
			}
		default:
			sev, fix, pm, pkgName = "MEDIUM", "NO", "PIP", "urllib3"
			res = map[string]any{
				"type":   "AWS_LAMBDA_FUNCTION",
				"id":     "arn:aws:lambda:us-east-1:111122223333:function:fn-1",
				"region": "us-east-1",
				"details": map[string]any{
					"awsLambdaFunction": map[string]any{"functionName": "fn-1"},
				},
			}
		}
		items = append(items, map[string]any{
			"awsAccountId":   "111122223333",
			"findingArn":     fmt.Sprintf("arn:aws:inspector2:us-east-1:111122223333:finding/bulk-%05d", idx),
			"type":           "PACKAGE_VULNERABILITY",
			"title":          fmt.Sprintf("Bulk CVE %d", idx),
			"severity":       sev,
			"status":         "ACTIVE",
			"inspectorScore": 8.0,
			"fixAvailable":   fix,
			"packageVulnerabilityDetails": map[string]any{
				"source":          "NVD",
				"vulnerabilityId": fmt.Sprintf("CVE-2026-%05d", idx),
				"vulnerablePackages": []map[string]any{{
					"name":           pkgName,
					"version":        "1.0.0",
					"fixedInVersion": "1.0.1",
					"packageManager": pm,
				}},
			},
			"resources": []map[string]any{res},
		})
	}
	payload := map[string]any{"findings": items}
	if pageIdx+1 < totalPages {
		payload["nextToken"] = strconv.Itoa(pageIdx + 1)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return string(raw)
}
