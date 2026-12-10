// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	securityhubtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func TestInspector2SecurityHubDedupKeyParityAndCoexistence(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	inspARN := "arn:aws:inspector2:us-east-1:123456789012:finding/11111111-2222-3333-4444-555555555555"
	firstAt := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)
	lastAt := time.Date(2026, 12, 8, 17, 0, 0, 0, time.UTC)

	inspObs, ok := mapInspector2Finding(inspectortypes.Finding{
		AwsAccountId:    aws.String("123456789012"),
		FindingArn:      aws.String(inspARN),
		Type:            inspectortypes.FindingTypePackageVulnerability,
		Title:           aws.String("CVE-2026-1001 - openssl"),
		Description:     aws.String("MUST_NOT_LEAK_DESCRIPTION"),
		Severity:        inspectortypes.SeverityHigh,
		Status:          inspectortypes.FindingStatusActive,
		InspectorScore:  aws.Float64(8.4),
		FirstObservedAt: &firstAt,
		LastObservedAt:  &lastAt,
		PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
			Source:          aws.String("NVD"),
			VulnerabilityId: aws.String("CVE-2026-1001"),
		},
		Resources: []inspectortypes.Resource{{
			Type:   inspectortypes.ResourceTypeAwsEc2Instance,
			Id:     aws.String("i-0abc1234"),
			Region: aws.String("us-east-1"),
		}},
	}, "us-east-1", identity)
	if !ok {
		t.Fatal("mapInspector2Finding ok=false")
	}

	shObs, ok := mapSecurityHubFinding(securityhubtypes.AwsSecurityFinding{
		Id:           aws.String(inspARN),
		ProductArn:   aws.String("arn:aws:securityhub:us-east-1::product/aws/inspector"),
		ProductName:  aws.String("Inspector"),
		AwsAccountId: aws.String("123456789012"),
		Region:       aws.String("us-east-1"),
		Types:        []string{"Software and Configuration Checks/Vulnerabilities/CVE"},
		Title:        aws.String("CVE-2026-1001 - openssl"),
		Severity:     &securityhubtypes.Severity{Label: securityhubtypes.SeverityLabelHigh, Normalized: aws.Int32(84)},
		CreatedAt:    aws.String("2026-12-08T16:00:00Z"),
		UpdatedAt:    aws.String("2026-12-08T17:00:00Z"),
		RecordState:  securityhubtypes.RecordStateActive,
		Workflow:     &securityhubtypes.Workflow{Status: securityhubtypes.WorkflowStatusNew},
	}, "Inspector", "us-east-1", identity)
	if !ok {
		t.Fatal("mapSecurityHubFinding ok=false")
	}

	if inspObs.DedupKey != shObs.DedupKey {
		t.Fatalf("DedupKey parity mismatch: inspector2=%q vs securityhub=%q", inspObs.DedupKey, shObs.DedupKey)
	}
	if inspObs.FindingARN != shObs.FindingARN {
		t.Fatalf("FindingARN parity mismatch: inspector2=%q vs securityhub=%q", inspObs.FindingARN, shObs.FindingARN)
	}
	if inspObs.Category != securityfindingv1.CategoryVulnerability || inspObs.ProductName != "Inspector" {
		t.Fatalf("category/product = %q/%q, want vulnerability/Inspector", inspObs.Category, inspObs.ProductName)
	}
	if inspObs.SeverityScore == nil || *inspObs.SeverityScore != 84.0 {
		t.Fatalf("SeverityScore = %v, want 84.0", inspObs.SeverityScore)
	}

	res := appendOutcomeToSDKResult(t, "123456789012", Outcome{
		SecurityFindings: []collector.SecurityFindingObservation{inspObs, shObs},
	})
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance failed: %#v", report.Findings)
	}
	var count int
	for _, f := range res.Facts {
		if f.Kind == collector.CloudKindSecurityFinding {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("cloud_security_finding count = %d, want 2 (distinct source_service with shared dedup_key)", count)
	}
}

func TestInspector2FindingResourceAnchorsSanitizationAndStates(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	firstAt := time.Date(2026, 12, 8, 16, 0, 0, 0, time.UTC)
	updatedAt := time.Date(2026, 12, 8, 17, 30, 0, 0, time.UTC)

	finding := inspectortypes.Finding{
		AwsAccountId:    aws.String("123456789012"),
		FindingArn:      aws.String("arn:aws:inspector2:us-east-1:123456789012:finding/f-sanitized"),
		Type:            inspectortypes.FindingTypePackageVulnerability,
		Title:           aws.String("CVE-2026-2002\ninjected\tcontrol"),
		Description:     aws.String("SECRET_DESCRIPTION_MUST_NOT_EMIT"),
		Severity:        inspectortypes.SeverityCritical,
		Status:          inspectortypes.FindingStatusActive,
		InspectorScore:  aws.Float64(9.8),
		FirstObservedAt: &firstAt,
		UpdatedAt:       &updatedAt,
		Remediation: &inspectortypes.Remediation{
			Recommendation: &inspectortypes.Recommendation{
				Text: aws.String("Upgrade openssl\nwith-newline"),
				Url:  aws.String("https://example.invalid/remediation"),
			},
		},
		ExploitabilityDetails: &inspectortypes.ExploitabilityDetails{},
		PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
			Source:          aws.String("NVD"),
			VulnerabilityId: aws.String("CVE-2026-2002"),
			SourceUrl:       aws.String("https://example.invalid/cve"),
			VulnerablePackages: []inspectortypes.VulnerablePackage{{
				Name:        aws.String("openssl"),
				Version:     aws.String("1.1.1"),
				FilePath:    aws.String("/usr/lib/MUST_NOT_LEAK_PATH"),
				Remediation: aws.String("yum update openssl\ninjected"),
			}},
		},
		Resources: []inspectortypes.Resource{
			{
				Type:   inspectortypes.ResourceTypeAwsEc2Instance,
				Id:     aws.String("i-0abc"),
				Region: aws.String("us-east-1"),
			},
			{
				Type:   inspectortypes.ResourceTypeAwsEcrContainerImage,
				Id:     aws.String("arn:aws:ecr:us-east-1:123456789012:repository/team/web/sha256:deadbeef"),
				Region: aws.String("us-east-1"),
				Details: &inspectortypes.ResourceDetails{
					AwsEcrContainerImage: &inspectortypes.AwsEcrContainerImageDetails{
						Registry:       aws.String("123456789012"),
						RepositoryName: aws.String("team/web"),
						ImageHash:      aws.String("sha256:deadbeef"),
					},
				},
			},
			{
				Type:   inspectortypes.ResourceTypeAwsLambdaFunction,
				Id:     aws.String("arn:aws:lambda:us-east-1:123456789012:function:ingest-fn"),
				Region: aws.String("us-east-1"),
				Details: &inspectortypes.ResourceDetails{
					AwsLambdaFunction: &inspectortypes.AwsLambdaFunctionDetails{
						FunctionName: aws.String("ingest-fn"),
					},
				},
			},
		},
	}

	obs, ok := mapInspector2Finding(finding, "us-east-1", identity)
	if !ok {
		t.Fatal("mapInspector2Finding returned ok=false")
	}
	obs.Boundary.ScopeID = "scope-1"
	obs.Boundary.GenerationID = "gen-1"
	obs.Boundary.CollectorInstanceID = "inst-1"
	obs.Boundary.ClaimToken = "fence-1"
	obs.SourceURI = "aws://123456789012"

	fact, err := collector.NewSecurityFindingFact(obs)
	if err != nil {
		t.Fatalf("NewSecurityFindingFact() error = %v", err)
	}
	decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
		FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
	}
	raw, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{
		"SECRET_DESCRIPTION_MUST_NOT_EMIT",
		"MUST_NOT_LEAK_PATH",
		"\n",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("payload leaked forbidden data %q: %s", forbidden, raw)
		}
	}
	if decoded.RemediationAction == nil || *decoded.RemediationAction != "yum update openssl injected" {
		t.Fatalf("RemediationAction = %v, want sanitized remediation step", decoded.RemediationAction)
	}
	if decoded.FindingType != "PACKAGE_VULNERABILITY/CVE-2026-2002" {
		t.Fatalf("FindingType = %q, want PACKAGE_VULNERABILITY/CVE-2026-2002", decoded.FindingType)
	}
	if decoded.SeverityScore == nil || *decoded.SeverityScore != 98.0 {
		t.Fatalf("SeverityScore = %v, want 98.0", decoded.SeverityScore)
	}
	if decoded.ConsoleURL == nil || !strings.Contains(*decoded.ConsoleURL, "inspector/v2/home?region=us-east-1#/findings") {
		t.Fatalf("ConsoleURL = %v, want Inspector v2 deep link", decoded.ConsoleURL)
	}

	gotTypes := map[string]bool{}
	gotAnchors := map[string]bool{}
	for _, r := range decoded.AffectedResources {
		if r.ResourceType != nil {
			gotTypes[*r.ResourceType] = true
		}
		for _, a := range r.CorrelationAnchors {
			gotAnchors[a] = true
		}
	}
	for _, wantType := range []string{
		catalog.ResourceTypeEC2Instance,
		catalog.ResourceTypeECRRepository,
		catalog.ResourceTypeLambdaFunction,
	} {
		if !gotTypes[wantType] {
			t.Fatalf("missing affected resource type %q in %+v", wantType, decoded.AffectedResources)
		}
	}
	for _, wantAnchor := range []string{
		"i-0abc",
		"arn:aws:ec2:us-east-1:123456789012:instance/i-0abc",
		"arn:aws:ecr:us-east-1:123456789012:repository/team/web",
		"team/web",
		"sha256:deadbeef",
		"arn:aws:lambda:us-east-1:123456789012:function:ingest-fn",
		"ingest-fn",
	} {
		if !gotAnchors[wantAnchor] {
			t.Fatalf("missing anchor %q in %+v", wantAnchor, decoded.AffectedResources)
		}
	}

	closedObs, ok := mapInspector2Finding(inspectortypes.Finding{
		FindingArn:     aws.String("arn:aws-us-gov:inspector2:us-gov-west-1:123456789012:finding/f-closed"),
		Type:           inspectortypes.FindingTypeCodeVulnerability,
		Status:         inspectortypes.FindingStatusClosed,
		InspectorScore: aws.Float64(12.5),
		CodeVulnerabilityDetails: &inspectortypes.CodeVulnerabilityDetails{
			Cwes:       []string{"CWE-79"},
			DetectorId: aws.String("det"),
			FilePath:   &inspectortypes.CodeFilePath{FileName: aws.String("app.py"), FilePath: aws.String("src/app.py")},
		},
	}, "us-gov-west-1", VerifiedIdentity{AccountID: "123456789012", Partition: "aws-us-gov"})
	if !ok {
		t.Fatal("mapInspector2Finding(closed) ok=false")
	}
	if closedObs.RecordState != securityfindingv1.RecordStateArchived ||
		closedObs.WorkflowStatus != securityfindingv1.WorkflowStatusResolved ||
		*closedObs.SeverityScore != 100.0 ||
		!strings.Contains(closedObs.ConsoleURL, "console.amazonaws-us-gov.com") {
		t.Fatalf("closedObs = %+v", closedObs)
	}

	suppressedObs, ok := mapInspector2Finding(inspectortypes.Finding{
		FindingArn: aws.String("arn:aws-cn:inspector2:cn-north-1:123456789012:finding/f-suppressed"),
		Type:       inspectortypes.FindingTypeNetworkReachability,
		Status:     inspectortypes.FindingStatusSuppressed,
		Severity:   inspectortypes.SeverityMedium,
	}, "cn-north-1", VerifiedIdentity{AccountID: "123456789012", Partition: "aws-cn"})
	if !ok {
		t.Fatal("mapInspector2Finding(suppressed) ok=false")
	}
	if suppressedObs.RecordState != securityfindingv1.RecordStateArchived ||
		suppressedObs.WorkflowStatus != securityfindingv1.WorkflowStatusSuppressed ||
		suppressedObs.FindingType != "NETWORK_REACHABILITY" ||
		!strings.Contains(suppressedObs.ConsoleURL, "console.amazonaws.cn") {
		t.Fatalf("suppressedObs = %+v", suppressedObs)
	}

	// Edge cases: blank FindingArn rejected, dirty vuln ID ignored, UNTRIAGED -> INFORMATIONAL,
	// qualified Lambda ARN without Details, ECR repo without Details, non-ARN ECR digest, and generic fallback.
	if _, ok := mapInspector2Finding(inspectortypes.Finding{}, "us-east-1", identity); ok {
		t.Fatal("expected blank FindingArn to return ok=false")
	}
	edgeObs, ok := mapInspector2Finding(inspectortypes.Finding{
		FindingArn: aws.String("arn:aws:inspector2:us-east-1:123456789012:finding/f-edge"),
		Type:       inspectortypes.FindingTypePackageVulnerability,
		Severity:   inspectortypes.SeverityUntriaged,
		PackageVulnerabilityDetails: &inspectortypes.PackageVulnerabilityDetails{
			Source:          aws.String("NVD"),
			VulnerabilityId: aws.String("CVE 2026 invalid\n"),
		},
		Resources: []inspectortypes.Resource{
			{Type: inspectortypes.ResourceTypeAwsEcrRepository, Id: aws.String("arn:aws:ecr:us-east-1:123456789012:repository/plain-repo"), Partition: aws.String("aws")},
			{Type: inspectortypes.ResourceTypeAwsEcrContainerImage, Id: aws.String("team/img@sha256:beef")},
			{Type: inspectortypes.ResourceTypeAwsLambdaFunction, Id: aws.String("arn:aws:lambda:us-east-1:123456789012:function:fn-qual:$LATEST")},
			{Type: inspectortypes.ResourceTypeCodeRepository, Id: aws.String("org/repo")},
			{Type: inspectortypes.ResourceTypeAwsEc2Instance, Id: aws.String("")},
		},
	}, "", identity)
	if !ok {
		t.Fatal("mapInspector2Finding(edge) ok=false")
	}
	if edgeObs.FindingType != "PACKAGE_VULNERABILITY" || edgeObs.SeverityLabel != securityfindingv1.SeverityLabelInformational {
		t.Fatalf("edgeObs type/severity = %q/%q", edgeObs.FindingType, edgeObs.SeverityLabel)
	}
	if len(edgeObs.AffectedResources) != 4 {
		t.Fatalf("edgeObs affected = %d, want 4", len(edgeObs.AffectedResources))
	}
	if *edgeObs.AffectedResources[2].ResourceARN != "arn:aws:lambda:us-east-1:123456789012:function:fn-qual" {
		t.Fatalf("qualified Lambda ARN = %q", *edgeObs.AffectedResources[2].ResourceARN)
	}
}

func TestInspector2LiveCollectReportFiltersSortAndConformanceEndToEnd(t *testing.T) {
	t.Parallel()

	now := cfgTimeFixed()
	var capturedListBody map[string]any
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"123456789012","severityCounts":{"all":2000100,"critical":5,"high":20,"medium":300}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[{"accountId":"123456789012","resourceId":"i-0123","resourceType":"AWS_EC2_INSTANCE","scanType":"PACKAGE","scanStatus":{"statusCode":"ACTIVE","reason":"SUCCESSFUL"}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			mustDecodeJSON(t, r, &capturedListBody)
			serveJSON(t, `{"findings":[{"awsAccountId":"123456789012","findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-low","type":"PACKAGE_VULNERABILITY","title":"Low finding filtered locally","description":"MUST_NOT_LEAK","severity":"LOW","status":"ACTIVE","inspectorScore":2.5,"firstObservedAt":1796749200,"lastObservedAt":1796750000,"resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0123","region":"us-east-1"}]},{"awsAccountId":"123456789012","findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f-crit","type":"PACKAGE_VULNERABILITY","title":"Critical CVE-2026-9999","description":"MUST_NOT_LEAK","severity":"CRITICAL","status":"ACTIVE","inspectorScore":9.9,"fixAvailable":"YES","firstObservedAt":1796749200,"lastObservedAt":1796750000,"packageVulnerabilityDetails":{"source":"NVD","vulnerabilityId":"CVE-2026-9999"},"resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0123","region":"us-east-1"}]}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	fix := true
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return now },
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID: "123456789012",
		Regions:   []string{"us-east-1"},
		Services:  []string{"inspector2"},
		Limits:    collector.DefaultResourceUse(),
		Inspector2Findings: Inspector2FindingsConfig{
			MaxFindings:  10,
			LookbackDays: 7,
			FixAvailable: &fix,
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if len(outcome.Resources) != 1 || len(outcome.SecurityFindings) != 1 {
		t.Fatalf("resources=%d findings=%d, want 1 and 1", len(outcome.Resources), len(outcome.SecurityFindings))
	}

	rawReq, err := json.Marshal(capturedListBody)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"findingStatus"`, `"ACTIVE"`,
		`"INSPECTOR_SCORE"`, `"DESC"`,
	} {
		if !strings.Contains(string(rawReq), want) {
			t.Fatalf("ListFindings payload missing %s: %s", want, rawReq)
		}
	}

	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance failed: %#v", report.Findings)
	}
}

func TestInspector2AffectedResourceBareECRDigest(t *testing.T) {
	t.Parallel()

	obs, ok := mapInspector2Finding(inspectortypes.Finding{
		AwsAccountId: aws.String("123456789012"),
		FindingArn:   aws.String("arn:aws:inspector2:us-east-1:123456789012:finding/f-bare-digest"),
		Type:         inspectortypes.FindingTypePackageVulnerability,
		Severity:     inspectortypes.SeverityHigh,
		Status:       inspectortypes.FindingStatusActive,
		Resources: []inspectortypes.Resource{{
			Type:   inspectortypes.ResourceTypeAwsEcrContainerImage,
			Id:     aws.String("sha256:abcdef1234567890"),
			Region: aws.String("us-east-1"),
		}},
	}, "us-east-1", VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if !ok || len(obs.AffectedResources) != 1 {
		t.Fatalf("mapInspector2Finding() = (%+v, %v), want 1 affected resource", obs, ok)
	}
	got := obs.AffectedResources[0]
	if got.ImageDigest == nil || *got.ImageDigest != "sha256:abcdef1234567890" {
		t.Fatalf("ImageDigest = %v, want sha256:abcdef1234567890", got.ImageDigest)
	}
	if got.RepositoryName != nil {
		t.Fatalf("RepositoryName = %q, want nil for bare sha256 digest", *got.RepositoryName)
	}
	if got.ResourceARN != nil {
		t.Fatalf("ResourceARN = %q, want nil for bare sha256 digest", *got.ResourceARN)
	}
}
