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
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	securityhubtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func cfgTimeFixed() time.Time {
	return time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC)
}

func TestSecurityHubCategoryAndSeverityMapping(t *testing.T) {
	t.Parallel()

	catCases := map[string]string{
		"GuardDuty":         securityfindingv1.CategoryThreat,
		"Amazon GuardDuty":  securityfindingv1.CategoryThreat,
		"Inspector":         securityfindingv1.CategoryVulnerability,
		"Amazon Inspector":  securityfindingv1.CategoryVulnerability,
		"Health":            securityfindingv1.CategoryHealth,
		"AWS Health":        securityfindingv1.CategoryHealth,
		"Security Hub":      securityfindingv1.CategoryPosture,
		"Security Hub CSPM": securityfindingv1.CategoryPosture,
		"Config":            securityfindingv1.CategoryPosture,
		"CustomPartner":     securityfindingv1.CategoryPosture,
	}
	for prod, want := range catCases {
		if got := securityHubFindingCategory(prod); got != want {
			t.Errorf("securityHubFindingCategory(%q) = %q, want %q", prod, got, want)
		}
	}

	i32 := func(v int32) *int32 { return &v }
	sevCases := []struct {
		name      string
		in        *securityhubtypes.Severity
		wantLabel string
		wantScore *float64
	}{
		{"nil", nil, securityfindingv1.SeverityLabelInformational, nil},
		{"explicit label and normalized", &securityhubtypes.Severity{Label: securityhubtypes.SeverityLabelHigh, Normalized: i32(75)}, securityfindingv1.SeverityLabelHigh, aws.Float64(75)},
		{"clamped negative", &securityhubtypes.Severity{Label: securityhubtypes.SeverityLabelInformational, Normalized: i32(-10)}, securityfindingv1.SeverityLabelInformational, aws.Float64(0)},
		{"clamped above 100", &securityhubtypes.Severity{Label: securityhubtypes.SeverityLabelCritical, Normalized: i32(150)}, securityfindingv1.SeverityLabelCritical, aws.Float64(100)},
		{"derived critical", &securityhubtypes.Severity{Normalized: i32(92)}, securityfindingv1.SeverityLabelCritical, aws.Float64(92)},
		{"derived high", &securityhubtypes.Severity{Normalized: i32(70)}, securityfindingv1.SeverityLabelHigh, aws.Float64(70)},
		{"derived medium", &securityhubtypes.Severity{Normalized: i32(45)}, securityfindingv1.SeverityLabelMedium, aws.Float64(45)},
		{"derived low", &securityhubtypes.Severity{Normalized: i32(10)}, securityfindingv1.SeverityLabelLow, aws.Float64(10)},
		{"derived info", &securityhubtypes.Severity{Normalized: i32(0)}, securityfindingv1.SeverityLabelInformational, aws.Float64(0)},
	}
	for _, tc := range sevCases {
		label, score := securityHubSeverityLabelAndScore(tc.in)
		if label != tc.wantLabel {
			t.Errorf("%s: label = %q, want %q", tc.name, label, tc.wantLabel)
		}
		if (score == nil) != (tc.wantScore == nil) || (score != nil && *score != *tc.wantScore) {
			t.Errorf("%s: score = %v, want %v", tc.name, score, tc.wantScore)
		}
	}
}

func TestMapSecurityHubFindingResourceCorrelationAndSanitization(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	finding := securityhubtypes.AwsSecurityFinding{
		Id:            aws.String("arn:aws:securityhub:us-east-1:123456789012:finding/sh-1"),
		ProductArn:    aws.String("arn:aws:securityhub:us-east-1::product/aws/securityhub"),
		AwsAccountId:  aws.String("123456789012"),
		Region:        aws.String("us-east-1"),
		GeneratorId:   aws.String("security-control/EC2.19"),
		Types:         []string{"Software and Configuration Checks/Industry and Regulatory Standards"},
		Title:         aws.String("EC2 instance and credential rotation check"),
		Description:   aws.String("SECRET_DESCRIPTION_MUST_NOT_EMIT"),
		CreatedAt:     aws.String("2026-12-08T16:00:00Z"),
		UpdatedAt:     aws.String("2026-12-08T17:00:00Z"),
		RecordState:   securityhubtypes.RecordStateActive,
		Workflow:      &securityhubtypes.Workflow{Status: securityhubtypes.WorkflowStatusNew},
		Severity:      &securityhubtypes.Severity{Label: securityhubtypes.SeverityLabelHigh, Normalized: aws.Int32(75)},
		Remediation:   &securityhubtypes.Remediation{Recommendation: &securityhubtypes.Recommendation{Text: aws.String("MUST_NOT_LEAK_REMEDIATION")}},
		Note:          &securityhubtypes.Note{Text: aws.String("MUST_NOT_LEAK_NOTE"), UpdatedBy: aws.String("secops")},
		ProductFields: map[string]string{"aws/securityhub/ProductName": "Security Hub", "rawSecretBlob": "MUST_NOT_LEAK_PRODUCT_FIELDS"},
		UserDefinedFields: map[string]string{
			"custom": "MUST_NOT_LEAK_USER_DEFINED",
		},
		Network: &securityhubtypes.Network{SourceIpV4: aws.String("203.0.113.9")},
		Process: &securityhubtypes.ProcessDetails{Name: aws.String("MUST_NOT_LEAK_PROCESS")},
		Action: &securityhubtypes.Action{
			ActionType: aws.String("AWS_API_CALL"),
			AwsApiCallAction: &securityhubtypes.AwsApiCallAction{
				ServiceName:       aws.String("s3"),
				Api:               aws.String("GetObject"),
				CallerType:        aws.String("remoteip"),
				AffectedResources: map[string]string{"raw": "MUST_NOT_LEAK_AFFECTED_MAP"},
				RemoteIpDetails: &securityhubtypes.ActionRemoteIpDetails{
					IpAddressV4:  aws.String("198.51.100.12"),
					Organization: &securityhubtypes.IpOrganizationDetails{Asn: aws.Int32(64512)},
					Country:      &securityhubtypes.Country{CountryCode: aws.String("US")},
				},
			},
		},
		Resources: []securityhubtypes.Resource{
			{Type: aws.String("AwsEc2Instance"), Id: aws.String("arn:aws:ec2:us-east-1:123456789012:instance/i-0abc")},
			{Type: aws.String("AwsIamRole"), Id: aws.String("arn:aws:iam::123456789012:role/app-role"), Details: &securityhubtypes.ResourceDetails{AwsIamRole: &securityhubtypes.AwsIamRoleDetails{RoleName: aws.String("app-role"), RoleId: aws.String("AROA123")}}},
			{Type: aws.String("AwsIamUser"), Id: aws.String("arn:aws:iam::123456789012:user/ci-bot"), Details: &securityhubtypes.ResourceDetails{AwsIamUser: &securityhubtypes.AwsIamUserDetails{UserName: aws.String("ci-bot"), UserId: aws.String("AIDA123")}}},
			{Type: aws.String("AwsS3Bucket"), Id: aws.String("arn:aws:s3:::audit-bucket")},
			{Type: aws.String("AwsEksCluster"), Id: aws.String("arn:aws:eks:us-east-1:123456789012:cluster/prod-eks")},
			{Type: aws.String("AwsRdsDbInstance"), Id: aws.String("arn:aws:rds:us-east-1:123456789012:db:orders-db"), Details: &securityhubtypes.ResourceDetails{AwsRdsDbInstance: &securityhubtypes.AwsRdsDbInstanceDetails{DBInstanceIdentifier: aws.String("orders-db"), DbiResourceId: aws.String("db-XYZ")}}},
			{Type: aws.String("AwsLambdaFunction"), Id: aws.String("arn:aws:lambda:us-east-1:123456789012:function:ingest-fn")},
		},
	}

	obs, ok := mapSecurityHubFinding(finding, "Security Hub", "us-east-1", identity)
	if !ok {
		t.Fatal("mapSecurityHubFinding returned ok=false")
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
		"MUST_NOT_LEAK_REMEDIATION",
		"MUST_NOT_LEAK_NOTE",
		"MUST_NOT_LEAK_PRODUCT_FIELDS",
		"MUST_NOT_LEAK_USER_DEFINED",
		"MUST_NOT_LEAK_PROCESS",
		"MUST_NOT_LEAK_AFFECTED_MAP",
		"203.0.113.9",
	} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("payload leaked forbidden data %q: %s", forbidden, raw)
		}
	}
	if decoded.Title == nil || !strings.Contains(*decoded.Title, "credential") {
		t.Fatalf("Title containing 'credential' was unexpectedly dropped: %v", decoded.Title)
	}
	if decoded.Category == nil || *decoded.Category != securityfindingv1.CategoryPosture {
		t.Fatalf("Category = %v, want posture", decoded.Category)
	}
	if decoded.ConsoleURL == nil || !strings.Contains(*decoded.ConsoleURL, "securityhub/home?region=us-east-1#/findings?search=Id%3D") {
		t.Fatalf("ConsoleURL = %v, want Security Hub deep link", decoded.ConsoleURL)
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
		catalog.ResourceTypeIAMRole,
		catalog.ResourceTypeIAMUser,
		catalog.ResourceTypeS3Bucket,
		catalog.ResourceTypeEKSCluster,
		catalog.ResourceTypeRDSDBInstance,
		catalog.ResourceTypeLambdaFunction,
	} {
		if !gotTypes[wantType] {
			t.Fatalf("missing affected resource type %q in %+v", wantType, decoded.AffectedResources)
		}
	}
	for _, wantAnchor := range []string{
		"i-0abc",
		"arn:aws:ec2:us-east-1:123456789012:instance/i-0abc",
		"arn:aws:iam::123456789012:role/app-role",
		"arn:aws:iam::123456789012:user/ci-bot",
		"s3://audit-bucket",
		"arn:aws:eks:us-east-1:123456789012:cluster/prod-eks",
		"db-XYZ",
		"arn:aws:lambda:us-east-1:123456789012:function:ingest-fn",
	} {
		if !gotAnchors[wantAnchor] {
			t.Fatalf("missing anchor %q in %+v", wantAnchor, decoded.AffectedResources)
		}
	}
}

func TestSecurityHubGuardDutyDedupKeyParityAndCoexistence(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	gdARN := "arn:aws:guardduty:us-east-1:123456789012:detector/det-shared/finding/gd-999"

	gdObs, ok := mapGuardDutyFinding(guarddutytypes.Finding{
		Id:        aws.String("gd-999"),
		Arn:       aws.String(gdARN),
		AccountId: aws.String("123456789012"),
		Region:    aws.String("us-east-1"),
		Type:      aws.String("UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"),
		Title:     aws.String("Instance credential exfiltration outside AWS"),
		Severity:  aws.Float64(8.0),
		CreatedAt: aws.String("2026-12-08T16:00:00Z"),
		UpdatedAt: aws.String("2026-12-08T17:00:00Z"),
		Service:   &guarddutytypes.Service{Archived: aws.Bool(false)},
	}, "det-shared", "us-east-1", identity)
	if !ok {
		t.Fatal("mapGuardDutyFinding ok=false")
	}

	shObs, ok := mapSecurityHubFinding(securityhubtypes.AwsSecurityFinding{
		Id:           aws.String(gdARN),
		ProductArn:   aws.String("arn:aws:securityhub:us-east-1::product/aws/guardduty"),
		ProductName:  aws.String("GuardDuty"),
		AwsAccountId: aws.String("123456789012"),
		Region:       aws.String("us-east-1"),
		Types:        []string{"TTPs/Initial Access/UnauthorizedAccess:IAMUser-InstanceCredentialExfiltration.OutsideAWS"},
		Title:        aws.String("Instance credential exfiltration outside AWS"),
		Severity:     &securityhubtypes.Severity{Label: securityhubtypes.SeverityLabelHigh, Normalized: aws.Int32(80)},
		CreatedAt:    aws.String("2026-12-08T16:00:00Z"),
		UpdatedAt:    aws.String("2026-12-08T17:00:00Z"),
		RecordState:  securityhubtypes.RecordStateActive,
		Workflow:     &securityhubtypes.Workflow{Status: securityhubtypes.WorkflowStatusNew},
	}, "GuardDuty", "us-east-1", identity)
	if !ok {
		t.Fatal("mapSecurityHubFinding ok=false")
	}

	if shObs.DedupKey != gdObs.DedupKey {
		t.Fatalf("DedupKey parity mismatch: sh=%q vs gd=%q", shObs.DedupKey, gdObs.DedupKey)
	}
	if shObs.FindingARN != gdObs.FindingARN {
		t.Fatalf("FindingARN parity mismatch: sh=%q vs gd=%q", shObs.FindingARN, gdObs.FindingARN)
	}
	if shObs.DetectorID != "det-shared" {
		t.Fatalf("DetectorID = %q, want det-shared", shObs.DetectorID)
	}

	res := appendOutcomeToSDKResult(t, "123456789012", Outcome{
		SecurityFindings: []collector.SecurityFindingObservation{gdObs, shObs},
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

func TestSecurityHubLiveCollectReportAndConformanceEndToEnd(t *testing.T) {
	t.Parallel()

	now := cfgTimeFixed()
	var capturedPayloads []map[string]any
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default","AutoEnableControls":true,"ControlFindingGenerator":"SECURITY_CONTROL"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			var body map[string]any
			mustDecodeJSON(t, r, &body)
			capturedPayloads = append(capturedPayloads, body)
			serveJSON(t, `{"Findings":[{"Id":"arn:aws:guardduty:us-east-1:123456789012:detector/det-1/finding/f-e2e","ProductArn":"arn:aws:securityhub:us-east-1::product/aws/guardduty","ProductName":"GuardDuty","AwsAccountId":"123456789012","Region":"us-east-1","GeneratorId":"gd","Types":["TTPs/Initial Access"],"Title":"GuardDuty threat in Security Hub","Description":"MUST_NOT_LEAK","CreatedAt":"2026-12-08T17:00:00Z","UpdatedAt":"2026-12-08T17:10:00Z","RecordState":"ACTIVE","Workflow":{"Status":"NOTIFIED"},"Severity":{"Label":"HIGH","Normalized":75},"Resources":[{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:123456789012:instance/i-0123"}]}]}`)(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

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
		Services:  []string{"securityhub"},
		Limits:    collector.DefaultResourceUse(),
		SecurityHubFindings: SecurityHubFindingsConfig{
			MaxFindings:           10,
			MaxFindingsPerProduct: 5,
			LookbackDays:          7,
			MinSeverity:           "HIGH",
			Products:              []string{"GuardDuty"},
		},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if len(outcome.Resources) != 1 || len(outcome.SecurityFindings) != 1 {
		t.Fatalf("resources=%d findings=%d, want 1 and 1", len(outcome.Resources), len(outcome.SecurityFindings))
	}

	rawReq, err := json.Marshal(capturedPayloads[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"RecordState"`, `"ACTIVE"`,
		`"WorkflowStatus"`, `"NEW"`, `"NOTIFIED"`,
		`"ProductName"`, `"GuardDuty"`,
		`"SeverityLabel"`, `"HIGH"`, `"CRITICAL"`,
		`"SeverityNormalized"`, `"UpdatedAt"`, `"desc"`,
		now.AddDate(0, 0, -7).Format(time.RFC3339),
		now.Format(time.RFC3339),
	} {
		if !strings.Contains(string(rawReq), want) {
			t.Fatalf("GetFindings payload missing %s: %s", want, rawReq)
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
