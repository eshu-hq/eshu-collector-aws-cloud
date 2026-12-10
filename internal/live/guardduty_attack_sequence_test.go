// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestGuardDutyAttackSequenceMultiResourceMapping(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	profileARN := "arn:aws:iam::123456789012:instance-profile/prod-web-profile"
	bucketARN := "arn:aws:s3:::prod-artifacts-bucket"
	eksARN := "arn:aws:eks:us-east-1:123456789012:cluster/prod-eks"

	finding := guarddutytypes.Finding{
		Id:        aws.String("seq-finding-001"),
		Arn:       aws.String("arn:aws:guardduty:us-east-1:123456789012:detector/det-seq/finding/seq-finding-001"),
		AccountId: aws.String("123456789012"),
		Region:    aws.String("us-east-1"),
		Type:      aws.String("AttackSequence:EC2/CompromisedInstanceGroup"),
		Title:     aws.String("Compromised EC2 instance group sharing IAM instance profile"),
		Severity:  aws.Float64(9.0),
		CreatedAt: aws.String("2026-12-09T10:00:00Z"),
		UpdatedAt: aws.String("2026-12-09T10:30:00Z"),
		Resource: &guarddutytypes.Resource{
			ResourceType: aws.String("EC2_INSTANCE"),
			InstanceDetails: &guarddutytypes.InstanceDetails{
				InstanceId: aws.String("i-02222222222222222"),
			},
		},
		Service: &guarddutytypes.Service{
			Archived: aws.Bool(false),
			Count:    aws.Int32(3),
			Detection: &guarddutytypes.Detection{
				Sequence: &guarddutytypes.Sequence{
					Uid:         aws.String("seq-uid-1"),
					Description: aws.String("SECRET_PROSE_MUST_NOT_LEAK"),
					Resources: []guarddutytypes.ResourceV2{
						// Intentionally unsorted + duplicate i-0222... to verify dedup and deterministic sort.
						{
							Uid:            aws.String("i-02222222222222222"),
							ResourceType:   guarddutytypes.FindingResourceTypeEc2Instance,
							AccountId:      aws.String("123456789012"),
							Region:         aws.String("us-east-1"),
							CloudPartition: aws.String("aws"),
							Data: &guarddutytypes.ResourceData{
								Ec2Instance: &guarddutytypes.Ec2Instance{
									Platform: aws.String("LINUX_AMD64"),
								},
							},
						},
						{
							Uid:            aws.String(profileARN),
							Name:           aws.String("prod-web-profile"),
							ResourceType:   guarddutytypes.FindingResourceTypeIamInstanceProfile,
							AccountId:      aws.String("123456789012"),
							CloudPartition: aws.String("aws"),
							Data: &guarddutytypes.ResourceData{
								IamInstanceProfile: &guarddutytypes.IamInstanceProfileV2{
									Ec2InstanceUids: []string{"i-01111111111111111", "i-02222222222222222", "i-03333333333333333"},
								},
							},
						},
						{
							Uid:            aws.String("i-01111111111111111"),
							ResourceType:   guarddutytypes.FindingResourceTypeEc2Instance,
							AccountId:      aws.String("123456789012"),
							Region:         aws.String("us-east-1"),
							CloudPartition: aws.String("aws"),
						},
						{
							Uid:            aws.String("prod-artifacts-bucket"),
							Name:           aws.String("prod-artifacts-bucket"),
							ResourceType:   guarddutytypes.FindingResourceTypeS3Bucket,
							AccountId:      aws.String("123456789012"),
							CloudPartition: aws.String("aws"),
						},
						{
							Uid:            aws.String(eksARN),
							Name:           aws.String("prod-eks"),
							ResourceType:   guarddutytypes.FindingResourceTypeEksCluster,
							AccountId:      aws.String("123456789012"),
							Region:         aws.String("us-east-1"),
							CloudPartition: aws.String("aws"),
							Data: &guarddutytypes.ResourceData{
								EksCluster: &guarddutytypes.EksCluster{
									Arn: aws.String(eksARN),
								},
							},
						},
					},
				},
			},
		},
	}

	obs, ok := mapGuardDutyFinding(finding, "det-seq", "us-east-1", identity)
	if !ok {
		t.Fatal("mapGuardDutyFinding returned ok=false")
	}
	if len(obs.AffectedResources) != 6 {
		t.Fatalf("AffectedResources len = %d, want 6 (3 EC2 + 1 EKS + 1 IAM instance profile + 1 S3 bucket): %+v",
			len(obs.AffectedResources), obs.AffectedResources)
	}

	// Verify deterministic sorted order by (resource_type, resource_id).
	wantOrder := []struct {
		resType string
		resID   string
		resARN  string
	}{
		{catalog.ResourceTypeEC2Instance, "i-01111111111111111", "arn:aws:ec2:us-east-1:123456789012:instance/i-01111111111111111"},
		{catalog.ResourceTypeEC2Instance, "i-02222222222222222", "arn:aws:ec2:us-east-1:123456789012:instance/i-02222222222222222"},
		{catalog.ResourceTypeEC2Instance, "i-03333333333333333", "arn:aws:ec2:us-east-1:123456789012:instance/i-03333333333333333"},
		{catalog.ResourceTypeEKSCluster, eksARN, eksARN},
		{catalog.ResourceTypeIAMInstanceProfile, profileARN, profileARN},
		{catalog.ResourceTypeS3Bucket, bucketARN, bucketARN},
	}
	for i, want := range wantOrder {
		got := obs.AffectedResources[i]
		if aws.ToString(got.ResourceType) != want.resType ||
			aws.ToString(got.ResourceID) != want.resID ||
			aws.ToString(got.ResourceARN) != want.resARN {
			t.Fatalf("AffectedResources[%d] = (type=%q id=%q arn=%q), want (type=%q id=%q arn=%q)",
				i, aws.ToString(got.ResourceType), aws.ToString(got.ResourceID), aws.ToString(got.ResourceARN),
				want.resType, want.resID, want.resARN)
		}
		if len(got.CorrelationAnchors) == 0 {
			t.Fatalf("AffectedResources[%d] missing correlation anchors", i)
		}
	}
	if aws.ToString(obs.AffectedResources[1].Platform) != "LINUX_AMD64" {
		t.Fatalf("i-0222 Platform = %q, want LINUX_AMD64", aws.ToString(obs.AffectedResources[1].Platform))
	}
	rawObs := mustMarshalJSON(t, obs)
	if strings.Contains(string(rawObs), "SECRET_PROSE_MUST_NOT_LEAK") {
		t.Fatalf("sequence description prose leaked into marshaled observation: %s", string(rawObs))
	}
}

func TestGuardDutyArchivedCountPropagationAndAccessDeniedDegradation(t *testing.T) {
	t.Parallel()

	var statsCalls int
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-arch"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-arch":
			serveJSON(t, `{"status":"ENABLED","findingPublishingFrequency":"FIFTEEN_MINUTES"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-arch/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-arch/findings":
			serveJSON(t, `{"findingIds":["gd-exfil-1","gd-exfil-2","gd-seq-1","gd-port-1"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-arch/findings/get":
			serveJSON(t, `{"findings":[`+
				`{"id":"gd-exfil-1","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-arch/finding/gd-exfil-1","accountId":"123456789012","region":"us-east-1","type":"UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS","title":"Credential exfiltration 1","severity":8.0,"createdAt":"2026-12-09T10:00:00Z","updatedAt":"2026-12-09T10:30:00Z","service":{"archived":false,"count":1}},`+
				`{"id":"gd-exfil-2","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-arch/finding/gd-exfil-2","accountId":"123456789012","region":"us-east-1","type":"UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS","title":"Credential exfiltration 2","severity":8.0,"createdAt":"2026-12-09T10:00:00Z","updatedAt":"2026-12-09T10:30:00Z","service":{"archived":false,"count":1}},`+
				`{"id":"gd-seq-1","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-arch/finding/gd-seq-1","accountId":"123456789012","region":"us-east-1","type":"AttackSequence:EC2/CompromisedInstanceGroup","title":"Compromised instance group","severity":9.0,"createdAt":"2026-12-09T10:00:00Z","updatedAt":"2026-12-09T10:30:00Z","service":{"archived":false,"count":2,"detection":{"sequence":{"uid":"s-1","description":"x","signals":[],"resources":[{"uid":"i-1","resourceType":"EC2_INSTANCE"},{"uid":"arn:aws:iam::123456789012:instance-profile/app","name":"app","resourceType":"IAM_INSTANCE_PROFILE"}]}}}},`+
				`{"id":"gd-port-1","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/det-arch/finding/gd-port-1","accountId":"123456789012","region":"us-east-1","type":"Recon:EC2/Portscan","title":"Port scan","severity":4.0,"createdAt":"2026-12-09T10:00:00Z","updatedAt":"2026-12-09T10:30:00Z","service":{"archived":false,"count":1}}`+
				`]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-arch/findings/statistics":
			statsCalls++
			var body map[string]any
			mustDecodeJSON(t, r, &body)
			if body["groupBy"] != "FINDING_TYPE" {
				t.Errorf("GetFindingsStatistics groupBy = %#v, want FINDING_TYPE", body["groupBy"])
			}
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[`+
				`{"findingType":"UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS","totalFindings":7},`+
				`{"findingType":"Stealth:IAMUser/PasswordPolicyChange","totalFindings":5},`+
				`{"findingType":"AttackSequence:EC2/CompromisedInstanceGroup","totalFindings":3}`+
				`]}}`)(w, r)
		default:
			t.Errorf("unexpected guardduty request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) },
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: GuardDutyFindingsConfig{MaxFindings: 10},
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	if statsCalls != 1 {
		t.Fatalf("GetFindingsStatistics calls = %d, want 1", statsCalls)
	}

	res := appendOutcomeToSDKResult(t, "123456789012", outcome)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	report := conformance.Run(wave1ConformanceRequest(t, []sdk.Result{res}))
	if !report.OK() {
		t.Fatalf("conformance findings = %#v, want passed", report.Findings)
	}

	detFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeGuardDutyDetector)
	if len(detFacts) != 1 {
		t.Fatalf("detector facts = %d, want 1", len(detFacts))
	}
	detAttrs := nestedAttributesFromFact(t, detFacts[0])
	if detAttrs["archived_finding_count"] != float64(15) {
		t.Fatalf("detector archived_finding_count = %#v, want 15", detAttrs["archived_finding_count"])
	}
	byTypeRaw, ok := detAttrs["archived_counts_by_type"].([]any)
	if !ok || len(byTypeRaw) != 3 {
		t.Fatalf("detector archived_counts_by_type = %#v, want sorted 3-element slice", detAttrs["archived_counts_by_type"])
	}
	wantByType := []struct {
		findingType string
		count       float64
	}{
		{"AttackSequence:EC2/CompromisedInstanceGroup", 3},
		{"Stealth:IAMUser/PasswordPolicyChange", 5},
		{"UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS", 7},
	}
	for i, want := range wantByType {
		entry, ok := byTypeRaw[i].(map[string]any)
		if !ok || entry["finding_type"] != want.findingType || entry["count"] != want.count {
			t.Fatalf("archived_counts_by_type[%d] = %#v, want {finding_type:%q count:%v}", i, byTypeRaw[i], want.findingType, want.count)
		}
	}

	gotArchived := map[string]*int64{}
	for _, f := range res.Facts {
		if f.Kind != collector.CloudKindSecurityFinding {
			continue
		}
		decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
			FactKind: f.Kind, SchemaVersion: f.SchemaVersion, Payload: f.Payload,
		})
		if err != nil {
			t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
		}
		gotArchived[decoded.FindingID] = decoded.ArchivedCount
	}
	if len(gotArchived) != 4 {
		t.Fatalf("active security findings = %d, want 4", len(gotArchived))
	}
	for id, archived := range gotArchived {
		if archived != nil {
			t.Fatalf("finding %s ArchivedCount = %d, want nil (detector-wide totals must not stamp onto individual active findings)", id, *archived)
		}
	}

	// Verify AccessDenied on GetFindingsStatistics degrades cleanly while keeping findings & detector.
	deniedCfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-denied-stats"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-denied-stats":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-denied-stats/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-denied-stats/findings":
			serveJSON(t, `{"findingIds":["gd-1"]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-denied-stats/findings/get":
			serveJSON(t, mustFindingsResponse([]string{"gd-1"}))(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-denied-stats/findings/statistics":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	_, deniedRes := collectSingleServiceOutcome(t, "guardduty", "us-east-1", deniedCfg, listGuardDuty)
	if deniedRes.State != sdk.ResultPartial {
		t.Fatalf("deniedRes.State = %q, want partial", deniedRes.State)
	}
	if len(findResourceFactsByType(deniedRes.Facts, awsv1.ResourceTypeGuardDutyDetector)) != 1 {
		t.Fatal("detector fact lost on GetFindingsStatistics denial")
	}
	warnings := findWarningFacts(deniedRes.Facts)
	if len(warnings) != 1 || nestedAttributesFromFact(t, warnings[0])["operation"] != "GetFindingsStatistics" {
		t.Fatalf("unexpected warnings on GetFindingsStatistics denial: %+v", warnings)
	}
}

func TestGuardDutyAttackSequenceAdditionalResourceTypesAndFallbackStats(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	finding := guarddutytypes.Finding{
		Id:        aws.String("seq-finding-002"),
		Type:      aws.String("AttackSequence:ECS/CompromisedCluster"),
		Title:     aws.String("Compromised ECS cluster sequence"),
		Severity:  aws.Float64(8.5),
		CreatedAt: aws.String("2026-12-09T10:00:00Z"),
		UpdatedAt: aws.String("2026-12-09T10:30:00Z"),
		Service: &guarddutytypes.Service{
			Archived: aws.Bool(false),
			Detection: &guarddutytypes.Detection{
				Sequence: &guarddutytypes.Sequence{
					Uid:         aws.String("seq-uid-2"),
					Description: aws.String("internal"),
					Resources: []guarddutytypes.ResourceV2{
						{
							Uid:          aws.String("prod-ecs"),
							Name:         aws.String("prod-ecs"),
							ResourceType: guarddutytypes.FindingResourceTypeEcsCluster,
							Data: &guarddutytypes.ResourceData{
								EcsCluster: &guarddutytypes.EcsCluster{
									Ec2InstanceUids: []string{"i-04444444444444444"},
								},
							},
						},
						{
							Uid:          aws.String("arn:aws:ecs:us-east-1:123456789012:task/prod-ecs/t-1"),
							ResourceType: guarddutytypes.FindingResourceTypeEcsTask,
							Data: &guarddutytypes.ResourceData{
								EcsTask: &guarddutytypes.EcsTask{
									TaskDefinitionArn: aws.String("arn:aws:ecs:us-east-1:123456789012:task-definition/api:4"),
								},
							},
						},
						{
							Uid:          aws.String("ASIAEXAMPLEKEY9999"),
							ResourceType: guarddutytypes.FindingResourceTypeAccessKey,
							Data: &guarddutytypes.ResourceData{
								AccessKey: &guarddutytypes.AccessKey{
									PrincipalId: aws.String("AROAEXAMPLE:sess"),
									UserName:    aws.String("app-role"),
									UserType:    aws.String("AssumedRole"),
								},
							},
						},
						{
							Uid:          aws.String("vpc-01234567"),
							ResourceType: guarddutytypes.FindingResourceTypeEc2Vpc,
						},
						{
							Uid:          aws.String("lt-01234567"),
							ResourceType: guarddutytypes.FindingResourceTypeEc2LaunchTemplate,
						},
						{
							Uid:          aws.String("arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:1:autoScalingGroupName/web-asg"),
							ResourceType: guarddutytypes.FindingResourceTypeAutoscalingAutoScalingGroup,
						},
					},
				},
			},
		},
	}

	obs, ok := mapGuardDutyFinding(finding, "det-seq", "us-east-1", identity)
	if !ok {
		t.Fatal("mapGuardDutyFinding returned ok=false")
	}
	gotTypes := map[string]bool{}
	for _, r := range obs.AffectedResources {
		gotTypes[aws.ToString(r.ResourceType)] = true
	}
	for _, want := range []string{
		catalog.ResourceTypeECSCluster,
		catalog.ResourceTypeECSTask,
		catalog.ResourceTypeEC2Instance,
		catalog.ResourceTypeIAMRole,
		catalog.ResourceTypeEC2VPC,
		catalog.ResourceTypeEC2LaunchTemplate,
		catalog.ResourceTypeAutoScalingGroup,
	} {
		if !gotTypes[want] {
			t.Errorf("missing affected resource type %q in %+v", want, obs.AffectedResources)
		}
	}
}
