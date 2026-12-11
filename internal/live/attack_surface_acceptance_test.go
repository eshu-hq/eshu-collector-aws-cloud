// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	autoscalingtypes "github.com/aws/aws-sdk-go-v2/service/autoscaling/types"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	opensearchtypes "github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// TestAttackSurfaceAcceptanceSupportedServices pins the 30-service sorted
// inventory and verifies ParseConfig + the live loader registry accept all
// attack-surface and security-finding services.
func TestAttackSurfaceAcceptanceSupportedServices(t *testing.T) {
	t.Parallel()

	wantNew := []string{
		"autoscaling",
		"cloudtrail",
		"guardduty",
		"inspector2",
		"opensearch",
		"securityhub",
		"ssm_host_inventory",
		"trustedadvisor",
		"vpc",
		"wafv2",
	}
	if len(SupportedServices) != 30 {
		t.Fatalf("len(SupportedServices) = %d, want 30 (%v)", len(SupportedServices), SupportedServices)
	}
	if !slices.IsSorted(SupportedServices) {
		t.Fatalf("SupportedServices is not sorted: %v", SupportedServices)
	}
	for _, svc := range wantNew {
		if !Supported(svc) {
			t.Errorf("Supported(%q) = false, want true", svc)
		}
		if _, ok := loaders[svc]; !ok {
			t.Errorf("loaders[%q] missing", svc)
		}
	}
	cfg := hostConfig()
	allowed := make([]any, 0, len(SupportedServices))
	for _, svc := range SupportedServices {
		allowed = append(allowed, svc)
	}
	cfg["allowed_services"] = allowed
	// ssm_host_inventory has no defaults: selecting it requires its explicit
	// targets-and-limits block.
	cfg["ssm_host_inventory"] = ssmHostInventoryBlock()
	parsed, err := ParseConfig(cfg)
	if err != nil {
		t.Fatalf("ParseConfig(30 services) error = %v", err)
	}
	if len(parsed.Services) != 30 {
		t.Fatalf("len(parsed.Services) = %d, want 30", len(parsed.Services))
	}
}

func TestAttackSurfaceAcceptanceCrossAccountAccessDeniedWarnings(t *testing.T) {
	t.Parallel()

	const accountID = "123456789012"
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSONError(t, w, http.StatusForbidden, "AccessDeniedException")
		case strings.HasSuffix(r.Header.Get("X-Amz-Target"), "DescribeTrails"):
			serveJSON(t, `{"trailList":[{"Name":"org","TrailARN":"arn:aws:cloudtrail:us-east-1:123456789012:trail/org","HomeRegion":"us-east-1","S3BucketName":"org-audit"}]}`)(w, r)
		case strings.HasSuffix(r.Header.Get("X-Amz-Target"), "GetTrailStatus"):
			serveJSON(t, `{"IsLogging":true}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/2021-01-01/domain":
			serveJSON(t, `{"DomainNames":[]}`)(w, r)
		default:
			if err := r.ParseForm(); err == nil {
				switch r.Form.Get("Action") {
				case "DescribeAutoScalingGroups":
					serveQueryError(t, w, http.StatusForbidden, "AccessDenied")
					return
				case "DescribeVpcEndpoints":
					serveEC2QueryError(t, w, http.StatusForbidden, "UnauthorizedOperation")
					return
				case "DescribeVpcPeeringConnections", "DescribeTransitGateways",
					"DescribeTransitGatewayAttachments", "DescribeRouteTables", "DescribeFlowLogs":
					writeTestXML(t, w, `<`+r.Form.Get("Action")+`Response><requestId>ok</requestId></`+r.Form.Get("Action")+`Response>`)
					return
				}
			}
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return cfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: accountID, Partition: "aws"}, nil
		},
		Loaders: loaders,
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID: accountID,
		Regions:   []string{"us-east-1"},
		Services:  []string{"autoscaling", "cloudtrail", "guardduty", "opensearch", "vpc"},
		Limits:    collector.DefaultResourceUse(),
	})
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	res := appendOutcomeToSDKResult(t, accountID, outcome)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeCloudTrailTrail)) != 1 {
		t.Fatal("expected surviving cloudtrail trail fact")
	}

	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 3 {
		t.Fatalf("got %d access-denied warnings (autoscaling, guardduty, vpc), want 3", len(warnings))
	}
	gotBySvc := map[string]sdk.Fact{}
	for _, wFact := range warnings {
		gotBySvc[payloadString(wFact.Payload, "service_kind")] = wFact
	}
	for _, want := range []struct {
		service, kind, class, op, code string
	}{
		{"autoscaling", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassAccessDenied, "Load", "AccessDenied"},
		{"guardduty", awsv1.WarningKindLoaderFailed, awsv1.ErrorClassAccessDenied, "Load", "AccessDeniedException"},
		{"vpc", awsv1.WarningKindPermissionDenied, awsv1.ErrorClassAccessDenied, "DescribeVpcEndpoints", "UnauthorizedOperation"},
	} {
		wFact, ok := gotBySvc[want.service]
		if !ok {
			t.Fatalf("missing warning for service %q", want.service)
		}
		if wFact.Payload["warning_kind"] != want.kind || wFact.Payload["error_class"] != want.class {
			t.Fatalf("%s warning taxonomy = %+v", want.service, wFact.Payload)
		}
		nested := nestedAttributesFromFact(t, wFact)
		if nested["operation"] != want.op || nested["error_code"] != want.code {
			t.Fatalf("%s nested attributes = %+v", want.service, nested)
		}
	}
}

func TestHomeAutoScalingGroup(t *testing.T) {
	t.Parallel()
	row := autoScalingGroupRecord(autoscalingtypes.AutoScalingGroup{
		AutoScalingGroupName: aws.String("asg-home"),
		AutoScalingGroupARN:  aws.String("arn:aws:autoscaling:us-east-1:123456789012:autoScalingGroup:1:autoScalingGroupName/asg-home"),
	}, "us-east-1")
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeAutoScalingGroup || !row.TypedOnly {
		t.Fatalf("row = %+v", row)
	}
}

func TestHomeWAFv2WebACL(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, "ListWebACLs"):
			serveJSON(t, `{"WebACLs":[{"ARN":"arn:aws:wafv2:us-west-2:123456789012:regional/webacl/home/1","Id":"1","Name":"home"}]}`)(w, r)
		case strings.HasSuffix(target, "GetWebACL"):
			serveJSON(t, `{"WebACL":{"ARN":"arn:aws:wafv2:us-west-2:123456789012:regional/webacl/home/1","Id":"1","Name":"home","DefaultAction":{"Allow":{}},"VisibilityConfig":{"SampledRequestsEnabled":false,"CloudWatchMetricsEnabled":false,"MetricName":"h"}}}`)(w, r)
		case strings.HasSuffix(target, "GetLoggingConfiguration"):
			serveJSONError(t, w, http.StatusBadRequest, "WAFNonexistentItemException")
		default:
			serveJSON(t, `{"ResourceArns":[]}`)(w, r)
		}
	}))
	cfg.Region = "us-west-2"
	rows, err := listWAFv2(context.Background(), cfg)
	if err != nil || len(rows) != 1 || rows[0].Resource == nil || rows[0].Resource.ResourceType != awsv1.ResourceTypeWAFv2WebACL || !rows[0].TypedOnly {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}

func TestHomeOpenSearchDomain(t *testing.T) {
	t.Parallel()
	row := openSearchDomainRecord(opensearchtypes.DomainStatus{
		DomainName: aws.String("home-os"),
		ARN:        aws.String("arn:aws:es:us-east-1:123456789012:domain/home-os"),
	}, "us-east-1")
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeOpenSearchDomain || !row.TypedOnly {
		t.Fatalf("row = %+v", row)
	}
}

func TestHomeVPCEndpoint(t *testing.T) {
	t.Parallel()
	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	row := vpcEndpointRecord(ec2types.VpcEndpoint{VpcEndpointId: aws.String("vpce-1"), VpcId: aws.String("vpc-1")}, "us-east-1", id)
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeVPCEndpoint || !row.TypedOnly {
		t.Fatalf("row = %+v", row)
	}
}

func TestHomeVPCPeeringConnection(t *testing.T) {
	t.Parallel()
	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	row := vpcPeeringConnectionRecord(ec2types.VpcPeeringConnection{VpcPeeringConnectionId: aws.String("pcx-1")}, "us-east-1", id)
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeVPCPeeringConnection || !row.TypedOnly {
		t.Fatalf("row = %+v", row)
	}
}

func TestHomeTransitGateway(t *testing.T) {
	t.Parallel()
	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	row := transitGatewayRecord(ec2types.TransitGateway{TransitGatewayId: aws.String("tgw-1")}, "us-east-1", id)
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeEC2TransitGateway || !row.TypedOnly {
		t.Fatalf("row = %+v", row)
	}
}

func TestHomeTransitGatewayAttachment(t *testing.T) {
	t.Parallel()
	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	row := transitGatewayAttachmentRecord(ec2types.TransitGatewayAttachment{TransitGatewayAttachmentId: aws.String("tgw-attach-1")}, "us-east-1", id)
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeEC2TransitGatewayAttachment || !row.TypedOnly {
		t.Fatalf("row = %+v", row)
	}
}

func TestHomeVPCRouteTable(t *testing.T) {
	t.Parallel()
	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	row, trunc := vpcRouteTableRecord(ec2types.RouteTable{RouteTableId: aws.String("rtb-1")}, "us-east-1", id)
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeVPCRouteTable || !row.TypedOnly || trunc != nil {
		t.Fatalf("row = %+v, trunc = %+v", row, trunc)
	}
}

func TestHomeVPCFlowLog(t *testing.T) {
	t.Parallel()
	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	row := vpcFlowLogRecord(ec2types.FlowLog{FlowLogId: aws.String("fl-1")}, "us-east-1", id)
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeVPCFlowLog || !row.TypedOnly {
		t.Fatalf("row = %+v", row)
	}
}

func TestHomeCloudTrailTrail(t *testing.T) {
	t.Parallel()
	row := cloudTrailRecord(cloudtrailtypes.Trail{Name: aws.String("t1"), TrailARN: aws.String("arn:aws:cloudtrail:us-east-1:123456789012:trail/t1")}, nil, "us-east-1", "aws")
	if row.Resource == nil || row.Resource.ResourceType != awsv1.ResourceTypeCloudTrailTrail || !row.TypedOnly {
		t.Fatalf("row = %+v", row)
	}
}

func TestHomeGuardDutyDetector(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/detector":
			serveJSON(t, `{"detectorIds":["det-home"]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-home":
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/detector/det-home/publishingDestination":
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-home/findings":
			serveJSON(t, `{"findingIds":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/detector/det-home/findings/statistics":
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	rows, err := listGuardDuty(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil || len(rows) != 1 || rows[0].Resource == nil || rows[0].Resource.ResourceType != awsv1.ResourceTypeGuardDutyDetector || !rows[0].TypedOnly {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}

func TestHomeSecurityHubHub(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			serveJSON(t, `{"Findings":[]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	rows, err := listSecurityHub(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil || len(rows) != 1 || rows[0].Resource == nil || rows[0].Resource.ResourceType != "aws_securityhub_hub" || !rows[0].TypedOnly {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}

func TestHomeInspector2Account(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/status/batch/get":
			serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED","errorCode":"ALREADY_ENABLED","errorMessage":""},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/aggregation/list":
			serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[{"accountAggregation":{"accountId":"123456789012","severityCounts":{"all":10,"critical":1,"high":2,"medium":3}}}]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/coverage/list":
			serveJSON(t, `{"coveredResources":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings/list":
			serveJSON(t, `{"findings":[]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	rows, err := listInspector2(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil || len(rows) != 1 || rows[0].Resource == nil || rows[0].Resource.ResourceType != catalog.ResourceTypeInspector2Account || !rows[0].TypedOnly {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}

func TestHomeTrustedAdvisorRecommendation(t *testing.T) {
	t.Parallel()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/recommendations":
			serveJSON(t, `{"recommendationSummaries":[{"id":"rec-home","arn":"arn:aws:trustedadvisor::123456789012:recommendation/rec-home","name":"Home Check","source":"ta_check","status":"warning","type":"standard","pillars":["security"],"awsServices":["s3"],"resourcesAggregates":{"errorCount":0,"warningCount":1,"okCount":0}}]}`)(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/resources"):
			serveJSON(t, `{"recommendationResourceSummaries":[{"id":"res-home","arn":"arn:aws:trustedadvisor::123456789012:recommendation-resource/rec-home/res-home","recommendationArn":"arn:aws:trustedadvisor::123456789012:recommendation/rec-home","awsResourceId":"home-bucket","regionCode":"us-east-1","status":"warning","exclusionStatus":"included","metadata":{"region":"us-east-1"}}]}`)(w, r)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	rows, err := listTrustedAdvisor(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil || len(rows) != 1 || len(rows[0].TrustedAdvisorChecks) != 1 || len(rows[0].TrustedAdvisorResources) != 1 || !rows[0].TypedOnly {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
}
