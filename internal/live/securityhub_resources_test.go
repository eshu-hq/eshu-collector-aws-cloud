// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	securityhubtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func TestSecurityHubAdditionalActionsResourcesAndFilters(t *testing.T) {
	t.Parallel()

	id := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}

	// Network connection, DNS request, port probe, IAM access key actor, archived/workflow fallback, and gov/cn URLs.
	netFinding := securityhubtypes.AwsSecurityFinding{
		Id:          aws.String("f-net"),
		ProductArn:  aws.String("arn:aws:securityhub:us-gov-west-1::product/aws/health"),
		Types:       []string{"Effects/Network"},
		Title:       aws.String("Outbound connection"),
		RecordState: securityhubtypes.RecordStateArchived,
		Workflow:    &securityhubtypes.Workflow{Status: securityhubtypes.WorkflowStatusResolved},
		Action: &securityhubtypes.Action{
			ActionType: aws.String("NETWORK_CONNECTION"),
			NetworkConnectionAction: &securityhubtypes.NetworkConnectionAction{
				ConnectionDirection: aws.String("OUTBOUND"),
				Protocol:            aws.String("TCP"),
				Blocked:             aws.Bool(true),
				RemotePortDetails:   &securityhubtypes.ActionRemotePortDetails{Port: aws.Int32(8443)},
				RemoteIpDetails: &securityhubtypes.ActionRemoteIpDetails{
					IpAddressV4:  aws.String("198.51.100.77"),
					Organization: &securityhubtypes.IpOrganizationDetails{Asn: aws.Int32(64512)},
					Country:      &securityhubtypes.Country{CountryCode: aws.String("US")},
				},
			},
		},
		Resources: []securityhubtypes.Resource{
			{Type: aws.String("AwsEc2Volume"), Id: aws.String("arn:aws:ec2:us-gov-west-1:123456789012:volume/vol-111")},
			{Type: aws.String("AwsEc2SecurityGroup"), Id: aws.String("arn:aws:ec2:us-gov-west-1:123456789012:security-group/sg-111"), Details: &securityhubtypes.ResourceDetails{AwsEc2SecurityGroup: &securityhubtypes.AwsEc2SecurityGroupDetails{GroupId: aws.String("sg-111"), GroupName: aws.String("web-sg")}}},
			{Type: aws.String("AwsEcsCluster"), Id: aws.String("arn:aws:ecs:us-gov-west-1:123456789012:cluster/app")},
			{Type: aws.String("AwsEcsTask"), Id: aws.String("arn:aws:ecs:us-gov-west-1:123456789012:task/app/t1"), Details: &securityhubtypes.ResourceDetails{AwsEcsTask: &securityhubtypes.AwsEcsTaskDetails{TaskDefinitionArn: aws.String("arn:aws:ecs:us-gov-west-1:123456789012:task-definition/web:1")}}},
			{Type: aws.String("AwsRdsDbCluster"), Id: aws.String("arn:aws:rds:us-gov-west-1:123456789012:cluster:orders-c")},
			{Type: aws.String("AwsKmsKey"), Id: aws.String("arn:aws:kms:us-gov-west-1:123456789012:key/k-123")},
			{Type: aws.String("AwsAccount"), Id: aws.String("AWS::::Account:123456789012")},
			{Type: aws.String("AwsDynamoDbTable"), Id: aws.String("arn:aws:dynamodb:us-gov-west-1:123456789012:table/orders")},
			{Type: aws.String("CustomPartnerResource"), Id: aws.String("custom-res-1")},
			{Type: aws.String("AwsEc2Instance"), Id: aws.String("")},
		},
	}
	netObs, ok := mapSecurityHubFinding(netFinding, "", "us-gov-west-1", VerifiedIdentity{AccountID: "123456789012", Partition: "aws-us-gov"})
	if !ok {
		t.Fatal("mapSecurityHubFinding(netFinding) ok=false")
	}
	if netObs.ProductName != "Health" || netObs.Category != securityfindingv1.CategoryHealth {
		t.Fatalf("product/category = %q/%q, want Health/health", netObs.ProductName, netObs.Category)
	}
	if netObs.RecordState != securityfindingv1.RecordStateArchived || netObs.WorkflowStatus != securityfindingv1.WorkflowStatusResolved {
		t.Fatalf("state/workflow = %q/%q, want ARCHIVED/RESOLVED", netObs.RecordState, netObs.WorkflowStatus)
	}
	if !strings.Contains(netObs.ConsoleURL, "console.amazonaws-us-gov.com") {
		t.Fatalf("gov ConsoleURL = %q", netObs.ConsoleURL)
	}
	if netObs.ActionSummary == nil || *netObs.ActionSummary.RemotePort != 8443 || netObs.ActorSummary == nil || *netObs.ActorSummary.RemoteASN != "64512" {
		t.Fatalf("action/actor = %+v / %+v", netObs.ActionSummary, netObs.ActorSummary)
	}
	gotTypes := map[string]bool{}
	for _, r := range netObs.AffectedResources {
		if r.ResourceType != nil {
			gotTypes[*r.ResourceType] = true
		}
	}
	for _, wt := range []string{
		catalog.ResourceTypeEC2Volume,
		catalog.ResourceTypeEC2SecurityGroup,
		catalog.ResourceTypeECSCluster,
		catalog.ResourceTypeECSTask,
		catalog.ResourceTypeRDSDBCluster,
		catalog.ResourceTypeKMSKey,
		catalog.ResourceTypeAWSAccount,
		catalog.ResourceTypeDynamoDBTable,
		"CustomPartnerResource",
	} {
		if !gotTypes[wt] {
			t.Fatalf("missing affected resource type %q in %+v", wt, netObs.AffectedResources)
		}
	}

	// DNS request + IAM access key fallback actor.
	dnsObs, ok := mapSecurityHubFinding(securityhubtypes.AwsSecurityFinding{
		Id:         aws.String("f-dns"),
		ProductArn: aws.String("arn:aws:securityhub:cn-north-1::product/partner/scanner"),
		Action: &securityhubtypes.Action{
			ActionType:       aws.String("DNS_REQUEST"),
			DnsRequestAction: &securityhubtypes.DnsRequestAction{Domain: aws.String("bad.example"), Protocol: aws.String("UDP"), Blocked: aws.Bool(false)},
		},
		Resources: []securityhubtypes.Resource{{
			Type: aws.String("AwsIamAccessKey"),
			Id:   aws.String("AKIAEXAMPLE"),
			Details: &securityhubtypes.ResourceDetails{
				AwsIamAccessKey: &securityhubtypes.AwsIamAccessKeyDetails{
					AccessKeyId:   aws.String("AKIAEXAMPLE"),
					PrincipalName: aws.String("ci-bot"),
					PrincipalId:   aws.String("AIDAEXAMPLE"),
					PrincipalType: aws.String("IAMUser"),
				},
			},
		}},
	}, "", "cn-north-1", VerifiedIdentity{AccountID: "123456789012", Partition: "aws-cn"})
	if !ok || dnsObs.ProductName != "scanner" || !strings.Contains(dnsObs.ConsoleURL, "console.amazonaws.cn") {
		t.Fatalf("dnsObs = %+v", dnsObs)
	}
	if dnsObs.ActorSummary == nil || dnsObs.ActorSummary.PrincipalARN == nil || *dnsObs.ActorSummary.PrincipalARN != "arn:aws-cn:iam::123456789012:user/ci-bot" {
		t.Fatalf("dnsObs.ActorSummary = %+v", dnsObs.ActorSummary)
	}

	// Combined AWS API call remote IP + AwsIamAccessKey must merge both into ActorSummary.
	apiActorObs, ok := mapSecurityHubFinding(securityhubtypes.AwsSecurityFinding{
		Id:          aws.String("f-api-actor"),
		ProductName: aws.String("GuardDuty"),
		Types:       []string{"TTPs/UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS"},
		Action: &securityhubtypes.Action{
			ActionType: aws.String("AWS_API_CALL"),
			AwsApiCallAction: &securityhubtypes.AwsApiCallAction{
				ServiceName: aws.String("sts"),
				Api:         aws.String("GetCallerIdentity"),
				CallerType:  aws.String("Remote IP"),
				RemoteIpDetails: &securityhubtypes.ActionRemoteIpDetails{
					IpAddressV4:  aws.String("198.51.100.42"),
					Organization: &securityhubtypes.IpOrganizationDetails{Asn: aws.Int32(64512)},
					Country:      &securityhubtypes.Country{CountryName: aws.String("US")},
				},
			},
		},
		Resources: []securityhubtypes.Resource{{
			Type: aws.String("AwsIamAccessKey"),
			Id:   aws.String("ASIAEXAMPLE"),
			Details: &securityhubtypes.ResourceDetails{
				AwsIamAccessKey: &securityhubtypes.AwsIamAccessKeyDetails{
					AccessKeyId:   aws.String("ASIAEXAMPLE"),
					PrincipalName: aws.String("app-role"),
					PrincipalType: aws.String("AssumedRole"),
				},
			},
		}},
	}, "GuardDuty", "us-east-1", VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if !ok || apiActorObs.ActorSummary == nil {
		t.Fatalf("apiActorObs = %+v", apiActorObs)
	}
	if apiActorObs.ActorSummary.RemoteIP == nil || *apiActorObs.ActorSummary.RemoteIP != "198.51.100.42" ||
		apiActorObs.ActorSummary.AccessKeyID == nil || *apiActorObs.ActorSummary.AccessKeyID != "ASIAEXAMPLE" ||
		apiActorObs.ActorSummary.PrincipalARN == nil || *apiActorObs.ActorSummary.PrincipalARN != "arn:aws:iam::123456789012:role/app-role" ||
		apiActorObs.ActorSummary.PrincipalType == nil || *apiActorObs.ActorSummary.PrincipalType != "AssumedRole" {
		t.Fatalf("merged ActorSummary = %+v", apiActorObs.ActorSummary)
	}

	// Port probe action.
	probeObs, ok := mapSecurityHubFinding(securityhubtypes.AwsSecurityFinding{
		Id: aws.String("f-probe"),
		Action: &securityhubtypes.Action{
			ActionType: aws.String("PORT_PROBE"),
			PortProbeAction: &securityhubtypes.PortProbeAction{
				Blocked:          aws.Bool(true),
				PortProbeDetails: []securityhubtypes.PortProbeDetail{{RemoteIpDetails: &securityhubtypes.ActionRemoteIpDetails{IpAddressV4: aws.String("198.51.100.44")}}},
			},
		},
	}, "Inspector", "us-east-1", id)
	if !ok || probeObs.Category != securityfindingv1.CategoryVulnerability || probeObs.ActorSummary == nil || *probeObs.ActorSummary.RemoteIP != "198.51.100.44" {
		t.Fatalf("probeObs = %+v", probeObs)
	}

	// Verify local min_severity filter drops lower-severity rows even when server returns them.
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/accounts":
			serveJSON(t, `{"HubArn":"arn:aws:securityhub:us-east-1:123456789012:hub/default"}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/standards/get":
			serveJSON(t, `{"StandardsSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodGet && r.URL.Path == "/productSubscriptions":
			serveJSON(t, `{"ProductSubscriptions":[]}`)(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/findings":
			serveJSON(t, `{"Findings":[{"Id":"low-1","ProductName":"Config","Types":["Check"],"Title":"Low","Severity":{"Label":"LOW","Normalized":20}},{"Id":"high-1","ProductName":"Config","Types":["Check"],"Title":"High","Severity":{"Label":"HIGH","Normalized":70}}]}`)(w, r)
		}
	}))
	rows, err := listSecurityHubWithConfig(context.Background(), cfg, id, SecurityHubFindingsConfig{
		MaxFindings:           10,
		MaxFindingsPerProduct: 10,
		MinSeverity:           "HIGH",
		Products:              []string{"Config"},
	}, cfgTimeFixed())
	if err != nil || len(rows) != 1 || len(rows[0].SecurityFindings) != 1 || rows[0].SecurityFindings[0].FindingID != "high-1" {
		t.Fatalf("local min_severity filter rows=%+v err=%v", rows, err)
	}
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"} {
		if len(securityHubMinSeverityFilterLabels(sev)) == 0 {
			t.Fatalf("empty filter labels for %s", sev)
		}
	}
}
