// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/relguard"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func TestVPCAttackSurfaceAllSixResourcesAndRelationships(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		switch r.Form.Get("Action") {
		case "DescribeVpcEndpoints":
			writeTestXML(t, w, `<DescribeVpcEndpointsResponse><requestId>r1</requestId><vpcEndpointSet><item>
<vpcEndpointId>vpce-001</vpcEndpointId><vpcId>vpc-111</vpcId><serviceName>com.amazonaws.us-east-1.s3</serviceName>
<vpcEndpointType>Gateway</vpcEndpointType><state>available</state><privateDnsEnabled>false</privateDnsEnabled>
<routeTableIdSet><item>rtb-001</item></routeTableIdSet><subnetIdSet><item>subnet-001</item></subnetIdSet>
<groupSet><item><groupId>sg-001</groupId></item></groupSet>
<policyDocument>{"Statement":[{"Effect":"Allow"}]}</policyDocument>
</item></vpcEndpointSet></DescribeVpcEndpointsResponse>`)
		case "DescribeVpcPeeringConnections":
			writeTestXML(t, w, `<DescribeVpcPeeringConnectionsResponse><requestId>r2</requestId><vpcPeeringConnectionSet><item>
<vpcPeeringConnectionId>pcx-001</vpcPeeringConnectionId><status><code>active</code></status>
<requesterVpcInfo><vpcId>vpc-111</vpcId><ownerId>123456789012</ownerId><cidrBlock>10.0.0.0/16</cidrBlock><region>us-east-1</region></requesterVpcInfo>
<accepterVpcInfo><vpcId>vpc-222</vpcId><ownerId>999988887777</ownerId><cidrBlock>10.1.0.0/16</cidrBlock><region>us-east-1</region></accepterVpcInfo>
</item></vpcPeeringConnectionSet></DescribeVpcPeeringConnectionsResponse>`)
		case "DescribeTransitGateways":
			writeTestXML(t, w, `<DescribeTransitGatewaysResponse><requestId>r3</requestId><transitGatewaySet><item>
<transitGatewayId>tgw-001</transitGatewayId><transitGatewayArn>arn:aws:ec2:us-east-1:123456789012:transit-gateway/tgw-001</transitGatewayArn>
<ownerId>123456789012</ownerId><state>available</state><description>core-tgw</description>
</item></transitGatewaySet></DescribeTransitGatewaysResponse>`)
		case "DescribeTransitGatewayAttachments":
			writeTestXML(t, w, `<DescribeTransitGatewayAttachmentsResponse><requestId>r4</requestId><transitGatewayAttachments><item>
<transitGatewayAttachmentId>tgw-attach-001</transitGatewayAttachmentId><transitGatewayId>tgw-001</transitGatewayId>
<resourceType>vpc</resourceType><resourceId>vpc-111</resourceId><state>available</state>
<resourceOwnerId>123456789012</resourceOwnerId><transitGatewayOwnerId>123456789012</transitGatewayOwnerId>
</item></transitGatewayAttachments></DescribeTransitGatewayAttachmentsResponse>`)
		case "DescribeRouteTables":
			writeTestXML(t, w, `<DescribeRouteTablesResponse><requestId>r5</requestId><routeTableSet><item>
<routeTableId>rtb-001</routeTableId><vpcId>vpc-111</vpcId><ownerId>123456789012</ownerId>
<associationSet><item><subnetId>subnet-001</subnetId><main>true</main></item></associationSet>
<routeSet>
<item><destinationCidrBlock>10.0.0.0/16</destinationCidrBlock><gatewayId>local</gatewayId><state>active</state></item>
<item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-001</gatewayId><state>active</state></item>
<item><destinationCidrBlock>10.1.0.0/16</destinationCidrBlock><vpcPeeringConnectionId>pcx-001</vpcPeeringConnectionId><state>active</state></item>
</routeSet>
</item></routeTableSet></DescribeRouteTablesResponse>`)
		case "DescribeFlowLogs":
			writeTestXML(t, w, `<DescribeFlowLogsResponse><requestId>r6</requestId><flowLogSet><item>
<flowLogId>fl-001</flowLogId><resourceId>vpc-111</resourceId><trafficType>ALL</trafficType>
<logDestinationType>cloud-watch-logs</logDestinationType><logDestination>arn:aws:logs:us-east-1:123456789012:log-group:vpc-flow</logDestination>
<logGroupName>vpc-flow</logGroupName><flowLogStatus>ACTIVE</flowLogStatus>
</item></flowLogSet></DescribeFlowLogsResponse>`)
		default:
			t.Errorf("unexpected VPC EC2 action %q", r.Form.Get("Action"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "vpc", "us-east-1", cfg, listVPC)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	raw := mustMarshalJSON(t, res.Facts)
	if strings.Contains(string(raw), "PolicyDocument") || strings.Contains(string(raw), "policy_document") {
		t.Fatalf("raw endpoint policy leaked: %s", string(raw))
	}

	wantTypes := []string{
		awsv1.ResourceTypeVPCEndpoint,
		awsv1.ResourceTypeVPCPeeringConnection,
		awsv1.ResourceTypeEC2TransitGateway,
		awsv1.ResourceTypeEC2TransitGatewayAttachment,
		awsv1.ResourceTypeVPCRouteTable,
		awsv1.ResourceTypeVPCFlowLog,
	}
	for _, rt := range wantTypes {
		if got := len(findResourceFactsByType(res.Facts, rt)); got != 1 {
			t.Errorf("resource type %q count = %d, want 1", rt, got)
		}
	}

	flowFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeVPCFlowLog)
	decodedFL, err := awsv1.DecodeResourceVPCFlowLogAttributes(decodeFactResource(t, flowFacts[0]))
	if err != nil {
		t.Fatalf("DecodeResourceVPCFlowLogAttributes = %v", err)
	}
	if decodedFL.ResourceID != "vpc-111" || decodedFL.TrafficType != "ALL" || decodedFL.LogDestinationType != "cloud-watch-logs" || decodedFL.FlowLogStatus != "ACTIVE" {
		t.Fatalf("flow log decoded = %+v", decodedFL)
	}

	epFact := findResourceFactsByType(res.Facts, awsv1.ResourceTypeVPCEndpoint)[0]
	epRes := decodeFactResource(t, epFact)
	epNested := nestedAttributesFromFact(t, epFact)
	if aws.ToString(epRes.State) != "available" || epNested["vpc_id"] != "vpc-111" || epNested["service_name"] != "com.amazonaws.us-east-1.s3" || epNested["vpc_endpoint_type"] != "Gateway" {
		t.Fatalf("vpc endpoint state=%q nested=%+v", aws.ToString(epRes.State), epNested)
	}

	pcxFact := findResourceFactsByType(res.Facts, awsv1.ResourceTypeVPCPeeringConnection)[0]
	pcxRes := decodeFactResource(t, pcxFact)
	pcxNested := nestedAttributesFromFact(t, pcxFact)
	if aws.ToString(pcxRes.State) != "active" || pcxNested["requester_vpc_id"] != "vpc-111" || pcxNested["accepter_vpc_id"] != "vpc-222" || pcxNested["requester_owner_id"] != "123456789012" || pcxNested["accepter_owner_id"] != "999988887777" {
		t.Fatalf("vpc peering state=%q nested=%+v", aws.ToString(pcxRes.State), pcxNested)
	}

	tgwFact := findResourceFactsByType(res.Facts, awsv1.ResourceTypeEC2TransitGateway)[0]
	tgwRes := decodeFactResource(t, tgwFact)
	tgwNested := nestedAttributesFromFact(t, tgwFact)
	if aws.ToString(tgwRes.State) != "available" || tgwNested["owner_id"] != "123456789012" || tgwNested["description"] != "core-tgw" {
		t.Fatalf("transit gateway state=%q nested=%+v", aws.ToString(tgwRes.State), tgwNested)
	}

	attFact := findResourceFactsByType(res.Facts, awsv1.ResourceTypeEC2TransitGatewayAttachment)[0]
	attRes := decodeFactResource(t, attFact)
	attNested := nestedAttributesFromFact(t, attFact)
	if aws.ToString(attRes.State) != "available" || attNested["transit_gateway_id"] != "tgw-001" || attNested["resource_type"] != "vpc" || attNested["resource_id"] != "vpc-111" {
		t.Fatalf("transit gateway attachment state=%q nested=%+v", aws.ToString(attRes.State), attNested)
	}

	rtFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeVPCRouteTable)
	rtNested := nestedAttributesFromFact(t, rtFacts[0])
	if rtNested["vpc_id"] != "vpc-111" || rtNested["owner_id"] != "123456789012" || rtNested["has_default_route"] != true || rtNested["has_igw_route"] != true || rtNested["has_peering_route"] != true || rtNested["is_main"] != true {
		t.Fatalf("route table nested = %+v", rtNested)
	}

	epRels := findRelationshipFactsByType(res.Facts, catalog.RelationshipVPCEndpointInVPC)
	if len(epRels) != 1 {
		t.Errorf("vpc_endpoint_in_vpc count = %d, want 1", len(epRels))
	}
	pcxRels := findRelationshipFactsByType(res.Facts, catalog.RelationshipVPCPeeringConnectsVPC)
	if len(pcxRels) != 2 {
		t.Errorf("vpc_peering_connects_vpc count = %d, want 2", len(pcxRels))
	}
	tgwVPCRels := findRelationshipFactsByType(res.Facts, catalog.RelationshipTransitGatewayAttachmentToVPC)
	if len(tgwVPCRels) != 1 {
		t.Errorf("transit_gateway_attachment_to_vpc count = %d, want 1", len(tgwVPCRels))
	}
	tgwRels := findRelationshipFactsByType(res.Facts, catalog.RelationshipTransitGatewayAttachmentToTransitGateway)
	if len(tgwRels) != 1 {
		t.Errorf("transit_gateway_attachment_to_transit_gateway count = %d, want 1", len(tgwRels))
	}

	var relObs []collector.RelationshipObservation
	for _, fact := range append(append(append(epRels, pcxRels...), tgwVPCRels...), tgwRels...) {
		rel := decodeFactRelationship(t, fact)
		relObs = append(relObs, collector.RelationshipObservation{
			RelationshipType: rel.RelationshipType,
			TargetType:       aws.ToString(rel.TargetType),
			TargetResourceID: rel.TargetResourceID,
			TargetARN:        aws.ToString(rel.TargetARN),
		})
	}
	relguard.AssertObservations(t, relObs...)
}

func TestVPCPartialDenialsDegradeCleanlyPerOperation(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		switch r.Form.Get("Action") {
		case "DescribeVpcEndpoints":
			writeTestXML(t, w, `<DescribeVpcEndpointsResponse><requestId>r1</requestId><vpcEndpointSet><item><vpcEndpointId>vpce-ok</vpcEndpointId><vpcId>vpc-1</vpcId></item></vpcEndpointSet></DescribeVpcEndpointsResponse>`)
		case "DescribeTransitGateways", "DescribeTransitGatewayAttachments":
			serveEC2QueryError(t, w, http.StatusForbidden, "UnauthorizedOperation")
		default:
			action := r.Form.Get("Action")
			writeTestXML(t, w, `<`+action+`Response><requestId>ok</requestId></`+action+`Response>`)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "vpc", "us-east-1", cfg, listVPC)
	if len(findResourceFactsByType(res.Facts, awsv1.ResourceTypeVPCEndpoint)) != 1 {
		t.Fatal("expected readable VPC endpoints to survive partial TGW denials")
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 2 {
		t.Fatalf("got %d partial VPC denial warnings, want 2", len(warnings))
	}
}

func TestVPCRouteTargetsAndAllOptionalDenials(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		switch r.Form.Get("Action") {
		case "DescribeRouteTables":
			writeTestXML(t, w, `<DescribeRouteTablesResponse><requestId>r5</requestId><routeTableSet><item>
<routeTableId>rtb-all</routeTableId><vpcId>vpc-1</vpcId>
<routeSet>
<item><destinationCidrBlock>::/0</destinationCidrBlock><egressOnlyInternetGatewayId>eigw-1</egressOnlyInternetGatewayId><state>active</state></item>
<item><destinationCidrBlock>10.2.0.0/16</destinationCidrBlock><natGatewayId>nat-1</natGatewayId><state>active</state></item>
<item><destinationCidrBlock>10.3.0.0/16</destinationCidrBlock><transitGatewayId>tgw-1</transitGatewayId><state>active</state></item>
<item><destinationCidrBlock>10.4.0.0/16</destinationCidrBlock><networkInterfaceId>eni-1</networkInterfaceId><state>active</state></item>
<item><destinationCidrBlock>10.5.0.0/16</destinationCidrBlock><gatewayId>vgw-1</gatewayId><state>active</state></item>
<item><destinationCidrBlock>10.6.0.0/16</destinationCidrBlock><state>blackhole</state></item>
</routeSet>
</item></routeTableSet></DescribeRouteTablesResponse>`)
		case "DescribeVpcEndpoints", "DescribeVpcPeeringConnections", "DescribeTransitGateways",
			"DescribeTransitGatewayAttachments", "DescribeFlowLogs":
			serveEC2QueryError(t, w, http.StatusForbidden, "AccessDenied")
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "vpc", "us-east-1", cfg, listVPC)
	rtFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeVPCRouteTable)
	if len(rtFacts) != 1 {
		t.Fatalf("got %d route table facts, want 1", len(rtFacts))
	}
	rtNested := nestedAttributesFromFact(t, rtFacts[0])
	if rtNested["has_default_route"] != true || rtNested["has_nat_route"] != true || rtNested["has_tgw_route"] != true {
		t.Fatalf("route flags = %+v", rtNested)
	}
	if warnings := findWarningFacts(res.Facts); len(warnings) != 5 {
		t.Fatalf("got %d optional VPC denial warnings, want 5", len(warnings))
	}
}

func TestVPCPaginationCapEmitsWarning(t *testing.T) {
	t.Parallel()

	epCalls := 0
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		action := r.Form.Get("Action")
		switch action {
		case "DescribeVpcEndpoints":
			epCalls++
			if epCalls == 1 {
				writeTestXML(t, w, `<DescribeVpcEndpointsResponse><requestId>loop</requestId><nextToken>loop</nextToken><vpcEndpointSet><item><vpcEndpointId>vpce-cap</vpcEndpointId><vpcId>vpc-1</vpcId></item></vpcEndpointSet></DescribeVpcEndpointsResponse>`)
				return
			}
			writeTestXML(t, w, `<DescribeVpcEndpointsResponse><requestId>loop</requestId><nextToken>loop</nextToken><vpcEndpointSet></vpcEndpointSet></DescribeVpcEndpointsResponse>`)
		default:
			writeTestXML(t, w, `<`+action+`Response><requestId>ok</requestId></`+action+`Response>`)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "vpc", "us-east-1", cfg, listVPC)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if res.State != sdk.ResultPartial {
		t.Fatalf("res.State = %q, want %q", res.State, sdk.ResultPartial)
	}
	if epCalls != maxLivePaginationPages {
		t.Fatalf("DescribeVpcEndpoints calls = %d, want %d", epCalls, maxLivePaginationPages)
	}
	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 {
		t.Fatalf("got %d warnings, want 1", len(warnings))
	}
	if warnings[0].Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || warnings[0].Payload["error_class"] != awsv1.ErrorClassLoaderError {
		t.Fatalf("warning taxonomy = %+v", warnings[0].Payload)
	}
	nested := nestedAttributesFromFact(t, warnings[0])
	if nested["operation"] != "DescribeVpcEndpoints" || nested["effect"] != "pagination-cap-truncated" {
		t.Fatalf("nested warning = %+v", nested)
	}
}

func TestVPCValidationAndFatalErrors(t *testing.T) {
	t.Parallel()

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveEC2QueryError(t, w, http.StatusInternalServerError, "InternalError")
	}))
	if _, err := listVPC(context.Background(), cfg, VerifiedIdentity{AccountID: "bad", Partition: "aws"}); err == nil {
		t.Fatal("expected invalid account identity error")
	}
	if _, err := listVPC(context.Background(), cfg, VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}); err == nil {
		t.Fatal("expected fatal non-denial VPC error to propagate")
	}
}

func TestVPCRouteTableRoutesTruncatedUnderPayloadBudget(t *testing.T) {
	t.Parallel()

	const totalRoutes = 1000
	var routeItems strings.Builder
	for i := range totalRoutes - 1 {
		fmt.Fprintf(&routeItems, `<item><destinationCidrBlock>10.%d.%d.0/24</destinationCidrBlock><transitGatewayId>tgw-0123456789abcdef0</transitGatewayId><state>active</state></item>`, i/256, i%256)
	}
	routeItems.WriteString(`<item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-0123456789abcdef0</gatewayId><state>active</state></item>`)

	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
			return
		}
		action := r.Form.Get("Action")
		switch action {
		case "DescribeRouteTables":
			writeTestXML(t, w, `<DescribeRouteTablesResponse><requestId>r-large</requestId><routeTableSet><item>`+
				`<routeTableId>rtb-large</routeTableId><vpcId>vpc-large</vpcId><ownerId>123456789012</ownerId>`+
				`<routeSet>`+routeItems.String()+`</routeSet>`+
				`</item></routeTableSet></DescribeRouteTablesResponse>`)
		default:
			writeTestXML(t, w, `<`+action+`Response><requestId>ok</requestId></`+action+`Response>`)
		}
	}))

	_, res := collectSingleServiceOutcome(t, "vpc", "us-east-1", cfg, listVPC)
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(res); err != nil {
		t.Fatalf("ValidateResult = %v", err)
	}
	if res.State != sdk.ResultPartial {
		t.Fatalf("res.State = %q, want %q (statuses=%+v)", res.State, sdk.ResultPartial, res.Statuses)
	}

	rtFacts := findResourceFactsByType(res.Facts, awsv1.ResourceTypeVPCRouteTable)
	if len(rtFacts) != 1 {
		t.Fatalf("got %d route table facts, want 1", len(rtFacts))
	}
	payloadBytes := len(mustMarshalJSON(t, rtFacts[0].Payload))
	if payloadBytes >= collector.DefaultResourceUse().MaxPayloadBytes {
		t.Fatalf("route table payload size = %d bytes, want < %d", payloadBytes, collector.DefaultResourceUse().MaxPayloadBytes)
	}

	rtNested := nestedAttributesFromFact(t, rtFacts[0])
	routes, ok := rtNested["routes"].([]any)
	if !ok {
		t.Fatalf("routes attribute missing or wrong type: %T", rtNested["routes"])
	}
	if len(routes) != maxVPCRouteTableRoutes {
		t.Fatalf("len(routes) = %d, want %d", len(routes), maxVPCRouteTableRoutes)
	}
	if rtNested["route_count"] != float64(totalRoutes) {
		t.Fatalf("route_count = %v, want %d", rtNested["route_count"], totalRoutes)
	}
	if rtNested["routes_truncated"] != true {
		t.Fatalf("routes_truncated = %v, want true", rtNested["routes_truncated"])
	}
	if rtNested["has_default_route"] != true || rtNested["has_igw_route"] != true || rtNested["has_tgw_route"] != true {
		t.Fatalf("route posture flags must reflect all routes before truncation: %+v", rtNested)
	}

	warnings := findWarningFacts(res.Facts)
	if len(warnings) != 1 {
		t.Fatalf("got %d warning facts, want 1", len(warnings))
	}
	if warnings[0].Payload["warning_kind"] != awsv1.WarningKindLoaderFailed || warnings[0].Payload["error_class"] != awsv1.ErrorClassLoaderError {
		t.Fatalf("warning taxonomy = %+v", warnings[0].Payload)
	}
	warnNested := nestedAttributesFromFact(t, warnings[0])
	if warnNested["operation"] != "DescribeRouteTables" ||
		warnNested["resource"] != "rtb-large" ||
		warnNested["effect"] != "route-table-routes-truncated" ||
		warnNested["route_limit"] != float64(maxVPCRouteTableRoutes) ||
		warnNested["route_count"] != float64(totalRoutes) {
		t.Fatalf("warning attributes = %+v", warnNested)
	}
}
