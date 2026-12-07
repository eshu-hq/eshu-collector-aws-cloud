// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const maxVPCRouteTableRoutes = 100

func vpcEndpointRecord(ep ec2types.VpcEndpoint, region string, identity VerifiedIdentity) collector.Record {
	id := strings.TrimSpace(aws.ToString(ep.VpcEndpointId))
	name := ec2Name(ep.Tags, id)
	arn := ec2RegionalARN(identity, region, "vpc-endpoint", id)
	vpcID := strings.TrimSpace(aws.ToString(ep.VpcId))
	sgIDs := make([]string, 0, len(ep.Groups))
	for _, g := range ep.Groups {
		if gid := strings.TrimSpace(aws.ToString(g.GroupId)); gid != "" {
			sgIDs = append(sgIDs, gid)
		}
	}

	attrs := map[string]any{
		"vpc_id":              vpcID,
		"service_name":        strings.TrimSpace(aws.ToString(ep.ServiceName)),
		"vpc_endpoint_type":   strings.TrimSpace(string(ep.VpcEndpointType)),
		"private_dns_enabled": aws.ToBool(ep.PrivateDnsEnabled),
		"requester_managed":   aws.ToBool(ep.RequesterManaged),
	}
	if subnets := compactNonEmptyStrings(ep.SubnetIds...); len(subnets) > 0 {
		attrs["subnet_ids"] = subnets
	}
	if rtIDs := compactNonEmptyStrings(ep.RouteTableIds...); len(rtIDs) > 0 {
		attrs["route_table_ids"] = rtIDs
	}
	if sgs := compactNonEmptyStrings(sgIDs...); len(sgs) > 0 {
		attrs["security_group_ids"] = sgs
	}

	row := record(id, "vpc", region, name, "endpoint")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "vpc",
		ResourceType:       awsv1.ResourceTypeVPCEndpoint,
		ResourceID:         id,
		Name:               name,
		ARN:                arn,
		State:              strings.TrimSpace(string(ep.State)),
		Tags:               ec2Tags(ep.Tags),
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(id, arn, name),
		SourceRecordID:     id,
	}
	row.TypedOnly = true
	if vpcID != "" {
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      "vpc",
			RelationshipType: catalog.RelationshipVPCEndpointInVPC,
			SourceResourceID: id,
			SourceARN:        arn,
			TargetResourceID: vpcID,
			TargetType:       awsv1.ResourceTypeEC2VPC,
			SourceRecordID:   id + "#vpc#" + vpcID,
		})
	}
	return row
}

func vpcPeeringConnectionRecord(pcx ec2types.VpcPeeringConnection, region string, identity VerifiedIdentity) collector.Record {
	id := strings.TrimSpace(aws.ToString(pcx.VpcPeeringConnectionId))
	name := ec2Name(pcx.Tags, id)
	arn := ec2RegionalARN(identity, region, "vpc-peering-connection", id)
	var state string
	if pcx.Status != nil {
		state = strings.TrimSpace(string(pcx.Status.Code))
	}
	attrs := make(map[string]any)
	var connectedVPCs []string
	if pcx.RequesterVpcInfo != nil {
		reqVPC := strings.TrimSpace(aws.ToString(pcx.RequesterVpcInfo.VpcId))
		attrs["requester_vpc_id"] = reqVPC
		attrs["requester_owner_id"] = strings.TrimSpace(aws.ToString(pcx.RequesterVpcInfo.OwnerId))
		attrs["requester_cidr_block"] = strings.TrimSpace(aws.ToString(pcx.RequesterVpcInfo.CidrBlock))
		attrs["requester_region"] = strings.TrimSpace(aws.ToString(pcx.RequesterVpcInfo.Region))
		connectedVPCs = append(connectedVPCs, reqVPC)
	}
	if pcx.AccepterVpcInfo != nil {
		accVPC := strings.TrimSpace(aws.ToString(pcx.AccepterVpcInfo.VpcId))
		attrs["accepter_vpc_id"] = accVPC
		attrs["accepter_owner_id"] = strings.TrimSpace(aws.ToString(pcx.AccepterVpcInfo.OwnerId))
		attrs["accepter_cidr_block"] = strings.TrimSpace(aws.ToString(pcx.AccepterVpcInfo.CidrBlock))
		attrs["accepter_region"] = strings.TrimSpace(aws.ToString(pcx.AccepterVpcInfo.Region))
		connectedVPCs = append(connectedVPCs, accVPC)
	}

	row := record(id, "vpc", region, name, "peering-connection")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "vpc",
		ResourceType:       awsv1.ResourceTypeVPCPeeringConnection,
		ResourceID:         id,
		Name:               name,
		ARN:                arn,
		State:              state,
		Tags:               ec2Tags(pcx.Tags),
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(id, arn, name),
		SourceRecordID:     id,
	}
	row.TypedOnly = true
	for _, vpcID := range compactNonEmptyStrings(connectedVPCs...) {
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      "vpc",
			RelationshipType: catalog.RelationshipVPCPeeringConnectsVPC,
			SourceResourceID: id,
			SourceARN:        arn,
			TargetResourceID: vpcID,
			TargetType:       awsv1.ResourceTypeEC2VPC,
			SourceRecordID:   id + "#vpc#" + vpcID,
		})
	}
	return row
}

func transitGatewayRecord(tgw ec2types.TransitGateway, region string, identity VerifiedIdentity) collector.Record {
	id := strings.TrimSpace(aws.ToString(tgw.TransitGatewayId))
	name := ec2Name(tgw.Tags, id)
	arn := firstNonBlankString(aws.ToString(tgw.TransitGatewayArn), ec2RegionalARN(identity, region, "transit-gateway", id))
	attrs := map[string]any{
		"owner_id":    strings.TrimSpace(aws.ToString(tgw.OwnerId)),
		"description": strings.TrimSpace(aws.ToString(tgw.Description)),
	}
	row := record(id, "vpc", region, name, "transit-gateway")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "vpc",
		ResourceType:       awsv1.ResourceTypeEC2TransitGateway,
		ResourceID:         id,
		Name:               name,
		ARN:                arn,
		State:              strings.TrimSpace(string(tgw.State)),
		Tags:               ec2Tags(tgw.Tags),
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(id, arn, name),
		SourceRecordID:     id,
	}
	row.TypedOnly = true
	return row
}

func transitGatewayAttachmentRecord(att ec2types.TransitGatewayAttachment, region string, identity VerifiedIdentity) collector.Record {
	id := strings.TrimSpace(aws.ToString(att.TransitGatewayAttachmentId))
	name := ec2Name(att.Tags, id)
	arn := ec2RegionalARN(identity, region, "transit-gateway-attachment", id)
	tgwID := strings.TrimSpace(aws.ToString(att.TransitGatewayId))
	resType := strings.TrimSpace(string(att.ResourceType))
	resID := strings.TrimSpace(aws.ToString(att.ResourceId))

	attrs := map[string]any{
		"transit_gateway_id":       tgwID,
		"resource_type":            resType,
		"resource_id":              resID,
		"resource_owner_id":        strings.TrimSpace(aws.ToString(att.ResourceOwnerId)),
		"transit_gateway_owner_id": strings.TrimSpace(aws.ToString(att.TransitGatewayOwnerId)),
	}
	row := record(id, "vpc", region, name, "transit-gateway-attachment")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "vpc",
		ResourceType:       awsv1.ResourceTypeEC2TransitGatewayAttachment,
		ResourceID:         id,
		Name:               name,
		ARN:                arn,
		State:              strings.TrimSpace(string(att.State)),
		Tags:               ec2Tags(att.Tags),
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(id, arn, name),
		SourceRecordID:     id,
	}
	row.TypedOnly = true
	if strings.EqualFold(resType, "vpc") && resID != "" {
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      "vpc",
			RelationshipType: catalog.RelationshipTransitGatewayAttachmentToVPC,
			SourceResourceID: id,
			SourceARN:        arn,
			TargetResourceID: resID,
			TargetType:       awsv1.ResourceTypeEC2VPC,
			SourceRecordID:   id + "#vpc#" + resID,
		})
	}
	if tgwID != "" {
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      "vpc",
			RelationshipType: catalog.RelationshipTransitGatewayAttachmentToTransitGateway,
			SourceResourceID: id,
			SourceARN:        arn,
			TargetResourceID: tgwID,
			TargetType:       awsv1.ResourceTypeEC2TransitGateway,
			SourceRecordID:   id + "#tgw#" + tgwID,
		})
	}
	return row
}

func vpcRouteTableRecord(rt ec2types.RouteTable, region string, identity VerifiedIdentity) (collector.Record, *optionalDenial) {
	id := strings.TrimSpace(aws.ToString(rt.RouteTableId))
	name := ec2Name(rt.Tags, id)
	arn := ec2RegionalARN(identity, region, "route-table", id)

	var subnetIDs []string
	var isMain bool
	for _, assoc := range rt.Associations {
		if aws.ToBool(assoc.Main) {
			isMain = true
		}
		if sid := strings.TrimSpace(aws.ToString(assoc.SubnetId)); sid != "" {
			subnetIDs = append(subnetIDs, sid)
		}
	}

	totalRoutes := len(rt.Routes)
	routes, flags := vpcRouteSummaries(rt.Routes, maxVPCRouteTableRoutes)
	attrs := map[string]any{
		"vpc_id":            strings.TrimSpace(aws.ToString(rt.VpcId)),
		"owner_id":          strings.TrimSpace(aws.ToString(rt.OwnerId)),
		"is_main":           isMain,
		"has_default_route": flags.hasDefault,
		"has_igw_route":     flags.hasIGW,
		"has_nat_route":     flags.hasNAT,
		"has_tgw_route":     flags.hasTGW,
		"has_peering_route": flags.hasPeering,
	}
	if subnets := compactNonEmptyStrings(subnetIDs...); len(subnets) > 0 {
		attrs["subnet_ids"] = subnets
	}
	var truncDenial *optionalDenial
	if totalRoutes > maxVPCRouteTableRoutes {
		attrs["route_count"] = totalRoutes
		attrs["routes_truncated"] = true
		resourceRef := firstNonBlankString(id, "region:"+region)
		d := optionalDenial{
			operation:   "DescribeRouteTables",
			resource:    resourceRef,
			effect:      "route-table-routes-truncated",
			message:     fmt.Sprintf("DescribeRouteTables capped at %d route(s) for %s (%d total); remaining routes omitted", maxVPCRouteTableRoutes, resourceRef, totalRoutes),
			attributes:  map[string]any{"route_limit": maxVPCRouteTableRoutes, "route_count": totalRoutes},
			warningKind: awsv1.WarningKindLoaderFailed,
			errorClass:  awsv1.ErrorClassLoaderError,
		}
		truncDenial = &d
	}
	if len(routes) > 0 {
		attrs["routes"] = routes
	}

	row := record(id, "vpc", region, name, "route-table")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "vpc",
		ResourceType:       awsv1.ResourceTypeVPCRouteTable,
		ResourceID:         id,
		Name:               name,
		ARN:                arn,
		Tags:               ec2Tags(rt.Tags),
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(id, arn, name),
		SourceRecordID:     id,
	}
	row.TypedOnly = true
	return row, truncDenial
}

type vpcRouteFlags struct {
	hasDefault, hasIGW, hasNAT, hasTGW, hasPeering bool
}

func vpcRouteSummaries(input []ec2types.Route, limit int) ([]map[string]any, vpcRouteFlags) {
	if len(input) == 0 {
		return nil, vpcRouteFlags{}
	}
	capHint := len(input)
	if limit > 0 && capHint > limit {
		capHint = limit
	}
	out := make([]map[string]any, 0, capHint)
	var flags vpcRouteFlags
	for _, route := range input {
		dest := firstNonBlankString(aws.ToString(route.DestinationCidrBlock), aws.ToString(route.DestinationIpv6CidrBlock), aws.ToString(route.DestinationPrefixListId))
		targetType, targetID := vpcRouteTarget(route)
		if dest == "0.0.0.0/0" || dest == "::/0" {
			flags.hasDefault = true
		}
		switch targetType {
		case "internet_gateway":
			flags.hasIGW = true
		case "nat_gateway":
			flags.hasNAT = true
		case "transit_gateway":
			flags.hasTGW = true
		case "vpc_peering_connection":
			flags.hasPeering = true
		}
		if limit <= 0 || len(out) < limit {
			out = append(out, map[string]any{
				"destination_cidr": dest,
				"target_type":      targetType,
				"target_id":        targetID,
				"state":            strings.TrimSpace(string(route.State)),
			})
		}
	}
	return out, flags
}

func vpcRouteTarget(route ec2types.Route) (kind, id string) {
	switch {
	case strings.TrimSpace(aws.ToString(route.GatewayId)) != "":
		gw := strings.TrimSpace(aws.ToString(route.GatewayId))
		if strings.HasPrefix(gw, "igw-") {
			return "internet_gateway", gw
		}
		if gw == "local" {
			return "local", gw
		}
		return "gateway", gw
	case strings.TrimSpace(aws.ToString(route.NatGatewayId)) != "":
		return "nat_gateway", strings.TrimSpace(aws.ToString(route.NatGatewayId))
	case strings.TrimSpace(aws.ToString(route.TransitGatewayId)) != "":
		return "transit_gateway", strings.TrimSpace(aws.ToString(route.TransitGatewayId))
	case strings.TrimSpace(aws.ToString(route.VpcPeeringConnectionId)) != "":
		return "vpc_peering_connection", strings.TrimSpace(aws.ToString(route.VpcPeeringConnectionId))
	case strings.TrimSpace(aws.ToString(route.NetworkInterfaceId)) != "":
		return "network_interface", strings.TrimSpace(aws.ToString(route.NetworkInterfaceId))
	case strings.TrimSpace(aws.ToString(route.EgressOnlyInternetGatewayId)) != "":
		return "egress_only_igw", strings.TrimSpace(aws.ToString(route.EgressOnlyInternetGatewayId))
	default:
		return "other", ""
	}
}

func vpcFlowLogRecord(fl ec2types.FlowLog, region string, identity VerifiedIdentity) collector.Record {
	id := strings.TrimSpace(aws.ToString(fl.FlowLogId))
	name := ec2Name(fl.Tags, id)
	arn := ec2RegionalARN(identity, region, "vpc-flow-log", id)
	status := strings.TrimSpace(aws.ToString(fl.FlowLogStatus))
	attrs := map[string]any{
		"resource_id":          strings.TrimSpace(aws.ToString(fl.ResourceId)),
		"traffic_type":         strings.TrimSpace(string(fl.TrafficType)),
		"log_destination_type": strings.TrimSpace(string(fl.LogDestinationType)),
		"log_destination":      strings.TrimSpace(aws.ToString(fl.LogDestination)),
		"log_group_name":       strings.TrimSpace(aws.ToString(fl.LogGroupName)),
		"flow_log_status":      status,
	}
	row := record(id, "vpc", region, name, "flow-log")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        "vpc",
		ResourceType:       awsv1.ResourceTypeVPCFlowLog,
		ResourceID:         id,
		Name:               name,
		ARN:                arn,
		State:              status,
		Tags:               ec2Tags(fl.Tags),
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(id, arn, name),
		SourceRecordID:     id,
	}
	row.TypedOnly = true
	return row
}
