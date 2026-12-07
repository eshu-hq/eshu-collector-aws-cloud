// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsec2 "github.com/aws/aws-sdk-go-v2/service/ec2"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

func listVPC(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
	client := awsec2.NewFromConfig(cfg)
	region := cfg.Region
	if !accountPattern.MatchString(identity.AccountID) || identity.Partition != partitionForRegion(region) {
		return nil, fmt.Errorf("vpc read requires verified account and region partition")
	}

	var records []collector.Record
	var denials []optionalDenial
	appendSection := func(rows []collector.Record, sectionDenials []optionalDenial, err error) error {
		if err != nil {
			return err
		}
		records = append(records, rows...)
		denials = append(denials, sectionDenials...)
		return nil
	}

	epPaginator := awsec2.NewDescribeVpcEndpointsPaginator(client, &awsec2.DescribeVpcEndpointsInput{MaxResults: aws.Int32(200)})
	if err := appendSection(collectVPCPages(
		"DescribeVpcEndpoints", "vpc-endpoints-unavailable", "vpc describe endpoints", region,
		epPaginator.HasMorePages,
		func() (*awsec2.DescribeVpcEndpointsOutput, error) { return epPaginator.NextPage(ctx) },
		func(page *awsec2.DescribeVpcEndpointsOutput) []collector.Record {
			out := make([]collector.Record, 0, len(page.VpcEndpoints))
			for _, ep := range page.VpcEndpoints {
				out = append(out, vpcEndpointRecord(ep, region, identity))
			}
			return out
		},
	)); err != nil {
		return nil, err
	}

	pcxPaginator := awsec2.NewDescribeVpcPeeringConnectionsPaginator(client, &awsec2.DescribeVpcPeeringConnectionsInput{MaxResults: aws.Int32(200)})
	if err := appendSection(collectVPCPages(
		"DescribeVpcPeeringConnections", "vpc-peering-unavailable", "vpc describe peering connections", region,
		pcxPaginator.HasMorePages,
		func() (*awsec2.DescribeVpcPeeringConnectionsOutput, error) { return pcxPaginator.NextPage(ctx) },
		func(page *awsec2.DescribeVpcPeeringConnectionsOutput) []collector.Record {
			out := make([]collector.Record, 0, len(page.VpcPeeringConnections))
			for _, pcx := range page.VpcPeeringConnections {
				out = append(out, vpcPeeringConnectionRecord(pcx, region, identity))
			}
			return out
		},
	)); err != nil {
		return nil, err
	}

	tgwPaginator := awsec2.NewDescribeTransitGatewaysPaginator(client, &awsec2.DescribeTransitGatewaysInput{MaxResults: aws.Int32(200)})
	if err := appendSection(collectVPCPages(
		"DescribeTransitGateways", "transit-gateways-unavailable", "vpc describe transit gateways", region,
		tgwPaginator.HasMorePages,
		func() (*awsec2.DescribeTransitGatewaysOutput, error) { return tgwPaginator.NextPage(ctx) },
		func(page *awsec2.DescribeTransitGatewaysOutput) []collector.Record {
			out := make([]collector.Record, 0, len(page.TransitGateways))
			for _, tgw := range page.TransitGateways {
				out = append(out, transitGatewayRecord(tgw, region, identity))
			}
			return out
		},
	)); err != nil {
		return nil, err
	}

	attPaginator := awsec2.NewDescribeTransitGatewayAttachmentsPaginator(client, &awsec2.DescribeTransitGatewayAttachmentsInput{MaxResults: aws.Int32(200)})
	if err := appendSection(collectVPCPages(
		"DescribeTransitGatewayAttachments", "transit-gateway-attachments-unavailable", "vpc describe transit gateway attachments", region,
		attPaginator.HasMorePages,
		func() (*awsec2.DescribeTransitGatewayAttachmentsOutput, error) { return attPaginator.NextPage(ctx) },
		func(page *awsec2.DescribeTransitGatewayAttachmentsOutput) []collector.Record {
			out := make([]collector.Record, 0, len(page.TransitGatewayAttachments))
			for _, att := range page.TransitGatewayAttachments {
				out = append(out, transitGatewayAttachmentRecord(att, region, identity))
			}
			return out
		},
	)); err != nil {
		return nil, err
	}

	rtPaginator := awsec2.NewDescribeRouteTablesPaginator(client, &awsec2.DescribeRouteTablesInput{MaxResults: aws.Int32(200)})
	if err := appendSection(collectVPCPages(
		"DescribeRouteTables", "vpc-route-tables-unavailable", "vpc describe route tables", region,
		rtPaginator.HasMorePages,
		func() (*awsec2.DescribeRouteTablesOutput, error) { return rtPaginator.NextPage(ctx) },
		func(page *awsec2.DescribeRouteTablesOutput) []collector.Record {
			out := make([]collector.Record, 0, len(page.RouteTables))
			for _, rt := range page.RouteTables {
				row, trunc := vpcRouteTableRecord(rt, region, identity)
				out = append(out, row)
				if trunc != nil {
					denials = append(denials, *trunc)
				}
			}
			return out
		},
	)); err != nil {
		return nil, err
	}

	flPaginator := awsec2.NewDescribeFlowLogsPaginator(client, &awsec2.DescribeFlowLogsInput{MaxResults: aws.Int32(200)})
	if err := appendSection(collectVPCPages(
		"DescribeFlowLogs", "vpc-flow-logs-unavailable", "vpc describe flow logs", region,
		flPaginator.HasMorePages,
		func() (*awsec2.DescribeFlowLogsOutput, error) { return flPaginator.NextPage(ctx) },
		func(page *awsec2.DescribeFlowLogsOutput) []collector.Record {
			out := make([]collector.Record, 0, len(page.FlowLogs))
			for _, fl := range page.FlowLogs {
				out = append(out, vpcFlowLogRecord(fl, region, identity))
			}
			return out
		},
	)); err != nil {
		return nil, err
	}

	return records, optionalReadDeniedFromSlice(denials)
}

func collectVPCPages[O any](
	op, effect, label, region string,
	hasMore func() bool,
	nextPage func() (O, error),
	extract func(O) []collector.Record,
) ([]collector.Record, []optionalDenial, error) {
	var records []collector.Record
	var denials []optionalDenial
	for pages := 0; hasMore(); pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial(op, "region:"+region, maxLivePaginationPages))
			break
		}
		page, err := nextPage()
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				return records, append(denials, newPermissionDenial(op, "region:"+region, effect, code)), nil
			}
			return nil, nil, fmt.Errorf("%s: %w", label, err)
		}
		records = append(records, extract(page)...)
	}
	return records, denials, nil
}

func ec2RegionalARN(identity VerifiedIdentity, region, resourceType, id string) string {
	if strings.TrimSpace(identity.Partition) == "" || strings.TrimSpace(identity.AccountID) == "" || strings.TrimSpace(id) == "" {
		return ""
	}
	return "arn:" + identity.Partition + ":ec2:" + region + ":" + identity.AccountID + ":" + resourceType + "/" + id
}
