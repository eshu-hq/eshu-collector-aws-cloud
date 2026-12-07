// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awselbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	awselbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const maxELBv2TargetHealthPerGroup = 1000

func populateELBv2LoadBalancerAccessLogs(ctx context.Context, client *awselbv2.Client, row *collector.Record, lbARN string) (*optionalDenial, error) {
	if row == nil || row.Resource == nil || strings.TrimSpace(lbARN) == "" {
		return nil, nil
	}
	out, err := client.DescribeLoadBalancerAttributes(ctx, &awselbv2.DescribeLoadBalancerAttributesInput{
		LoadBalancerArn: aws.String(lbARN),
	})
	if err != nil {
		if code, denied := apiAccessDeniedCode(err); denied {
			denial := newPermissionDenial("DescribeLoadBalancerAttributes", lbARN, "load-balancer-access-logs-unavailable", code)
			return &denial, nil
		}
		return nil, fmt.Errorf("elbv2 describe load balancer attributes: %w", err)
	}
	for _, attr := range out.Attributes {
		key := strings.TrimSpace(aws.ToString(attr.Key))
		val := strings.TrimSpace(aws.ToString(attr.Value))
		switch key {
		case "access_logs.s3.enabled":
			row.Resource.Attributes["access_logs_s3_enabled"] = strings.EqualFold(val, "true")
		case "access_logs.s3.bucket":
			row.Resource.Attributes["access_logs_s3_bucket"] = val
		case "access_logs.s3.prefix":
			row.Resource.Attributes["access_logs_s3_prefix"] = val
		}
	}
	return nil, nil
}

func appendELBv2TargetGroupHealthRelationships(ctx context.Context, client *awselbv2.Client, row *collector.Record, group awselbv2types.TargetGroup, region string) (*optionalDenial, error) {
	tgARN := strings.TrimSpace(aws.ToString(group.TargetGroupArn))
	if row == nil || tgARN == "" {
		return nil, nil
	}
	out, err := client.DescribeTargetHealth(ctx, &awselbv2.DescribeTargetHealthInput{
		TargetGroupArn: aws.String(tgARN),
	})
	if err != nil {
		if code, denied := apiAccessDeniedCode(err); denied {
			denial := newPermissionDenial("DescribeTargetHealth", tgARN, "target-health-unavailable", code)
			return &denial, nil
		}
		return nil, fmt.Errorf("elbv2 describe target health: %w", err)
	}
	var truncDenial *optionalDenial
	descriptions := out.TargetHealthDescriptions
	if len(descriptions) > maxELBv2TargetHealthPerGroup {
		descriptions = descriptions[:maxELBv2TargetHealthPerGroup]
		d := optionalDenial{
			operation:   "DescribeTargetHealth",
			resource:    tgARN,
			effect:      "target-health-cap-truncated",
			message:     fmt.Sprintf("DescribeTargetHealth capped at %d target(s) for %s; remaining targets omitted", maxELBv2TargetHealthPerGroup, tgARN),
			attributes:  map[string]any{"target_limit": maxELBv2TargetHealthPerGroup},
			warningKind: awsv1.WarningKindLoaderFailed,
			errorClass:  awsv1.ErrorClassLoaderError,
		}
		truncDenial = &d
	}
	for _, desc := range descriptions {
		if desc.Target == nil {
			continue
		}
		targetID := strings.TrimSpace(aws.ToString(desc.Target.Id))
		if !strings.HasPrefix(targetID, "i-") {
			continue
		}
		edgeAttrs := make(map[string]any)
		var portNum int32
		if desc.Target.Port != nil {
			portNum = *desc.Target.Port
			edgeAttrs["target_port"] = int64(portNum)
		}
		if desc.TargetHealth != nil {
			if state := strings.TrimSpace(string(desc.TargetHealth.State)); state != "" {
				edgeAttrs["health_state"] = state
			}
			if reason := strings.TrimSpace(string(desc.TargetHealth.Reason)); reason != "" {
				edgeAttrs["health_reason"] = reason
			}
		}
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      catalog.ServiceELBv2,
			RelationshipType: catalog.RelationshipELBv2TargetGroupTargetsInstance,
			SourceResourceID: tgARN,
			SourceARN:        tgARN,
			TargetResourceID: targetID,
			TargetType:       awsv1.ResourceTypeEC2Instance,
			SourceRecordID:   fmt.Sprintf("%s#target#%s#%d", tgARN, targetID, portNum),
			Attributes:       edgeAttrs,
		})
	}
	return truncDenial, nil
}

func optionalReadDeniedFromSlice(denials []optionalDenial) error {
	if len(denials) == 0 {
		return nil
	}
	return &optionalReadDenied{denials: denials}
}
