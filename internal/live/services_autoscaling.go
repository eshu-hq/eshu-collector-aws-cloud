// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsautoscaling "github.com/aws/aws-sdk-go-v2/service/autoscaling"
	autoscalingtypes "github.com/aws/aws-sdk-go-v2/service/autoscaling/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func listAutoScaling(ctx context.Context, cfg aws.Config) ([]collector.Record, error) {
	client := awsautoscaling.NewFromConfig(cfg)
	region := cfg.Region
	records := []collector.Record{}
	var denials []optionalDenial

	paginator := awsautoscaling.NewDescribeAutoScalingGroupsPaginator(client, &awsautoscaling.DescribeAutoScalingGroupsInput{
		MaxRecords: aws.Int32(100),
	})
	for pages := 0; paginator.HasMorePages(); pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("DescribeAutoScalingGroups", "region:"+region, maxLivePaginationPages))
			break
		}
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("autoscaling describe groups: %w", err)
		}
		for _, group := range page.AutoScalingGroups {
			records = append(records, autoScalingGroupRecord(group, region))
		}
	}
	return records, optionalReadDeniedFromSlice(denials)
}

func autoScalingGroupRecord(group autoscalingtypes.AutoScalingGroup, region string) collector.Record {
	name := strings.TrimSpace(aws.ToString(group.AutoScalingGroupName))
	arn := strings.TrimSpace(aws.ToString(group.AutoScalingGroupARN))
	resourceID := name
	if resourceID == "" {
		resourceID = arn
	}

	subnetIDs := splitCommaNonEmpty(aws.ToString(group.VPCZoneIdentifier))
	tgARNs := compactNonEmptyStrings(group.TargetGroupARNs...)
	ltID, ltName, ltVersion := autoScalingLaunchTemplateSpec(group)
	instanceIDs := autoScalingInstanceIDs(group.Instances)

	attrs := make(map[string]any)
	if len(subnetIDs) > 0 {
		attrs["subnet_ids"] = subnetIDs
	}
	if len(tgARNs) > 0 {
		attrs["target_group_arns"] = tgARNs
	}
	if ltID != "" {
		attrs["launch_template_id"] = ltID
	} else if ltName != "" {
		attrs["launch_template_id"] = ltName
	}
	if ltVersion != "" {
		attrs["launch_template_version"] = ltVersion
	}
	if group.DesiredCapacity != nil {
		attrs["desired_capacity"] = int64(*group.DesiredCapacity)
	}
	if group.MinSize != nil {
		attrs["min_size"] = int64(*group.MinSize)
	}
	if group.MaxSize != nil {
		attrs["max_size"] = int64(*group.MaxSize)
	}
	if len(instanceIDs) > 0 {
		attrs["instance_ids"] = instanceIDs
	}

	row := record(resourceID, catalog.ServiceAutoScaling, region, name, "group")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        catalog.ServiceAutoScaling,
		ResourceType:       awsv1.ResourceTypeAutoScalingGroup,
		ResourceID:         resourceID,
		Name:               name,
		ARN:                arn,
		State:              strings.TrimSpace(aws.ToString(group.Status)),
		Tags:               autoScalingTags(group.Tags),
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(resourceID, arn, name),
		SourceRecordID:     resourceID,
	}
	row.TypedOnly = true

	for _, tgARN := range tgARNs {
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      catalog.ServiceAutoScaling,
			RelationshipType: catalog.RelationshipAutoScalingGroupAttachedToTargetGroup,
			SourceResourceID: resourceID,
			SourceARN:        arn,
			TargetResourceID: tgARN,
			TargetARN:        tgARN,
			TargetType:       awsv1.ResourceTypeELBv2TargetGroup,
			SourceRecordID:   resourceID + "#target-group#" + tgARN,
		})
	}
	if ltTarget := firstNonBlankString(ltID, ltName); ltTarget != "" {
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      catalog.ServiceAutoScaling,
			RelationshipType: catalog.RelationshipAutoScalingGroupUsesLaunchTemplate,
			SourceResourceID: resourceID,
			SourceARN:        arn,
			TargetResourceID: ltTarget,
			TargetType:       awsv1.ResourceTypeEC2LaunchTemplate,
			SourceRecordID:   resourceID + "#launch-template#" + ltTarget,
		})
	}
	for _, instID := range instanceIDs {
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      catalog.ServiceAutoScaling,
			RelationshipType: catalog.RelationshipAutoScalingGroupContainsInstance,
			SourceResourceID: resourceID,
			SourceARN:        arn,
			TargetResourceID: instID,
			TargetType:       awsv1.ResourceTypeEC2Instance,
			SourceRecordID:   resourceID + "#instance#" + instID,
		})
	}
	return row
}

func autoScalingLaunchTemplateSpec(group autoscalingtypes.AutoScalingGroup) (id, name, version string) {
	spec := group.LaunchTemplate
	if spec == nil && group.MixedInstancesPolicy != nil && group.MixedInstancesPolicy.LaunchTemplate != nil {
		spec = group.MixedInstancesPolicy.LaunchTemplate.LaunchTemplateSpecification
	}
	if spec == nil {
		return "", "", ""
	}
	return strings.TrimSpace(aws.ToString(spec.LaunchTemplateId)),
		strings.TrimSpace(aws.ToString(spec.LaunchTemplateName)),
		strings.TrimSpace(aws.ToString(spec.Version))
}

func autoScalingInstanceIDs(instances []autoscalingtypes.Instance) []string {
	if len(instances) == 0 {
		return nil
	}
	raw := make([]string, 0, len(instances))
	for _, inst := range instances {
		raw = append(raw, aws.ToString(inst.InstanceId))
	}
	return compactNonEmptyStrings(raw...)
}

func splitCommaNonEmpty(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return compactNonEmptyStrings(strings.Split(raw, ",")...)
}

func autoScalingTags(tags []autoscalingtypes.TagDescription) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	out := make(map[string]string, len(tags))
	for _, tag := range tags {
		key := strings.TrimSpace(aws.ToString(tag.Key))
		if key != "" {
			out[key] = aws.ToString(tag.Value)
		}
	}
	return out
}

func firstNonBlankString(values ...string) string {
	for _, v := range values {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
