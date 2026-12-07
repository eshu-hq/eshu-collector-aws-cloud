// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awscloudtrail "github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cloudtrailtypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func listCloudTrail(ctx context.Context, cfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
	client := awscloudtrail.NewFromConfig(cfg)
	region := cfg.Region
	out, err := client.DescribeTrails(ctx, &awscloudtrail.DescribeTrailsInput{
		IncludeShadowTrails: aws.Bool(false),
	})
	if err != nil {
		return nil, fmt.Errorf("cloudtrail describe trails: %w", err)
	}

	records := make([]collector.Record, 0, len(out.TrailList))
	var denials []optionalDenial
	for _, trail := range out.TrailList {
		resourceID := firstNonBlankString(aws.ToString(trail.TrailARN), aws.ToString(trail.Name))
		var isLogging *bool
		if resourceID != "" {
			status, err := client.GetTrailStatus(ctx, &awscloudtrail.GetTrailStatusInput{
				Name: aws.String(resourceID),
			})
			if err != nil {
				if code, denied := apiAccessDeniedCode(err); denied {
					denials = append(denials, newPermissionDenial("GetTrailStatus", resourceID, "cloudtrail-logging-status-unavailable", code))
				} else {
					return nil, fmt.Errorf("cloudtrail get trail status: %w", err)
				}
			} else if status.IsLogging != nil {
				v := *status.IsLogging
				isLogging = &v
			}
		}
		records = append(records, cloudTrailRecord(trail, isLogging, region, identity.Partition))
	}
	return records, optionalReadDeniedFromSlice(denials)
}

func cloudTrailRecord(trail cloudtrailtypes.Trail, isLogging *bool, region, partition string) collector.Record {
	arn := strings.TrimSpace(aws.ToString(trail.TrailARN))
	name := strings.TrimSpace(aws.ToString(trail.Name))
	resourceID := firstNonBlankString(arn, name)
	s3Bucket := strings.TrimSpace(aws.ToString(trail.S3BucketName))
	s3Prefix := strings.TrimSpace(aws.ToString(trail.S3KeyPrefix))
	cwLogGroupARN := strings.TrimSpace(aws.ToString(trail.CloudWatchLogsLogGroupArn))

	attrs := map[string]any{
		"is_multi_region_trail":         aws.ToBool(trail.IsMultiRegionTrail),
		"is_organization_trail":         aws.ToBool(trail.IsOrganizationTrail),
		"home_region":                   strings.TrimSpace(aws.ToString(trail.HomeRegion)),
		"s3_bucket_name":                s3Bucket,
		"s3_key_prefix":                 s3Prefix,
		"cloudwatch_logs_log_group_arn": cwLogGroupARN,
	}
	if isLogging != nil {
		attrs["logging_enabled"] = *isLogging
	}

	row := record(resourceID, catalog.ServiceCloudTrail, region, firstNonBlankString(name, resourceID), "trail")
	row.Resource = &collector.LiveResource{
		Region:             region,
		ServiceKind:        catalog.ServiceCloudTrail,
		ResourceType:       awsv1.ResourceTypeCloudTrailTrail,
		ResourceID:         resourceID,
		Name:               firstNonBlankString(name, resourceID),
		ARN:                arn,
		Attributes:         attrs,
		CorrelationAnchors: compactNonEmptyStrings(resourceID, arn, name),
		SourceRecordID:     resourceID,
	}
	row.TypedOnly = true

	if s3Bucket != "" {
		bucketPartition := firstNonBlankString(partition, partitionForRegion(region))
		bucketARN := "arn:" + bucketPartition + ":s3:::" + s3Bucket
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      catalog.ServiceCloudTrail,
			RelationshipType: catalog.RelationshipCloudTrailTrailLogsToS3Bucket,
			SourceResourceID: resourceID,
			SourceARN:        arn,
			TargetResourceID: bucketARN,
			TargetARN:        bucketARN,
			TargetType:       awsv1.ResourceTypeS3Bucket,
			SourceRecordID:   resourceID + "#s3#" + s3Bucket,
		})
	}
	if cwLogGroupARN != "" {
		normalizedCW := strings.TrimSuffix(cwLogGroupARN, ":*")
		row.Relationships = append(row.Relationships, collector.LiveRelationship{
			Region:           region,
			ServiceKind:      catalog.ServiceCloudTrail,
			RelationshipType: catalog.RelationshipCloudTrailTrailLogsToCloudWatchLogs,
			SourceResourceID: resourceID,
			SourceARN:        arn,
			TargetResourceID: normalizedCW,
			TargetARN:        normalizedCW,
			TargetType:       catalog.ResourceTypeCloudWatchLogsLogGroup,
			SourceRecordID:   resourceID + "#cwlogs#" + normalizedCW,
		})
	}
	return row
}
