// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"strings"

	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
)

type normalizedTAResource struct {
	resourceType     string
	resourceARN      string
	targetResourceID string
	region           string
	anchors          []string
}

func normalizeTrustedAdvisorTargetResource(rawID, awsService, region string, identity VerifiedIdentity) normalizedTAResource {
	raw := strings.TrimSpace(rawID)
	if raw == "" {
		return normalizedTAResource{region: region}
	}
	accountID := strings.TrimSpace(identity.AccountID)
	partition := firstNonBlankString(identity.Partition, partitionForRegion(region), "aws")

	if parsed, ok := parseOptionalARN(raw); ok {
		return normalizeTrustedAdvisorARNResource(raw, parsed, region)
	}
	return normalizeTrustedAdvisorBareResource(raw, strings.ToLower(strings.TrimSpace(awsService)), partition, region, accountID)
}

func normalizeTrustedAdvisorARNResource(raw string, parsed awsarn.ARN, fallbackRegion string) normalizedTAResource {
	resRegion := firstNonBlankString(parsed.Region, fallbackRegion)
	res := parsed.Resource
	switch parsed.Service {
	case "route53":
		if zoneID, ok := strings.CutPrefix(res, "hostedzone/"); ok {
			return normalizedTAResource{
				resourceType:     catalog.ResourceTypeRoute53HostedZone,
				resourceARN:      raw,
				targetResourceID: zoneID,
				region:           resRegion,
				anchors:          compactNonEmptyStrings(raw, zoneID, "/hostedzone/"+zoneID),
			}
		}
	case "ec2":
		switch {
		case strings.HasPrefix(res, "security-group/"):
			id := strings.TrimPrefix(res, "security-group/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeEC2SecurityGroup, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(id, raw)}
		case strings.HasPrefix(res, "instance/"):
			id := strings.TrimPrefix(res, "instance/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeEC2Instance, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(id, raw)}
		case strings.HasPrefix(res, "volume/"):
			id := strings.TrimPrefix(res, "volume/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeEC2Volume, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(id, raw)}
		case strings.HasPrefix(res, "vpc/"):
			id := strings.TrimPrefix(res, "vpc/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeEC2VPC, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(id, raw)}
		}
	case "s3":
		bucket := strings.TrimLeft(strings.Split(res, "/")[0], ":")
		return normalizedTAResource{resourceType: catalog.ResourceTypeS3Bucket, resourceARN: raw, targetResourceID: bucket, region: resRegion, anchors: compactNonEmptyStrings(raw, bucket, "s3://"+bucket)}
	case "secretsmanager":
		name := strings.TrimPrefix(res, "secret:")
		return normalizedTAResource{resourceType: catalog.ResourceTypeSecretsManagerSecret, resourceARN: raw, targetResourceID: name, region: resRegion, anchors: compactNonEmptyStrings(raw, name)}
	case "ecs":
		switch {
		case strings.HasPrefix(res, "task-definition/"):
			id := strings.TrimPrefix(res, "task-definition/")
			family, _, _ := strings.Cut(id, ":")
			return normalizedTAResource{resourceType: catalog.ResourceTypeECSTaskDefinition, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id, family)}
		case strings.HasPrefix(res, "service/"):
			id := strings.TrimPrefix(res, "service/")
			parts := strings.Split(id, "/")
			svcName := parts[len(parts)-1]
			return normalizedTAResource{resourceType: catalog.ResourceTypeECSService, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id, svcName)}
		case strings.HasPrefix(res, "cluster/"):
			id := strings.TrimPrefix(res, "cluster/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeECSCluster, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id)}
		}
	case "ecr":
		repo := strings.TrimPrefix(res, "repository/")
		return normalizedTAResource{resourceType: catalog.ResourceTypeECRRepository, resourceARN: raw, targetResourceID: repo, region: resRegion, anchors: compactNonEmptyStrings(raw, repo)}
	case "rds":
		switch {
		case strings.HasPrefix(res, "db:"):
			id := strings.TrimPrefix(res, "db:")
			return normalizedTAResource{resourceType: catalog.ResourceTypeRDSDBInstance, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id)}
		case strings.HasPrefix(res, "cluster:"):
			id := strings.TrimPrefix(res, "cluster:")
			return normalizedTAResource{resourceType: catalog.ResourceTypeRDSDBCluster, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id)}
		}
	case "elasticloadbalancing":
		switch {
		case strings.HasPrefix(res, "targetgroup/"):
			id := strings.TrimPrefix(res, "targetgroup/")
			tgName, _, _ := strings.Cut(id, "/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeELBv2TargetGroup, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id, tgName)}
		case strings.HasPrefix(res, "loadbalancer/"):
			id := strings.TrimPrefix(res, "loadbalancer/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeELBv2LoadBalancer, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id)}
		}
	case "iam":
		switch {
		case strings.HasPrefix(res, "role/"):
			name := strings.TrimPrefix(res, "role/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeIAMRole, resourceARN: raw, targetResourceID: name, region: resRegion, anchors: compactNonEmptyStrings(raw, name)}
		case strings.HasPrefix(res, "user/"):
			name := strings.TrimPrefix(res, "user/")
			return normalizedTAResource{resourceType: catalog.ResourceTypeIAMUser, resourceARN: raw, targetResourceID: name, region: resRegion, anchors: compactNonEmptyStrings(raw, name)}
		}
	case "lambda":
		name := strings.TrimPrefix(res, "function:")
		return normalizedTAResource{resourceType: catalog.ResourceTypeLambdaFunction, resourceARN: raw, targetResourceID: name, region: resRegion, anchors: compactNonEmptyStrings(raw, name)}
	case "kms":
		id := strings.TrimPrefix(res, "key/")
		return normalizedTAResource{resourceType: catalog.ResourceTypeKMSKey, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id)}
	case "eks":
		id := strings.TrimPrefix(res, "cluster/")
		return normalizedTAResource{resourceType: catalog.ResourceTypeEKSCluster, resourceARN: raw, targetResourceID: id, region: resRegion, anchors: compactNonEmptyStrings(raw, id)}
	}
	tail := arnResourceTail(raw, parsed, true, "")
	return normalizedTAResource{
		resourceType:     catalog.ResourceTypeGeneric,
		resourceARN:      raw,
		targetResourceID: firstNonBlankString(tail, raw),
		region:           resRegion,
		anchors:          compactNonEmptyStrings(raw, tail),
	}
}

func normalizeTrustedAdvisorBareResource(raw, awsService, partition, region, accountID string) normalizedTAResource {
	switch {
	case strings.HasPrefix(raw, "sg-"):
		arn := arnIfEmpty("", partition, region, accountID, "ec2", "security-group/"+raw)
		return normalizedTAResource{resourceType: catalog.ResourceTypeEC2SecurityGroup, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(raw, arn)}
	case strings.HasPrefix(raw, "i-"):
		arn := arnIfEmpty("", partition, region, accountID, "ec2", "instance/"+raw)
		return normalizedTAResource{resourceType: catalog.ResourceTypeEC2Instance, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(raw, arn)}
	case strings.HasPrefix(raw, "vol-"):
		arn := arnIfEmpty("", partition, region, accountID, "ec2", "volume/"+raw)
		return normalizedTAResource{resourceType: catalog.ResourceTypeEC2Volume, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(raw, arn)}
	case strings.HasPrefix(raw, "/hostedzone/") || awsService == "route53":
		zoneID := strings.TrimPrefix(raw, "/hostedzone/")
		arn := fmt.Sprintf("arn:%s:route53:::hostedzone/%s", partition, zoneID)
		return normalizedTAResource{resourceType: catalog.ResourceTypeRoute53HostedZone, resourceARN: arn, targetResourceID: zoneID, region: region, anchors: compactNonEmptyStrings(arn, zoneID, "/hostedzone/"+zoneID)}
	case strings.HasPrefix(raw, "s3://") || awsService == "s3":
		bucket := strings.TrimPrefix(raw, "s3://")
		bucket, _, _ = strings.Cut(bucket, "/")
		arn := fmt.Sprintf("arn:%s:s3:::%s", partition, bucket)
		return normalizedTAResource{resourceType: catalog.ResourceTypeS3Bucket, resourceARN: arn, targetResourceID: bucket, region: region, anchors: compactNonEmptyStrings(arn, bucket, "s3://"+bucket)}
	case awsService == "secretsmanager":
		arn := arnIfEmpty("", partition, region, accountID, "secretsmanager", "secret:"+raw)
		return normalizedTAResource{resourceType: catalog.ResourceTypeSecretsManagerSecret, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(arn, raw)}
	case awsService == "ecr":
		arn := arnIfEmpty("", partition, region, accountID, "ecr", "repository/"+raw)
		return normalizedTAResource{resourceType: catalog.ResourceTypeECRRepository, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(arn, raw)}
	case awsService == "rds":
		arn := arnIfEmpty("", partition, region, accountID, "rds", "db:"+raw)
		return normalizedTAResource{resourceType: catalog.ResourceTypeRDSDBInstance, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(arn, raw)}
	case awsService == "ecs":
		if strings.Contains(raw, ":") && !strings.Contains(raw, "/") {
			arn := arnIfEmpty("", partition, region, accountID, "ecs", "task-definition/"+raw)
			family, _, _ := strings.Cut(raw, ":")
			return normalizedTAResource{resourceType: catalog.ResourceTypeECSTaskDefinition, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(arn, raw, family)}
		}
		if strings.Contains(raw, "/") {
			arn := arnIfEmpty("", partition, region, accountID, "ecs", "service/"+raw)
			return normalizedTAResource{resourceType: catalog.ResourceTypeECSService, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(arn, raw)}
		}
		arn := arnIfEmpty("", partition, region, accountID, "ecs", "cluster/"+raw)
		return normalizedTAResource{resourceType: catalog.ResourceTypeECSCluster, resourceARN: arn, targetResourceID: raw, region: region, anchors: compactNonEmptyStrings(arn, raw)}
	case awsService == "elasticloadbalancing" || awsService == "elbv2":
		if strings.HasPrefix(raw, "targetgroup/") {
			id := strings.TrimPrefix(raw, "targetgroup/")
			tgName, _, _ := strings.Cut(id, "/")
			arn := arnIfEmpty("", partition, region, accountID, "elasticloadbalancing", raw)
			return normalizedTAResource{resourceType: catalog.ResourceTypeELBv2TargetGroup, resourceARN: arn, targetResourceID: id, region: region, anchors: compactNonEmptyStrings(arn, id, tgName)}
		}
	}
	return normalizedTAResource{
		resourceType:     catalog.ResourceTypeGeneric,
		targetResourceID: raw,
		region:           region,
		anchors:          compactNonEmptyStrings(raw),
	}
}
