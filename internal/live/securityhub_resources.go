// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	securityhubtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

var securityHubResourceTypeTable = map[string]string{
	"AwsApiGatewayRestApi":           catalog.ResourceTypeAPIGatewayRESTAPI,
	"AwsApiGatewayV2Api":             catalog.ResourceTypeAPIGatewayV2API,
	"AwsAutoScalingAutoScalingGroup": catalog.ResourceTypeAutoScalingGroup,
	"AwsCloudFrontDistribution":      catalog.ResourceTypeCloudFrontDistribution,
	"AwsCloudTrailTrail":             catalog.ResourceTypeCloudTrailTrail,
	"AwsDynamoDbTable":               catalog.ResourceTypeDynamoDBTable,
	"AwsEc2LaunchTemplate":           catalog.ResourceTypeEC2LaunchTemplate,
	"AwsEc2NetworkInterface":         catalog.ResourceTypeEC2NetworkInterface,
	"AwsEc2Subnet":                   catalog.ResourceTypeEC2Subnet,
	"AwsEc2Vpc":                      catalog.ResourceTypeEC2VPC,
	"AwsEcrRepository":               catalog.ResourceTypeECRRepository,
	"AwsEcsService":                  catalog.ResourceTypeECSService,
	"AwsEcsTaskDefinition":           catalog.ResourceTypeECSTaskDefinition,
	"AwsElasticsearchDomain":         catalog.ResourceTypeOpenSearchDomain,
	"AwsElbv2LoadBalancer":           catalog.ResourceTypeELBv2LoadBalancer,
	"AwsEventsEventbus":              catalog.ResourceTypeEventBridgeEventBus,
	"AwsGuardDutyDetector":           catalog.ResourceTypeGuardDutyDetector,
	"AwsIamGroup":                    catalog.ResourceTypeIAMGroup,
	"AwsIamPolicy":                   catalog.ResourceTypeIAMPolicy,
	"AwsLogsLogGroup":                catalog.ResourceTypeCloudWatchLogsLogGroup,
	"AwsOpenSearchServiceDomain":     catalog.ResourceTypeOpenSearchDomain,
	"AwsRoute53HostedZone":           catalog.ResourceTypeRoute53HostedZone,
	"AwsSecretsManagerSecret":        catalog.ResourceTypeSecretsManagerSecret,
	"AwsSnsTopic":                    catalog.ResourceTypeSNSTopic,
	"AwsSqsQueue":                    catalog.ResourceTypeSQSQueue,
	"AwsWafv2WebAcl":                 catalog.ResourceTypeWAFv2WebACL,
}

func securityHubAffectedResources(f securityhubtypes.AwsSecurityFinding, partition, region, accountID string) ([]securityfindingv1.AffectedResource, *securityfindingv1.ActorSummary) {
	if len(f.Resources) == 0 {
		return nil, nil
	}
	var out []securityfindingv1.AffectedResource
	var actor *securityfindingv1.ActorSummary

	for _, r := range f.Resources {
		entry, keyActor, ok := mapSecurityHubAffectedResource(r, partition, region, accountID)
		if !ok {
			continue
		}
		out = append(out, entry)
		if actor == nil && keyActor != nil {
			actor = keyActor
		}
	}
	return out, actor
}

func mapSecurityHubAffectedResource(r securityhubtypes.Resource, partition, region, accountID string) (securityfindingv1.AffectedResource, *securityfindingv1.ActorSummary, bool) {
	rawType := strings.TrimSpace(aws.ToString(r.Type))
	rawID := strings.TrimSpace(aws.ToString(r.Id))
	if rawID == "" {
		return securityfindingv1.AffectedResource{}, nil, false
	}
	resRegion := firstNonBlankString(aws.ToString(r.Region), region)
	resPartition := firstNonBlankString(string(r.Partition), partition, partitionForRegion(resRegion))
	parsedARN, isARN := parseOptionalARN(rawID)
	resARN := ""
	if isARN {
		resARN = rawID
		resPartition = firstNonBlankString(parsedARN.Partition, resPartition)
		resRegion = firstNonBlankString(parsedARN.Region, resRegion)
	}
	buildEntry := func(resType, resID, arn string, anchors ...string) (securityfindingv1.AffectedResource, *securityfindingv1.ActorSummary, bool) {
		return securityfindingv1.AffectedResource{
			ResourceType:       strPtrIfNonEmpty(resType),
			ResourceID:         strPtrIfNonEmpty(resID),
			ResourceARN:        strPtrIfNonEmpty(arn),
			CorrelationAnchors: compactNonEmptyStrings(anchors...),
		}, nil, true
	}

	switch rawType {
	case "AwsEc2Instance":
		instID := arnResourceTail(rawID, parsedARN, isARN, "instance/")
		resARN = arnIfEmpty(resARN, resPartition, resRegion, accountID, "ec2", "instance/"+instID)
		return buildEntry(catalog.ResourceTypeEC2Instance, instID, resARN, instID, resARN)
	case "AwsEc2Volume":
		volID := firstNonBlankString(volumeIDFromARN(rawID), rawID)
		resARN = arnIfEmpty(resARN, resPartition, resRegion, accountID, "ec2", "volume/"+volID)
		return buildEntry(catalog.ResourceTypeEC2Volume, volID, resARN, volID, resARN)
	case "AwsEc2SecurityGroup":
		var sgID, sgName string
		if r.Details != nil && r.Details.AwsEc2SecurityGroup != nil {
			sgID = strings.TrimSpace(aws.ToString(r.Details.AwsEc2SecurityGroup.GroupId))
			sgName = strings.TrimSpace(aws.ToString(r.Details.AwsEc2SecurityGroup.GroupName))
		}
		sgID = firstNonBlankString(sgID, arnResourceTail(rawID, parsedARN, isARN, "security-group/"))
		return buildEntry(catalog.ResourceTypeEC2SecurityGroup, firstNonBlankString(sgID, rawID), resARN, sgID, resARN, sgName)
	case "AwsIamRole":
		var roleName, roleID string
		if r.Details != nil && r.Details.AwsIamRole != nil {
			roleName = strings.TrimSpace(aws.ToString(r.Details.AwsIamRole.RoleName))
			roleID = strings.TrimSpace(aws.ToString(r.Details.AwsIamRole.RoleId))
		}
		roleName = firstNonBlankString(roleName, arnResourceTail(rawID, parsedARN, isARN, "role/"))
		if roleName != "" {
			resARN = arnIfEmpty(resARN, resPartition, "", accountID, "iam", "role/"+strings.TrimLeft(roleName, "/"))
		}
		return buildEntry(catalog.ResourceTypeIAMRole, firstNonBlankString(resARN, roleID, roleName, rawID), resARN, resARN, roleName, roleID)
	case "AwsIamUser":
		var userName, userID string
		if r.Details != nil && r.Details.AwsIamUser != nil {
			userName = strings.TrimSpace(aws.ToString(r.Details.AwsIamUser.UserName))
			userID = strings.TrimSpace(aws.ToString(r.Details.AwsIamUser.UserId))
		}
		userName = firstNonBlankString(userName, arnResourceTail(rawID, parsedARN, isARN, "user/"))
		if userName != "" {
			resARN = arnIfEmpty(resARN, resPartition, "", accountID, "iam", "user/"+strings.TrimLeft(userName, "/"))
		}
		return buildEntry(catalog.ResourceTypeIAMUser, firstNonBlankString(resARN, userID, userName, rawID), resARN, resARN, userName, userID)
	case "AwsIamAccessKey":
		return mapSecurityHubAccessKeyResource(r, rawID, resARN, resPartition, accountID, isARN)
	case "AwsS3Bucket":
		var name string
		if r.Details != nil && r.Details.AwsS3Bucket != nil {
			name = strings.TrimSpace(aws.ToString(r.Details.AwsS3Bucket.Name))
		}
		name = firstNonBlankString(name, arnResourceTail(rawID, parsedARN, isARN, "/"))
		if resARN == "" && name != "" && resPartition != "" {
			resARN = fmt.Sprintf("arn:%s:s3:::%s", resPartition, name)
		}
		s3URI := ""
		if name != "" {
			s3URI = "s3://" + name
		}
		return buildEntry(catalog.ResourceTypeS3Bucket, firstNonBlankString(resARN, name, rawID), resARN, resARN, name, s3URI)
	case "AwsEksCluster":
		var name, detailARN string
		if r.Details != nil && r.Details.AwsEksCluster != nil {
			name = strings.TrimSpace(aws.ToString(r.Details.AwsEksCluster.Name))
			detailARN = strings.TrimSpace(aws.ToString(r.Details.AwsEksCluster.Arn))
		}
		resARN = firstNonBlankString(resARN, detailARN)
		name = firstNonBlankString(name, arnResourceTail(rawID, parsedARN, isARN, "cluster/"))
		resARN = arnIfEmpty(resARN, resPartition, resRegion, accountID, "eks", "cluster/"+name)
		return buildEntry(catalog.ResourceTypeEKSCluster, firstNonBlankString(resARN, name, rawID), resARN, resARN, name)
	case "AwsEcsCluster":
		var name, detailARN string
		if r.Details != nil && r.Details.AwsEcsCluster != nil {
			name = strings.TrimSpace(aws.ToString(r.Details.AwsEcsCluster.ClusterName))
			detailARN = strings.TrimSpace(aws.ToString(r.Details.AwsEcsCluster.ClusterArn))
		}
		resARN = firstNonBlankString(resARN, detailARN)
		name = firstNonBlankString(name, arnResourceTail(rawID, parsedARN, isARN, "cluster/"))
		return buildEntry(catalog.ResourceTypeECSCluster, firstNonBlankString(resARN, name, rawID), resARN, resARN, name)
	case "AwsEcsTask":
		var defARN string
		if r.Details != nil && r.Details.AwsEcsTask != nil {
			defARN = strings.TrimSpace(aws.ToString(r.Details.AwsEcsTask.TaskDefinitionArn))
		}
		return buildEntry(catalog.ResourceTypeECSTask, firstNonBlankString(resARN, rawID), resARN, resARN, defARN)
	case "AwsRdsDbInstance":
		var dbID, dbiResID string
		if r.Details != nil && r.Details.AwsRdsDbInstance != nil {
			dbID = strings.TrimSpace(aws.ToString(r.Details.AwsRdsDbInstance.DBInstanceIdentifier))
			dbiResID = strings.TrimSpace(aws.ToString(r.Details.AwsRdsDbInstance.DbiResourceId))
		}
		dbID = firstNonBlankString(dbID, arnResourceTail(rawID, parsedARN, isARN, "db:"))
		resARN = arnIfEmpty(resARN, resPartition, resRegion, accountID, "rds", "db:"+dbID)
		return buildEntry(catalog.ResourceTypeRDSDBInstance, firstNonBlankString(resARN, dbiResID, dbID, rawID), resARN, resARN, dbID, dbiResID)
	case "AwsRdsDbCluster":
		var clusterID, clusterResID string
		if r.Details != nil && r.Details.AwsRdsDbCluster != nil {
			clusterID = strings.TrimSpace(aws.ToString(r.Details.AwsRdsDbCluster.DbClusterIdentifier))
			clusterResID = strings.TrimSpace(aws.ToString(r.Details.AwsRdsDbCluster.DbClusterResourceId))
		}
		clusterID = firstNonBlankString(clusterID, arnResourceTail(rawID, parsedARN, isARN, "cluster:"))
		resARN = arnIfEmpty(resARN, resPartition, resRegion, accountID, "rds", "cluster:"+clusterID)
		return buildEntry(catalog.ResourceTypeRDSDBCluster, firstNonBlankString(resARN, clusterResID, clusterID, rawID), resARN, resARN, clusterID, clusterResID)
	case "AwsLambdaFunction":
		var fnName string
		if r.Details != nil && r.Details.AwsLambdaFunction != nil {
			fnName = strings.TrimSpace(aws.ToString(r.Details.AwsLambdaFunction.FunctionName))
		}
		fnName = firstNonBlankString(fnName, arnResourceTail(rawID, parsedARN, isARN, "function:"))
		resARN = arnIfEmpty(resARN, resPartition, resRegion, accountID, "lambda", "function:"+fnName)
		return buildEntry(catalog.ResourceTypeLambdaFunction, firstNonBlankString(resARN, fnName, rawID), resARN, resARN, fnName)
	case "AwsKmsKey":
		var keyID string
		if r.Details != nil && r.Details.AwsKmsKey != nil {
			keyID = strings.TrimSpace(aws.ToString(r.Details.AwsKmsKey.KeyId))
		}
		keyID = firstNonBlankString(keyID, arnResourceTail(rawID, parsedARN, isARN, "key/"))
		return buildEntry(catalog.ResourceTypeKMSKey, firstNonBlankString(keyID, resARN, rawID), resARN, resARN, keyID)
	case "AwsAccount":
		acctID := strings.TrimSpace(strings.TrimPrefix(rawID, "AWS::::Account:"))
		return buildEntry(catalog.ResourceTypeAWSAccount, firstNonBlankString(acctID, rawID), "", acctID, rawID)
	default:
		mappedType := firstNonBlankString(securityHubResourceTypeTable[rawType], rawType, catalog.ResourceTypeGeneric)
		tail := arnResourceTail(rawID, parsedARN, isARN, "")
		resID := firstNonBlankString(resARN, tail, rawID)
		return buildEntry(mappedType, resID, resARN, resID, resARN, tail)
	}
}

func mapSecurityHubAccessKeyResource(r securityhubtypes.Resource, rawID, resARN, partition, accountID string, isARN bool) (securityfindingv1.AffectedResource, *securityfindingv1.ActorSummary, bool) {
	var akID, pName, pID, pType, akAcct string
	if r.Details != nil && r.Details.AwsIamAccessKey != nil {
		ak := r.Details.AwsIamAccessKey
		akID = strings.TrimSpace(aws.ToString(ak.AccessKeyId))
		pName = strings.TrimSpace(aws.ToString(ak.PrincipalName))
		pID = strings.TrimSpace(aws.ToString(ak.PrincipalId))
		pType = strings.TrimSpace(aws.ToString(ak.PrincipalType))
		akAcct = strings.TrimSpace(aws.ToString(ak.AccountId))
	}
	if akID == "" && !isARN {
		akID = rawID
	}
	pARN := firstNonBlankString(resARN, iamPrincipalARNFromParts(pName, pID, pType, partition, firstNonBlankString(akAcct, accountID)))
	resType := catalog.ResourceTypeIAMPrincipal
	switch pType {
	case "IAMUser":
		resType = catalog.ResourceTypeIAMUser
	case "AssumedRole", "Role":
		resType = catalog.ResourceTypeIAMRole
	}
	var actor *securityfindingv1.ActorSummary
	if pARN != "" || akID != "" || pType != "" {
		actor = &securityfindingv1.ActorSummary{
			PrincipalARN:  strPtrIfNonEmpty(pARN),
			PrincipalType: strPtrIfNonEmpty(pType),
			AccessKeyID:   strPtrIfNonEmpty(akID),
		}
	}
	return securityfindingv1.AffectedResource{
		ResourceType:       strPtrIfNonEmpty(resType),
		ResourceID:         strPtrIfNonEmpty(firstNonBlankString(pARN, pID, pName, rawID)),
		ResourceARN:        strPtrIfNonEmpty(pARN),
		CorrelationAnchors: compactNonEmptyStrings(pARN, pName, pID, akID),
	}, actor, true
}

func arnIfEmpty(existing, partition, region, accountID, service, resourcePath string) string {
	if existing != "" || partition == "" || accountID == "" || resourcePath == "" {
		return existing
	}
	if service != "iam" && region == "" {
		return existing
	}
	return fmt.Sprintf("arn:%s:%s:%s:%s:%s", partition, service, region, accountID, resourcePath)
}

func parseOptionalARN(raw string) (awsarn.ARN, bool) {
	if !strings.HasPrefix(raw, "arn:") {
		return awsarn.ARN{}, false
	}
	parsed, err := awsarn.Parse(raw)
	if err != nil {
		return awsarn.ARN{}, false
	}
	return parsed, true
}

func arnResourceTail(rawID string, parsed awsarn.ARN, isARN bool, trimPrefix string) string {
	if !isARN {
		return rawID
	}
	res := parsed.Resource
	if trimPrefix != "" {
		if after, ok := strings.CutPrefix(res, trimPrefix); ok {
			return strings.TrimSpace(after)
		}
	}
	if idx := strings.LastIndexAny(res, "/:"); idx >= 0 && idx+1 < len(res) {
		return strings.TrimSpace(res[idx+1:])
	}
	return strings.TrimSpace(res)
}
