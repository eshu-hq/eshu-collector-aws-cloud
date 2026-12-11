// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsguardduty "github.com/aws/aws-sdk-go-v2/service/guardduty"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const guardDutyStatisticsMaxResults = 100

// guardDutySequenceAffectedResources extracts every participating resource from
// a GuardDuty AttackSequence finding (Service.Detection.Sequence.Resources),
// including nested EC2 instance UIDs and IAM instance profiles.
func guardDutySequenceAffectedResources(f guarddutytypes.Finding, partition, region, accountID string) []securityfindingv1.AffectedResource {
	if f.Service == nil || f.Service.Detection == nil || f.Service.Detection.Sequence == nil {
		return nil
	}
	seq := f.Service.Detection.Sequence
	if len(seq.Resources) == 0 {
		return nil
	}
	var out []securityfindingv1.AffectedResource
	for _, res := range seq.Resources {
		resPartition := firstNonBlankString(aws.ToString(res.CloudPartition), partition)
		resRegion := firstNonBlankString(aws.ToString(res.Region), region)
		resAccount := firstNonBlankString(aws.ToString(res.AccountId), accountID)
		out = appendGuardDutySequenceResource(out, res, resPartition, resRegion, resAccount)
	}
	return out
}

func appendGuardDutySequenceResource(
	dst []securityfindingv1.AffectedResource,
	res guarddutytypes.ResourceV2,
	partition, region, accountID string,
) []securityfindingv1.AffectedResource {
	uid := strings.TrimSpace(aws.ToString(res.Uid))
	name := strings.TrimSpace(aws.ToString(res.Name))
	var ec2UIDs []string

	switch res.ResourceType {
	case guarddutytypes.FindingResourceTypeEc2Instance:
		var platform string
		if res.Data != nil && res.Data.Ec2Instance != nil {
			platform = strings.TrimSpace(aws.ToString(res.Data.Ec2Instance.Platform))
			if prof := res.Data.Ec2Instance.IamInstanceProfile; prof != nil {
				dst = appendSequenceIAMInstanceProfile(dst, aws.ToString(prof.Arn), aws.ToString(prof.Id), "", partition, accountID)
			}
		}
		dst = appendSequenceEC2Instance(dst, uid, name, platform, partition, region, accountID)
	case guarddutytypes.FindingResourceTypeIamInstanceProfile:
		dst = appendSequenceIAMInstanceProfile(dst, uid, "", name, partition, accountID)
		if res.Data != nil && res.Data.IamInstanceProfile != nil {
			ec2UIDs = res.Data.IamInstanceProfile.Ec2InstanceUids
		}
	case guarddutytypes.FindingResourceTypeS3Bucket:
		arn := ""
		bucketName := name
		if strings.HasPrefix(uid, "arn:") {
			arn = uid
			if bucketName == "" {
				bucketName = s3BucketNameFromARN(uid)
			}
		} else if bucketName == "" {
			bucketName = uid
		}
		if arn == "" && bucketName != "" && partition != "" {
			arn = fmt.Sprintf("arn:%s:s3:::%s", partition, bucketName)
		}
		if resID := firstNonBlankString(arn, bucketName, uid); resID != "" {
			s3URI := ""
			if bucketName != "" {
				s3URI = "s3://" + bucketName
			}
			dst = appendAffectedResource(dst, catalog.ResourceTypeS3Bucket, resID, arn, arn, bucketName, s3URI, uid)
		}
	case guarddutytypes.FindingResourceTypeEksCluster:
		arn := ""
		if res.Data != nil && res.Data.EksCluster != nil {
			arn = strings.TrimSpace(aws.ToString(res.Data.EksCluster.Arn))
			ec2UIDs = res.Data.EksCluster.Ec2InstanceUids
		}
		if arn == "" && strings.HasPrefix(uid, "arn:") {
			arn = uid
		}
		clusterName := name
		if clusterName == "" && !strings.HasPrefix(uid, "arn:") {
			clusterName = uid
		}
		if arn == "" && clusterName != "" && partition != "" && region != "" && accountID != "" {
			arn = fmt.Sprintf("arn:%s:eks:%s:%s:cluster/%s", partition, region, accountID, clusterName)
		}
		if resID := firstNonBlankString(arn, clusterName, uid); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeEKSCluster, resID, arn, arn, clusterName, uid)
		}
	case guarddutytypes.FindingResourceTypeEcsCluster:
		if res.Data != nil && res.Data.EcsCluster != nil {
			ec2UIDs = res.Data.EcsCluster.Ec2InstanceUids
		}
		arn := ""
		clusterName := name
		if strings.HasPrefix(uid, "arn:") {
			arn = uid
		} else if clusterName == "" {
			clusterName = uid
		}
		if arn == "" && clusterName != "" && partition != "" && region != "" && accountID != "" {
			arn = fmt.Sprintf("arn:%s:ecs:%s:%s:cluster/%s", partition, region, accountID, clusterName)
		}
		if resID := firstNonBlankString(arn, clusterName, uid); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeECSCluster, resID, arn, arn, clusterName, uid)
		}
	case guarddutytypes.FindingResourceTypeEcsTask:
		arn := ""
		if strings.HasPrefix(uid, "arn:") {
			arn = uid
		}
		var defARN string
		if res.Data != nil && res.Data.EcsTask != nil {
			defARN = strings.TrimSpace(aws.ToString(res.Data.EcsTask.TaskDefinitionArn))
		}
		if resID := firstNonBlankString(arn, uid, name); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeECSTask, resID, arn, arn, uid, defARN)
		}
	case guarddutytypes.FindingResourceTypeAccessKey:
		dst = appendSequenceAccessKey(dst, uid, name, res.Data, partition, accountID)
	case guarddutytypes.FindingResourceTypeEc2NetworkInterface:
		if resID := firstNonBlankString(uid, name); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeEC2NetworkInterface, resID, arnIfPrefixed(uid), uid, name)
		}
	case guarddutytypes.FindingResourceTypeEc2Vpc:
		if res.Data != nil && res.Data.Ec2Vpc != nil {
			ec2UIDs = res.Data.Ec2Vpc.Ec2InstanceUids
		}
		if resID := firstNonBlankString(uid, name); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeEC2VPC, resID, arnIfPrefixed(uid), uid, name)
		}
	case guarddutytypes.FindingResourceTypeEc2Image:
		if res.Data != nil && res.Data.Ec2Image != nil {
			ec2UIDs = res.Data.Ec2Image.Ec2InstanceUids
		}
		if resID := firstNonBlankString(uid, name); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeEC2AMI, resID, arnIfPrefixed(uid), uid, name)
		}
	case guarddutytypes.FindingResourceTypeEc2LaunchTemplate:
		if res.Data != nil && res.Data.Ec2LaunchTemplate != nil {
			ec2UIDs = res.Data.Ec2LaunchTemplate.Ec2InstanceUids
		}
		if resID := firstNonBlankString(uid, name); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeEC2LaunchTemplate, resID, arnIfPrefixed(uid), uid, name)
		}
	case guarddutytypes.FindingResourceTypeAutoscalingAutoScalingGroup:
		if res.Data != nil && res.Data.AutoscalingAutoScalingGroup != nil {
			ec2UIDs = res.Data.AutoscalingAutoScalingGroup.Ec2InstanceUids
		}
		if resID := firstNonBlankString(uid, name); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeAutoScalingGroup, resID, arnIfPrefixed(uid), uid, name)
		}
	case guarddutytypes.FindingResourceTypeCloudformationStack:
		if res.Data != nil && res.Data.CloudformationStack != nil {
			ec2UIDs = res.Data.CloudformationStack.Ec2InstanceUids
		}
		if resID := firstNonBlankString(uid, name); resID != "" {
			dst = appendAffectedResource(dst, catalog.ResourceTypeCloudFormationStack, resID, arnIfPrefixed(uid), uid, name)
		}
	default:
		rawType := strings.TrimSpace(string(res.ResourceType))
		resID := firstNonBlankString(uid, name)
		if rawType != "" && resID != "" {
			normType := "aws_" + strings.ToLower(rawType)
			dst = appendAffectedResource(dst, normType, resID, arnIfPrefixed(uid), uid, name)
		}
	}

	for _, ec2UID := range ec2UIDs {
		dst = appendSequenceEC2Instance(dst, ec2UID, "", "", partition, region, accountID)
	}
	return dst
}

func appendSequenceEC2Instance(dst []securityfindingv1.AffectedResource, rawUID, name, platform, partition, region, accountID string) []securityfindingv1.AffectedResource {
	uid := strings.TrimSpace(rawUID)
	if uid == "" {
		return dst
	}
	id := uid
	arn := ""
	if strings.HasPrefix(uid, "arn:") {
		arn = uid
		if idx := strings.LastIndex(uid, ":instance/"); idx >= 0 {
			id = strings.TrimSpace(uid[idx+len(":instance/"):])
		}
	}
	if arn == "" && id != "" && partition != "" && region != "" && accountID != "" {
		arn = fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", partition, region, accountID, id)
	}
	entry := securityfindingv1.AffectedResource{
		ResourceType:       strPtrIfNonEmpty(catalog.ResourceTypeEC2Instance),
		ResourceID:         strPtrIfNonEmpty(firstNonBlankString(id, arn)),
		ResourceARN:        strPtrIfNonEmpty(arn),
		CorrelationAnchors: compactNonEmptyStrings(id, arn, name),
		Platform:           strPtrIfNonEmpty(platform),
	}
	return append(dst, entry)
}

func appendSequenceIAMInstanceProfile(dst []securityfindingv1.AffectedResource, rawUID, rawID, rawName, partition, accountID string) []securityfindingv1.AffectedResource {
	uid := strings.TrimSpace(rawUID)
	id := strings.TrimSpace(rawID)
	name := strings.TrimSpace(rawName)
	arn := ""
	if strings.HasPrefix(uid, "arn:") {
		arn = uid
	}
	if arn == "" && name != "" && partition != "" && accountID != "" {
		arn = fmt.Sprintf("arn:%s:iam::%s:instance-profile/%s", partition, accountID, strings.TrimLeft(name, "/"))
	}
	resID := firstNonBlankString(arn, uid, id, name)
	if resID == "" {
		return dst
	}
	return appendAffectedResource(dst, catalog.ResourceTypeIAMInstanceProfile, resID, arn, arn, uid, id, name)
}

func appendSequenceAccessKey(dst []securityfindingv1.AffectedResource, uid, name string, data *guarddutytypes.ResourceData, partition, accountID string) []securityfindingv1.AffectedResource {
	if data != nil && data.AccessKey != nil {
		ak := data.AccessKey
		userName := strings.TrimSpace(aws.ToString(ak.UserName))
		principalID := strings.TrimSpace(aws.ToString(ak.PrincipalId))
		userType := strings.TrimSpace(aws.ToString(ak.UserType))
		principalARN := iamPrincipalARNFromParts(userName, principalID, userType, partition, accountID)
		resType := catalog.ResourceTypeIAMPrincipal
		switch userType {
		case "IAMUser":
			resType = catalog.ResourceTypeIAMUser
		case "AssumedRole", "Role":
			resType = catalog.ResourceTypeIAMRole
		}
		if resID := firstNonBlankString(principalARN, principalID, userName, uid); resID != "" {
			return appendAffectedResource(dst, resType, resID, principalARN, principalARN, userName, principalID, uid)
		}
	}
	if resID := firstNonBlankString(uid, name); resID != "" {
		return appendAffectedResource(dst, catalog.ResourceTypeIAMPrincipal, resID, arnIfPrefixed(uid), uid, name)
	}
	return dst
}

func arnIfPrefixed(value string) string {
	if strings.HasPrefix(value, "arn:") {
		return value
	}
	return ""
}

func s3BucketNameFromARN(arn string) string {
	if idx := strings.LastIndex(arn, ":::"); idx >= 0 {
		rest := strings.TrimSpace(arn[idx+len(":::"):])
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			return rest[:slash]
		}
		return rest
	}
	return ""
}

// dedupeAndSortAffectedResources merges duplicate affected resources keyed by
// (resource_type, resource_id) and returns them in deterministic sorted order.
func dedupeAndSortAffectedResources(in []securityfindingv1.AffectedResource) []securityfindingv1.AffectedResource {
	if len(in) == 0 {
		return nil
	}
	type resKey struct {
		resType string
		resID   string
	}
	merged := make(map[resKey]*securityfindingv1.AffectedResource, len(in))
	for _, item := range in {
		rt := strings.TrimSpace(aws.ToString(item.ResourceType))
		rid := strings.TrimSpace(aws.ToString(item.ResourceID))
		rarn := strings.TrimSpace(aws.ToString(item.ResourceARN))
		if rt == "" && rid == "" && rarn == "" {
			continue
		}
		key := resKey{resType: rt, resID: firstNonBlankString(rid, rarn)}
		existing, ok := merged[key]
		if !ok {
			copied := securityfindingv1.AffectedResource{
				ResourceType:       strPtrIfNonEmpty(rt),
				ResourceID:         strPtrIfNonEmpty(firstNonBlankString(rid, rarn)),
				ResourceARN:        strPtrIfNonEmpty(rarn),
				CorrelationAnchors: compactNonEmptyStrings(item.CorrelationAnchors...),
				Platform:           strPtrIfNonEmpty(aws.ToString(item.Platform)),
				ImageDigest:        strPtrIfNonEmpty(aws.ToString(item.ImageDigest)),
				ImageTags:          compactNonEmptyStrings(item.ImageTags...),
				RepositoryName:     strPtrIfNonEmpty(aws.ToString(item.RepositoryName)),
			}
			merged[key] = &copied
			continue
		}
		if existing.ResourceARN == nil && rarn != "" {
			existing.ResourceARN = strPtrIfNonEmpty(rarn)
		}
		if existing.Platform == nil && item.Platform != nil {
			existing.Platform = strPtrIfNonEmpty(*item.Platform)
		}
		if existing.ImageDigest == nil && item.ImageDigest != nil {
			existing.ImageDigest = strPtrIfNonEmpty(*item.ImageDigest)
		}
		if existing.RepositoryName == nil && item.RepositoryName != nil {
			existing.RepositoryName = strPtrIfNonEmpty(*item.RepositoryName)
		}
		if len(item.CorrelationAnchors) > 0 {
			combined := make([]string, 0, len(existing.CorrelationAnchors)+len(item.CorrelationAnchors))
			combined = append(combined, existing.CorrelationAnchors...)
			combined = append(combined, item.CorrelationAnchors...)
			existing.CorrelationAnchors = compactNonEmptyStrings(combined...)
		}
		if len(item.ImageTags) > 0 {
			combined := make([]string, 0, len(existing.ImageTags)+len(item.ImageTags))
			combined = append(combined, existing.ImageTags...)
			combined = append(combined, item.ImageTags...)
			existing.ImageTags = compactNonEmptyStrings(combined...)
		}
	}
	out := make([]securityfindingv1.AffectedResource, 0, len(merged))
	for _, entry := range merged {
		out = append(out, *entry)
	}
	sort.Slice(out, func(i, j int) bool {
		ti, tj := aws.ToString(out[i].ResourceType), aws.ToString(out[j].ResourceType)
		if ti != tj {
			return ti < tj
		}
		idi, idj := aws.ToString(out[i].ResourceID), aws.ToString(out[j].ResourceID)
		if idi != idj {
			return idi < idj
		}
		return aws.ToString(out[i].ResourceARN) < aws.ToString(out[j].ResourceARN)
	})
	return out
}

// guardDutyArchivedFindingCounts queries GetFindingsStatistics grouped by
// FINDING_TYPE for archived findings (service.archived == "true") and returns
// a deterministic sorted slice of {"finding_type", "count"} objects so raw
// GuardDuty finding types never appear as JSON map keys. AccessDenied degrades
// cleanly to an optional permission-denied warning. The count is limited to
// the claim account, matching the findings the same detector emits.
func guardDutyArchivedFindingCounts(
	ctx context.Context,
	client *awsguardduty.Client,
	detectorID, accountID string,
) ([]map[string]any, int64, bool, []optionalDenial, error) {
	criterion := map[string]guarddutytypes.Condition{
		"service.archived": {Equals: []string{"true"}},
	}
	// AWS documents the accountId criterion under ListFindings;
	// GetFindingsStatistics shares the same FindingCriteria type, so the
	// criterion is sent here too. If GetFindingsStatistics rejects it as a
	// bad request, the archived count degrades to a warning below instead of
	// failing the read or falling back to an unscoped count.
	accountScoped := strings.TrimSpace(accountID) != ""
	if accountScoped {
		criterion["accountId"] = guardDutyAccountCondition(accountID)
	}
	out, err := client.GetFindingsStatistics(ctx, &awsguardduty.GetFindingsStatisticsInput{
		DetectorId:      aws.String(detectorID),
		FindingCriteria: &guarddutytypes.FindingCriteria{Criterion: criterion},
		GroupBy:         guarddutytypes.GroupByTypeFindingType,
		MaxResults:      aws.Int32(guardDutyStatisticsMaxResults),
		OrderBy:         guarddutytypes.OrderByDesc,
	})
	if err != nil {
		if code, denied := apiAccessDeniedCode(err); denied {
			return nil, 0, false, []optionalDenial{
				newPermissionDenial("GetFindingsStatistics", detectorID, "guardduty-archived-statistics-unavailable", code),
			}, nil
		}
		var badRequest *guarddutytypes.BadRequestException
		if accountScoped && errors.As(err, &badRequest) {
			return nil, 0, false, []optionalDenial{newArchivedStatisticsRejectedDenial(detectorID)}, nil
		}
		return nil, 0, false, nil, fmt.Errorf("guardduty get findings statistics: %w", err)
	}
	if out == nil || out.FindingStatistics == nil {
		return nil, 0, true, nil, nil
	}
	stats := out.FindingStatistics
	byType := make(map[string]int64, len(stats.GroupedByFindingType))
	var total int64
	for _, entry := range stats.GroupedByFindingType {
		count := int64(aws.ToInt32(entry.TotalFindings))
		if count < 0 {
			continue
		}
		total += count
		if ft := strings.TrimSpace(aws.ToString(entry.FindingType)); ft != "" {
			byType[ft] += count
		}
	}
	if len(stats.GroupedByFindingType) == 0 {
		for _, entry := range stats.GroupedBySeverity {
			if count := int64(aws.ToInt32(entry.TotalFindings)); count > 0 {
				total += count
			}
		}
	}
	if len(byType) == 0 {
		return nil, total, true, nil, nil
	}
	findingTypes := make([]string, 0, len(byType))
	for ft := range byType {
		findingTypes = append(findingTypes, ft)
	}
	sort.Strings(findingTypes)
	entries := make([]map[string]any, 0, len(findingTypes))
	for _, ft := range findingTypes {
		entries = append(entries, map[string]any{
			"finding_type": ft,
			"count":        byType[ft],
		})
	}
	return entries, total, true, nil, nil
}

// newArchivedStatisticsRejectedDenial reports that GetFindingsStatistics
// rejected the claim-account criterion. The archived count is omitted rather
// than read without the criterion, because an unscoped count would include
// member accounts under a delegated administrator. Findings are unaffected.
func newArchivedStatisticsRejectedDenial(detectorID string) optionalDenial {
	return optionalDenial{
		operation: "GetFindingsStatistics",
		resource:  detectorID,
		effect:    "guardduty-archived-statistics-rejected",
		message:   "GetFindingsStatistics rejected the accountId criterion for detector " + detectorID + "; archived finding count omitted",
		attributes: map[string]any{
			"error_code": "BadRequestException",
			"criterion":  "accountId",
		},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}
