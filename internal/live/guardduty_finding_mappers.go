// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func guardDutyActionAndActor(f guarddutytypes.Finding, partition, accountID string) (string, *securityfindingv1.ActionSummary, *securityfindingv1.ActorSummary) {
	var actionType string
	var summary securityfindingv1.ActionSummary
	var actor securityfindingv1.ActorSummary
	var callerType string

	if f.Service != nil && f.Service.Action != nil {
		act := f.Service.Action
		actionType = strings.TrimSpace(aws.ToString(act.ActionType))
		switch {
		case act.AwsApiCallAction != nil:
			api := act.AwsApiCallAction
			summary.ServiceName = strPtrIfNonEmpty(aws.ToString(api.ServiceName))
			summary.Operation = strPtrIfNonEmpty(aws.ToString(api.Api))
			if api.DomainDetails != nil {
				summary.Domain = strPtrIfNonEmpty(aws.ToString(api.DomainDetails.Domain))
			}
			actor.UserAgent = strPtrIfNonEmpty(sanitizeBoundedText(aws.ToString(api.UserAgent), guardDutyMaxUserAgentRunes))
			callerType = strings.TrimSpace(aws.ToString(api.CallerType))
			applyGuardDutyRemoteIP(&actor, api.RemoteIpDetails)
		case act.NetworkConnectionAction != nil:
			netAct := act.NetworkConnectionAction
			summary.Direction = strPtrIfNonEmpty(aws.ToString(netAct.ConnectionDirection))
			summary.Protocol = strPtrIfNonEmpty(aws.ToString(netAct.Protocol))
			if netAct.Blocked != nil {
				b := *netAct.Blocked
				summary.Blocked = &b
			}
			if netAct.RemotePortDetails != nil && netAct.RemotePortDetails.Port != nil {
				p := int64(*netAct.RemotePortDetails.Port)
				summary.RemotePort = &p
			}
			applyGuardDutyRemoteIP(&actor, netAct.RemoteIpDetails)
		case act.DnsRequestAction != nil:
			dnsAct := act.DnsRequestAction
			summary.Domain = strPtrIfNonEmpty(firstNonBlankString(aws.ToString(dnsAct.Domain), aws.ToString(dnsAct.DomainWithSuffix)))
			summary.Protocol = strPtrIfNonEmpty(aws.ToString(dnsAct.Protocol))
			if dnsAct.Blocked != nil {
				b := *dnsAct.Blocked
				summary.Blocked = &b
			}
		case act.PortProbeAction != nil:
			probe := act.PortProbeAction
			if probe.Blocked != nil {
				b := *probe.Blocked
				summary.Blocked = &b
			}
			if len(probe.PortProbeDetails) > 0 {
				applyGuardDutyRemoteIP(&actor, probe.PortProbeDetails[0].RemoteIpDetails)
			}
		case act.KubernetesApiCallAction != nil:
			k8s := act.KubernetesApiCallAction
			summary.ServiceName = strPtrIfNonEmpty("eks")
			summary.Operation = strPtrIfNonEmpty(aws.ToString(k8s.Verb))
			actor.UserAgent = strPtrIfNonEmpty(sanitizeBoundedText(aws.ToString(k8s.UserAgent), guardDutyMaxUserAgentRunes))
			applyGuardDutyRemoteIP(&actor, k8s.RemoteIpDetails)
			if actor.RemoteIP == nil && len(k8s.SourceIps) > 0 {
				actor.RemoteIP = strPtrIfNonEmpty(k8s.SourceIps[0])
			}
		case act.RdsLoginAttemptAction != nil:
			summary.ServiceName = strPtrIfNonEmpty("rds")
			applyGuardDutyRemoteIP(&actor, act.RdsLoginAttemptAction.RemoteIpDetails)
		}
	}

	if f.Resource != nil && f.Resource.AccessKeyDetails != nil {
		ak := f.Resource.AccessKeyDetails
		actor.AccessKeyID = strPtrIfNonEmpty(aws.ToString(ak.AccessKeyId))
		actor.PrincipalType = strPtrIfNonEmpty(firstNonBlankString(aws.ToString(ak.UserType), callerType))
		actor.PrincipalARN = strPtrIfNonEmpty(guardDutyIAMPrincipalARN(ak, partition, accountID))
		applyGuardDutySessionIdentity(&actor, ak)
	} else if callerType != "" {
		actor.PrincipalType = strPtrIfNonEmpty(callerType)
	}

	var actionPtr *securityfindingv1.ActionSummary
	if summary.ServiceName != nil || summary.Operation != nil || summary.Direction != nil ||
		summary.Protocol != nil || summary.RemotePort != nil || summary.Domain != nil || summary.Blocked != nil {
		actionPtr = &summary
	}
	var actorPtr *securityfindingv1.ActorSummary
	if actor.PrincipalARN != nil || actor.PrincipalType != nil || actor.AccessKeyID != nil ||
		actor.PrincipalID != nil || actor.RoleSessionName != nil || actor.UserName != nil ||
		actor.RemoteIP != nil || actor.RemoteASN != nil || actor.RemoteCountry != nil || actor.UserAgent != nil {
		actorPtr = &actor
	}
	return actionType, actionPtr, actorPtr
}

func applyGuardDutyRemoteIP(actor *securityfindingv1.ActorSummary, ip *guarddutytypes.RemoteIpDetails) {
	if ip == nil {
		return
	}
	actor.RemoteIP = strPtrIfNonEmpty(firstNonBlankString(aws.ToString(ip.IpAddressV4), aws.ToString(ip.IpAddressV6)))
	if ip.Organization != nil {
		actor.RemoteASN = strPtrIfNonEmpty(aws.ToString(ip.Organization.Asn))
	}
	if ip.Country != nil {
		actor.RemoteCountry = strPtrIfNonEmpty(firstNonBlankString(aws.ToString(ip.Country.CountryCode), aws.ToString(ip.Country.CountryName)))
	}
}

func guardDutyIAMPrincipalARN(ak *guarddutytypes.AccessKeyDetails, partition, accountID string) string {
	if ak == nil {
		return ""
	}
	return iamPrincipalARNFromParts(aws.ToString(ak.UserName), aws.ToString(ak.PrincipalId), aws.ToString(ak.UserType), partition, accountID)
}

func iamPrincipalARNFromParts(rawUserName, rawPrincipalID, rawUserType, partition, accountID string) string {
	userName := strings.TrimSpace(rawUserName)
	principalID := strings.TrimSpace(rawPrincipalID)
	userType := strings.TrimSpace(rawUserType)
	if strings.HasPrefix(userName, "arn:") {
		return userName
	}
	if strings.HasPrefix(principalID, "arn:") {
		return principalID
	}
	if partition == "" || accountID == "" {
		return ""
	}
	trimmedName := strings.TrimLeft(userName, "/")
	switch userType {
	case "Root":
		return fmt.Sprintf("arn:%s:iam::%s:root", partition, accountID)
	case "IAMUser":
		if trimmedName != "" {
			return fmt.Sprintf("arn:%s:iam::%s:user/%s", partition, accountID, trimmedName)
		}
	case "AssumedRole", "Role":
		if trimmedName != "" {
			roleName := strings.TrimLeft(strings.TrimPrefix(trimmedName, "assumed-role/"), "/")
			if idx := strings.IndexByte(roleName, '/'); idx >= 0 {
				roleName = roleName[:idx]
			}
			if roleName != "" {
				return fmt.Sprintf("arn:%s:iam::%s:role/%s", partition, accountID, roleName)
			}
		}
	}
	return ""
}

func guardDutyAffectedResources(f guarddutytypes.Finding, partition, region, accountID string) []securityfindingv1.AffectedResource {
	var out []securityfindingv1.AffectedResource
	if res := f.Resource; res != nil {
		if res.InstanceDetails != nil {
			if id := strings.TrimSpace(aws.ToString(res.InstanceDetails.InstanceId)); id != "" {
				arn := ""
				if partition != "" && region != "" && accountID != "" {
					arn = fmt.Sprintf("arn:%s:ec2:%s:%s:instance/%s", partition, region, accountID, id)
				}
				out = appendAffectedResource(out, catalog.ResourceTypeEC2Instance, id, arn, id, arn)
			}
		}
		if res.AccessKeyDetails != nil {
			ak := res.AccessKeyDetails
			userName := strings.TrimSpace(aws.ToString(ak.UserName))
			principalID := strings.TrimSpace(aws.ToString(ak.PrincipalId))
			accessKeyID := strings.TrimSpace(aws.ToString(ak.AccessKeyId))
			principalARN := guardDutyIAMPrincipalARN(ak, partition, accountID)
			resType := catalog.ResourceTypeIAMPrincipal
			switch strings.TrimSpace(aws.ToString(ak.UserType)) {
			case "IAMUser":
				resType = catalog.ResourceTypeIAMUser
			case "AssumedRole", "Role":
				resType = catalog.ResourceTypeIAMRole
			}
			if resID := firstNonBlankString(principalARN, principalID, userName); resID != "" {
				out = appendAffectedResource(out, resType, resID, principalARN, principalARN, userName, principalID, accessKeyID)
			}
		}
		for _, b := range res.S3BucketDetails {
			name := strings.TrimSpace(aws.ToString(b.Name))
			arn := strings.TrimSpace(aws.ToString(b.Arn))
			if arn == "" && name != "" && partition != "" {
				arn = fmt.Sprintf("arn:%s:s3:::%s", partition, name)
			}
			if resID := firstNonBlankString(arn, name); resID != "" {
				s3URI := ""
				if name != "" {
					s3URI = "s3://" + name
				}
				out = appendAffectedResource(out, catalog.ResourceTypeS3Bucket, resID, arn, arn, name, s3URI)
			}
		}
		if res.EksClusterDetails != nil {
			arn := strings.TrimSpace(aws.ToString(res.EksClusterDetails.Arn))
			name := strings.TrimSpace(aws.ToString(res.EksClusterDetails.Name))
			if arn == "" && name != "" && partition != "" && region != "" && accountID != "" {
				arn = fmt.Sprintf("arn:%s:eks:%s:%s:cluster/%s", partition, region, accountID, name)
			}
			if resID := firstNonBlankString(arn, name); resID != "" {
				out = appendAffectedResource(out, catalog.ResourceTypeEKSCluster, resID, arn, arn, name)
			}
		}
		if res.EcsClusterDetails != nil {
			arn := strings.TrimSpace(aws.ToString(res.EcsClusterDetails.Arn))
			name := strings.TrimSpace(aws.ToString(res.EcsClusterDetails.Name))
			if arn == "" && name != "" && partition != "" && region != "" && accountID != "" {
				arn = fmt.Sprintf("arn:%s:ecs:%s:%s:cluster/%s", partition, region, accountID, name)
			}
			if resID := firstNonBlankString(arn, name); resID != "" {
				out = appendAffectedResource(out, catalog.ResourceTypeECSCluster, resID, arn, arn, name)
			}
			if res.EcsClusterDetails.TaskDetails != nil {
				taskARN := strings.TrimSpace(aws.ToString(res.EcsClusterDetails.TaskDetails.Arn))
				defARN := strings.TrimSpace(aws.ToString(res.EcsClusterDetails.TaskDetails.DefinitionArn))
				if taskARN != "" {
					out = appendAffectedResource(out, catalog.ResourceTypeECSTask, taskARN, taskARN, taskARN, defARN)
				}
			}
		}
		if res.RdsDbInstanceDetails != nil {
			rds := res.RdsDbInstanceDetails
			dbARN := strings.TrimSpace(aws.ToString(rds.DbInstanceArn))
			dbID := strings.TrimSpace(aws.ToString(rds.DbInstanceIdentifier))
			dbiResID := strings.TrimSpace(aws.ToString(rds.DbiResourceId))
			clusterID := strings.TrimSpace(aws.ToString(rds.DbClusterIdentifier))
			if dbARN == "" && dbID != "" && partition != "" && region != "" && accountID != "" {
				dbARN = fmt.Sprintf("arn:%s:rds:%s:%s:db:%s", partition, region, accountID, dbID)
			}
			if resID := firstNonBlankString(dbARN, dbiResID, dbID); resID != "" {
				out = appendAffectedResource(out, catalog.ResourceTypeRDSDBInstance, resID, dbARN, dbARN, dbID, dbiResID)
			}
			if clusterID != "" {
				clusterARN := ""
				if partition != "" && region != "" && accountID != "" {
					clusterARN = fmt.Sprintf("arn:%s:rds:%s:%s:cluster:%s", partition, region, accountID, clusterID)
				}
				if resID := firstNonBlankString(clusterARN, clusterID); resID != "" {
					out = appendAffectedResource(out, catalog.ResourceTypeRDSDBCluster, resID, clusterARN, clusterARN, clusterID)
				}
			}
		}
		if res.LambdaDetails != nil {
			fnARN := strings.TrimSpace(aws.ToString(res.LambdaDetails.FunctionArn))
			fnName := strings.TrimSpace(aws.ToString(res.LambdaDetails.FunctionName))
			if fnARN == "" && fnName != "" && partition != "" && region != "" && accountID != "" {
				fnARN = fmt.Sprintf("arn:%s:lambda:%s:%s:function:%s", partition, region, accountID, fnName)
			}
			if resID := firstNonBlankString(fnARN, fnName); resID != "" {
				out = appendAffectedResource(out, catalog.ResourceTypeLambdaFunction, resID, fnARN, fnARN, fnName)
			}
		}
		if res.EbsVolumeDetails != nil {
			for _, vol := range res.EbsVolumeDetails.ScannedVolumeDetails {
				volARN := strings.TrimSpace(aws.ToString(vol.VolumeArn))
				volID := volumeIDFromARN(volARN)
				if resID := firstNonBlankString(volID, volARN); resID != "" {
					out = appendAffectedResource(out, catalog.ResourceTypeEC2Volume, resID, volARN, volID, volARN)
				}
			}
		}
	}
	out = append(out, guardDutySequenceAffectedResources(f, partition, region, accountID)...)
	return dedupeAndSortAffectedResources(out)
}

func appendAffectedResource(dst []securityfindingv1.AffectedResource, resType, resID, resARN string, anchors ...string) []securityfindingv1.AffectedResource {
	entry := securityfindingv1.AffectedResource{
		ResourceType:       strPtrIfNonEmpty(resType),
		ResourceID:         strPtrIfNonEmpty(resID),
		ResourceARN:        strPtrIfNonEmpty(resARN),
		CorrelationAnchors: compactNonEmptyStrings(anchors...),
	}
	return append(dst, entry)
}

func volumeIDFromARN(arn string) string {
	if idx := strings.LastIndex(arn, ":volume/"); idx >= 0 {
		return strings.TrimSpace(arn[idx+len(":volume/"):])
	}
	return ""
}
