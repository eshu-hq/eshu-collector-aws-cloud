// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	securityhubtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func securityHubProductName(f securityhubtypes.AwsSecurityFinding, queryProduct string) string {
	var pfProduct string
	if len(f.ProductFields) > 0 {
		pfProduct = f.ProductFields["aws/securityhub/ProductName"]
	}
	return firstNonBlankString(pfProduct, aws.ToString(f.ProductName), securityHubProductFromARN(aws.ToString(f.ProductArn)), queryProduct)
}

func securityHubProductFromARN(productARN string) string {
	idx := strings.Index(productARN, ":product/")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(productARN[idx+len(":product/"):])
	switch rest {
	case "aws/guardduty":
		return "GuardDuty"
	case "aws/securityhub":
		return "Security Hub"
	case "aws/health":
		return "Health"
	case "aws/inspector":
		return "Inspector"
	case "aws/config":
		return "Config"
	case "aws/macie":
		return "Macie"
	case "aws/firewall-manager":
		return "Firewall Manager"
	case "aws/access-analyzer":
		return "IAM Access Analyzer"
	default:
		if slash := strings.LastIndexByte(rest, '/'); slash >= 0 && slash+1 < len(rest) {
			return rest[slash+1:]
		}
		return rest
	}
}

func securityHubFindingCategory(productName string) string {
	switch strings.ToLower(strings.TrimSpace(productName)) {
	case "guardduty", "amazon guardduty":
		return securityfindingv1.CategoryThreat
	case "inspector", "amazon inspector", "inspector2":
		return securityfindingv1.CategoryVulnerability
	case "health", "aws health":
		return securityfindingv1.CategoryHealth
	default:
		return securityfindingv1.CategoryPosture
	}
}

func securityHubSeverityLabelAndScore(sev *securityhubtypes.Severity) (string, *float64) {
	if sev == nil {
		return securityfindingv1.SeverityLabelInformational, nil
	}
	var scorePtr *float64
	if sev.Normalized != nil {
		score := float64(*sev.Normalized)
		if score < 0 {
			score = 0
		} else if score > 100 {
			score = 100
		}
		scorePtr = &score
	}
	label := strings.ToUpper(strings.TrimSpace(string(sev.Label)))
	switch label {
	case securityfindingv1.SeverityLabelCritical,
		securityfindingv1.SeverityLabelHigh,
		securityfindingv1.SeverityLabelMedium,
		securityfindingv1.SeverityLabelLow,
		securityfindingv1.SeverityLabelInformational:
		return label, scorePtr
	}
	if scorePtr != nil {
		switch {
		case *scorePtr >= 90:
			return securityfindingv1.SeverityLabelCritical, scorePtr
		case *scorePtr >= 70:
			return securityfindingv1.SeverityLabelHigh, scorePtr
		case *scorePtr >= 40:
			return securityfindingv1.SeverityLabelMedium, scorePtr
		case *scorePtr >= 1:
			return securityfindingv1.SeverityLabelLow, scorePtr
		}
	}
	return securityfindingv1.SeverityLabelInformational, scorePtr
}

func securityHubRecordState(state securityhubtypes.RecordState) string {
	if strings.EqualFold(strings.TrimSpace(string(state)), securityfindingv1.RecordStateArchived) {
		return securityfindingv1.RecordStateArchived
	}
	return securityfindingv1.RecordStateActive
}

func securityHubWorkflowStatus(f securityhubtypes.AwsSecurityFinding) string {
	if f.Workflow == nil {
		return ""
	}
	normalized := strings.ToUpper(strings.TrimSpace(string(f.Workflow.Status)))
	switch normalized {
	case securityfindingv1.WorkflowStatusNew,
		securityfindingv1.WorkflowStatusNotified,
		securityfindingv1.WorkflowStatusSuppressed,
		securityfindingv1.WorkflowStatusResolved:
		return normalized
	default:
		return ""
	}
}

func guardDutyDetectorIDFromFindingID(findingID string) string {
	idx := strings.Index(findingID, ":detector/")
	if idx < 0 {
		return ""
	}
	rest := findingID[idx+len(":detector/"):]
	end := strings.Index(rest, "/finding/")
	if end <= 0 {
		return ""
	}
	return strings.TrimSpace(rest[:end])
}

func securityHubFindingConsoleURL(partition, region, findingID string) string {
	if region == "" || findingID == "" {
		return ""
	}
	return fmt.Sprintf("https://%s.%s/securityhub/home?region=%s#/findings?search=%s",
		url.PathEscape(region), consoleDomainForPartition(partition), url.QueryEscape(region), url.QueryEscape("Id="+findingID))
}

func securityHubActionAndActor(f securityhubtypes.AwsSecurityFinding, _, _ string) (string, *securityfindingv1.ActionSummary, *securityfindingv1.ActorSummary) {
	if f.Action == nil {
		return "", nil, nil
	}
	act := f.Action
	actionType := strings.TrimSpace(aws.ToString(act.ActionType))
	var summary securityfindingv1.ActionSummary
	var actor securityfindingv1.ActorSummary

	switch {
	case act.AwsApiCallAction != nil:
		api := act.AwsApiCallAction
		summary.ServiceName = strPtrIfNonEmpty(aws.ToString(api.ServiceName))
		summary.Operation = strPtrIfNonEmpty(aws.ToString(api.Api))
		if api.DomainDetails != nil {
			summary.Domain = strPtrIfNonEmpty(aws.ToString(api.DomainDetails.Domain))
		}
		actor.PrincipalType = strPtrIfNonEmpty(aws.ToString(api.CallerType))
		applySecurityHubRemoteIP(&actor, api.RemoteIpDetails)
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
		applySecurityHubRemoteIP(&actor, netAct.RemoteIpDetails)
	case act.DnsRequestAction != nil:
		dnsAct := act.DnsRequestAction
		summary.Domain = strPtrIfNonEmpty(aws.ToString(dnsAct.Domain))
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
			applySecurityHubRemoteIP(&actor, probe.PortProbeDetails[0].RemoteIpDetails)
		}
	}

	var actionPtr *securityfindingv1.ActionSummary
	if summary.ServiceName != nil || summary.Operation != nil || summary.Direction != nil ||
		summary.Protocol != nil || summary.RemotePort != nil || summary.Domain != nil || summary.Blocked != nil {
		actionPtr = &summary
	}
	var actorPtr *securityfindingv1.ActorSummary
	if actor.PrincipalARN != nil || actor.PrincipalType != nil || actor.AccessKeyID != nil ||
		actor.RemoteIP != nil || actor.RemoteASN != nil || actor.RemoteCountry != nil || actor.UserAgent != nil {
		actorPtr = &actor
	}
	return actionType, actionPtr, actorPtr
}

func applySecurityHubRemoteIP(actor *securityfindingv1.ActorSummary, ip *securityhubtypes.ActionRemoteIpDetails) {
	if ip == nil {
		return
	}
	actor.RemoteIP = strPtrIfNonEmpty(aws.ToString(ip.IpAddressV4))
	if ip.Organization != nil && ip.Organization.Asn != nil {
		actor.RemoteASN = strPtrIfNonEmpty(fmt.Sprintf("%d", *ip.Organization.Asn))
	}
	if ip.Country != nil {
		actor.RemoteCountry = strPtrIfNonEmpty(firstNonBlankString(aws.ToString(ip.Country.CountryCode), aws.ToString(ip.Country.CountryName)))
	}
}
