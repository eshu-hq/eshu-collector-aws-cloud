// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsarn "github.com/aws/aws-sdk-go-v2/aws/arn"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const (
	inspector2MaxTitleRunes       = 256
	inspector2MaxFindingTypeRunes = 512
	inspector2MaxVulnIDRunes      = 64
)

func mapInspector2Finding(f inspectortypes.Finding, region string, identity VerifiedIdentity) (collector.SecurityFindingObservation, bool) {
	findingID := strings.TrimSpace(aws.ToString(f.FindingArn))
	if findingID == "" {
		return collector.SecurityFindingObservation{}, false
	}

	parsedARN, isARN := parseOptionalARN(findingID)
	findingARN := ""
	if isARN || strings.HasPrefix(findingID, "arn:") {
		findingARN = findingID
	}

	findingRegion := firstNonBlankString(inspector2FirstResourceRegion(f.Resources), parsedARN.Region, region)
	findingAccount := firstNonBlankString(aws.ToString(f.AwsAccountId), parsedARN.AccountID, identity.AccountID)
	partition := firstNonBlankString(inspector2FirstResourcePartition(f.Resources), parsedARN.Partition, identity.Partition, partitionForRegion(findingRegion))

	sevLabel, sevScore := inspector2SeverityLabelAndScore(f.Severity, f.InspectorScore)
	recordState, workflowStatus := inspector2RecordStateAndWorkflow(f.Status)

	return collector.SecurityFindingObservation{
		Boundary: collector.Boundary{
			AccountID:   findingAccount,
			Region:      findingRegion,
			ServiceKind: catalog.ServiceInspector2,
		},
		Provider:          "aws",
		SourceService:     catalog.ServiceInspector2,
		ProductName:       "Inspector",
		FindingID:         findingID,
		FindingARN:        findingARN,
		DedupKey:          findingID,
		Category:          securityfindingv1.CategoryVulnerability,
		FindingType:       inspector2FindingType(f),
		Title:             sanitizeBoundedText(aws.ToString(f.Title), inspector2MaxTitleRunes),
		SeverityScore:     sevScore,
		SeverityLabel:     sevLabel,
		RecordState:       recordState,
		WorkflowStatus:    workflowStatus,
		FirstSeenAt:       formatInspector2Timestamp(f.FirstObservedAt),
		LastSeenAt:        formatInspector2Timestamp(f.LastObservedAt, f.UpdatedAt),
		AffectedResources: inspector2AffectedResources(f.Resources, partition, findingRegion, findingAccount),
		ConsoleURL:        inspector2FindingConsoleURL(partition, findingRegion, findingARN),
		SourceRecordID:    findingID,
	}, true
}

func inspector2FirstResourceRegion(resources []inspectortypes.Resource) string {
	for _, r := range resources {
		if reg := strings.TrimSpace(aws.ToString(r.Region)); reg != "" {
			return reg
		}
	}
	return ""
}

func inspector2FirstResourcePartition(resources []inspectortypes.Resource) string {
	for _, r := range resources {
		if part := strings.TrimSpace(aws.ToString(r.Partition)); part != "" {
			return part
		}
	}
	return ""
}

func inspector2FindingType(f inspectortypes.Finding) string {
	base := strings.TrimSpace(string(f.Type))
	if f.PackageVulnerabilityDetails != nil {
		if vulnID := cleanInspector2VulnID(aws.ToString(f.PackageVulnerabilityDetails.VulnerabilityId)); vulnID != "" {
			if base != "" {
				return sanitizeBoundedText(base+"/"+vulnID, inspector2MaxFindingTypeRunes)
			}
			return sanitizeBoundedText(vulnID, inspector2MaxFindingTypeRunes)
		}
	}
	if f.CodeVulnerabilityDetails != nil && len(f.CodeVulnerabilityDetails.Cwes) > 0 {
		if cwe := cleanInspector2VulnID(f.CodeVulnerabilityDetails.Cwes[0]); cwe != "" && base != "" {
			return sanitizeBoundedText(base+"/"+cwe, inspector2MaxFindingTypeRunes)
		}
	}
	return sanitizeBoundedText(firstNonBlankString(base, "Inspector2Finding"), inspector2MaxFindingTypeRunes)
}

func cleanInspector2VulnID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len([]rune(trimmed)) > inspector2MaxVulnIDRunes {
		return ""
	}
	for _, r := range trimmed {
		isAlphaNum := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !isAlphaNum && r != '-' && r != '_' && r != '.' && r != ':' {
			return ""
		}
	}
	return trimmed
}

func inspector2SeverityLabelAndScore(sev inspectortypes.Severity, score *float64) (string, *float64) {
	normScore := normalizeGuardDutySeverityScore(score)
	normalized := strings.ToUpper(strings.TrimSpace(string(sev)))
	switch normalized {
	case securityfindingv1.SeverityLabelCritical,
		securityfindingv1.SeverityLabelHigh,
		securityfindingv1.SeverityLabelMedium,
		securityfindingv1.SeverityLabelLow,
		securityfindingv1.SeverityLabelInformational:
		return normalized, normScore
	case string(inspectortypes.SeverityUntriaged):
		return securityfindingv1.SeverityLabelInformational, normScore
	default:
		return guardDutySeverityLabel(score), normScore
	}
}

func inspector2RecordStateAndWorkflow(status inspectortypes.FindingStatus) (string, string) {
	switch status {
	case inspectortypes.FindingStatusSuppressed:
		return securityfindingv1.RecordStateArchived, securityfindingv1.WorkflowStatusSuppressed
	case inspectortypes.FindingStatusClosed:
		return securityfindingv1.RecordStateArchived, securityfindingv1.WorkflowStatusResolved
	default:
		return securityfindingv1.RecordStateActive, ""
	}
}

func formatInspector2Timestamp(candidates ...*time.Time) string {
	for _, ts := range candidates {
		if ts != nil && !ts.IsZero() {
			return ts.UTC().Format(time.RFC3339Nano)
		}
	}
	return ""
}

func inspector2FindingConsoleURL(partition, region, findingARN string) string {
	if region == "" || findingARN == "" {
		return ""
	}
	return fmt.Sprintf("https://%s.%s/inspector/v2/home?region=%s#/findings?findingArn=%s",
		url.PathEscape(region), consoleDomainForPartition(partition), url.QueryEscape(region), url.QueryEscape(findingARN))
}

func inspector2AffectedResources(resources []inspectortypes.Resource, partition, region, accountID string) []securityfindingv1.AffectedResource {
	if len(resources) == 0 {
		return nil
	}
	var out []securityfindingv1.AffectedResource
	for _, r := range resources {
		rawID := strings.TrimSpace(aws.ToString(r.Id))
		if rawID == "" {
			continue
		}
		resRegion := firstNonBlankString(aws.ToString(r.Region), region)
		resPartition := firstNonBlankString(aws.ToString(r.Partition), partition, partitionForRegion(resRegion))
		resAccount := firstNonBlankString(aws.ToString(r.ProviderAccountId), accountID)
		parsedARN, isARN := parseOptionalARN(rawID)
		resARN := ""
		if isARN {
			resARN = rawID
			resPartition = firstNonBlankString(parsedARN.Partition, resPartition)
			resRegion = firstNonBlankString(parsedARN.Region, resRegion)
			resAccount = firstNonBlankString(parsedARN.AccountID, resAccount)
		}

		switch r.Type {
		case inspectortypes.ResourceTypeAwsEc2Instance:
			instID := arnResourceTail(rawID, parsedARN, isARN, "instance/")
			resARN = arnIfEmpty(resARN, resPartition, resRegion, resAccount, "ec2", "instance/"+instID)
			out = appendAffectedResource(out, catalog.ResourceTypeEC2Instance, instID, resARN, instID, resARN)
		case inspectortypes.ResourceTypeAwsEcrContainerImage, inspectortypes.ResourceTypeAwsEcrRepository:
			out = appendInspector2ECRResource(out, r, rawID, resARN, parsedARN, isARN, resPartition, resRegion, resAccount)
		case inspectortypes.ResourceTypeAwsLambdaFunction:
			var fnName string
			if r.Details != nil && r.Details.AwsLambdaFunction != nil {
				fnName = strings.TrimSpace(aws.ToString(r.Details.AwsLambdaFunction.FunctionName))
			}
			if fnName == "" {
				tail := arnResourceTail(rawID, parsedARN, isARN, "function:")
				if idx := strings.IndexByte(tail, ':'); idx >= 0 {
					tail = strings.TrimSpace(tail[:idx])
				}
				fnName = tail
			}
			unqualifiedARN := arnIfEmpty("", resPartition, resRegion, resAccount, "lambda", "function:"+fnName)
			outARN := firstNonBlankString(unqualifiedARN, resARN)
			resID := firstNonBlankString(outARN, fnName, rawID)
			out = appendAffectedResource(out, catalog.ResourceTypeLambdaFunction, resID, outARN, outARN, fnName, rawID)
		default:
			mappedType := firstNonBlankString(string(r.Type), catalog.ResourceTypeGeneric)
			tail := arnResourceTail(rawID, parsedARN, isARN, "")
			resID := firstNonBlankString(resARN, tail, rawID)
			out = appendAffectedResource(out, mappedType, resID, resARN, resID, resARN, tail)
		}
	}
	return out
}

func appendInspector2ECRResource(
	out []securityfindingv1.AffectedResource,
	r inspectortypes.Resource,
	rawID, resARN string,
	parsedARN awsarn.ARN,
	isARN bool,
	partition, region, accountID string,
) []securityfindingv1.AffectedResource {
	var registry, repoName, imageHash string
	if r.Details != nil && r.Details.AwsEcrContainerImage != nil {
		img := r.Details.AwsEcrContainerImage
		registry = strings.TrimSpace(aws.ToString(img.Registry))
		repoName = strings.TrimSpace(aws.ToString(img.RepositoryName))
		imageHash = strings.TrimSpace(aws.ToString(img.ImageHash))
	}
	if isARN && parsedARN.Service == "ecr" {
		if registry == "" {
			registry = parsedARN.AccountID
		}
		if rest, ok := strings.CutPrefix(parsedARN.Resource, "repository/"); ok {
			repoPart, hashPart := splitECRRepoAndDigest(rest)
			if repoName == "" {
				repoName = repoPart
			}
			if imageHash == "" {
				imageHash = hashPart
			}
		}
	} else if !isARN {
		repoPart, hashPart := splitECRRepoAndDigest(rawID)
		if repoName == "" {
			repoName = repoPart
		}
		if imageHash == "" {
			imageHash = hashPart
		}
	}

	var repoARN string
	if repoName != "" {
		repoARN = arnIfEmpty("", partition, region, firstNonBlankString(registry, accountID), "ecr", "repository/"+repoName)
	} else if isARN && !strings.Contains(rawID, "/sha256:") && !strings.Contains(rawID, "@sha256:") {
		repoARN = rawID
	}

	var repoDigestRef string
	if repoARN != "" && imageHash != "" {
		repoDigestRef = repoARN + "@" + imageHash
	}
	resID := firstNonBlankString(repoARN, rawID, repoName)
	outARN := firstNonBlankString(repoARN, resARN)
	return appendAffectedResource(out, catalog.ResourceTypeECRRepository, resID, outARN, repoARN, rawID, repoName, imageHash, repoDigestRef)
}

func splitECRRepoAndDigest(raw string) (repo, digest string) {
	for _, sep := range []string{"/sha256:", "@sha256:"} {
		if idx := strings.Index(raw, sep); idx >= 0 {
			return strings.TrimSpace(raw[:idx]), "sha256:" + strings.TrimSpace(raw[idx+len(sep):])
		}
	}
	return strings.TrimSpace(raw), ""
}
