// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	tatypes "github.com/aws/aws-sdk-go-v2/service/trustedadvisor/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const trustedAdvisorMaxNameRunes = 256

var securityHubControlIDPattern = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9]*\.[0-9]+)\b`)

func mapTrustedAdvisorCheck(rec tatypes.RecommendationSummary, controlRegion string, identity VerifiedIdentity) collector.TrustedAdvisorCheckObservation {
	accountID := strings.TrimSpace(identity.AccountID)
	partition := firstNonBlankString(identity.Partition, partitionForRegion(controlRegion))
	recID := strings.TrimSpace(aws.ToString(rec.Id))
	recARN := strings.TrimSpace(aws.ToString(rec.Arn))
	checkARN := strings.TrimSpace(aws.ToString(rec.CheckArn))

	checkID := firstNonBlankString(trustedAdvisorCheckIDFromARN(checkARN), recID, recARN)
	name := sanitizeBoundedText(firstNonBlankString(aws.ToString(rec.Name), checkID), trustedAdvisorMaxNameRunes)
	source := normalizeTrustedAdvisorSource(rec.Source)

	var errCount, warnCount, okCount, suppressedCount int64
	if rec.ResourcesAggregates != nil {
		errCount = clampNonNegativeInt64(rec.ResourcesAggregates.ErrorCount)
		warnCount = clampNonNegativeInt64(rec.ResourcesAggregates.WarningCount)
		okCount = clampNonNegativeInt64(rec.ResourcesAggregates.OkCount)
		suppressedCount = clampNonNegativeInt64(rec.ResourcesAggregates.ExcludedCount)
	}
	status := normalizeTrustedAdvisorCheckStatus(rec.Status, errCount, warnCount)
	pillars := normalizeTrustedAdvisorPillars(rec.Pillars)
	category := primaryTrustedAdvisorCategory(pillars)
	awsService := primaryTrustedAdvisorAWSService(rec.AwsServices)
	dedupKey := trustedAdvisorCheckDedupKey(accountID, source, checkID, checkARN, name)

	return collector.TrustedAdvisorCheckObservation{
		Boundary: collector.Boundary{
			AccountID:   accountID,
			Region:      controlRegion,
			ServiceKind: catalog.ServiceTrustedAdvisor,
		},
		Provider:          "aws",
		CheckID:           checkID,
		DedupKey:          dedupKey,
		Name:              name,
		Status:            status,
		Source:            source,
		ErrorCount:        errCount,
		WarningCount:      warnCount,
		OKCount:           okCount,
		SuppressedCount:   suppressedCount,
		RecommendationARN: recARN,
		AWSService:        awsService,
		Category:          category,
		Pillars:           pillars,
		LastUpdatedAt:     formatInspector2Timestamp(rec.LastUpdatedAt),
		ConsoleURL:        trustedAdvisorConsoleURL(partition, controlRegion, firstNonBlankString(recID, checkID)),
		SourceRecordID:    firstNonBlankString(recID, checkID),
	}
}

func mapTrustedAdvisorResource(
	res tatypes.RecommendationResourceSummary,
	check collector.TrustedAdvisorCheckObservation,
	controlRegion string,
	identity VerifiedIdentity,
) collector.TrustedAdvisorResourceObservation {
	accountID := firstNonBlankString(check.Boundary.AccountID, identity.AccountID)
	resID := firstNonBlankString(aws.ToString(res.Id), aws.ToString(res.Arn), aws.ToString(res.AwsResourceId))
	resRegion := strings.TrimSpace(aws.ToString(res.RegionCode))
	rawTarget := strings.TrimSpace(aws.ToString(res.AwsResourceId))

	norm := normalizeTrustedAdvisorTargetResource(rawTarget, check.AWSService, resRegion, identity)
	effectiveRegion := firstNonBlankString(norm.region, resRegion)
	boundaryRegion := firstNonBlankString(effectiveRegion, controlRegion)

	exclStatus, isExcluded := normalizeTrustedAdvisorExclusion(res.ExclusionStatus)
	sanitizedMeta := collector.SanitizeTrustedAdvisorMetadata(res.Metadata)

	anchors := append([]string(nil), norm.anchors...)
	if zoneName := sanitizedMeta["zone_name"]; zoneName != "" {
		anchors = append(anchors, zoneName)
	}
	anchors = compactNonEmptyStrings(anchors...)

	dedupKey := trustedAdvisorResourceDedupKey(
		accountID,
		effectiveRegion,
		check,
		resID,
		norm.resourceARN,
		norm.targetResourceID,
		res.Metadata,
	)

	return collector.TrustedAdvisorResourceObservation{
		Boundary: collector.Boundary{
			AccountID:   accountID,
			Region:      boundaryRegion,
			ServiceKind: catalog.ServiceTrustedAdvisor,
		},
		Provider:           "aws",
		CheckID:            check.CheckID,
		ResourceID:         resID,
		DedupKey:           dedupKey,
		Status:             normalizeTrustedAdvisorResourceStatus(res.Status),
		Region:             effectiveRegion,
		RecommendationARN:  firstNonBlankString(aws.ToString(res.RecommendationArn), check.RecommendationARN),
		Source:             check.Source,
		AWSService:         check.AWSService,
		ResourceType:       norm.resourceType,
		ResourceARN:        norm.resourceARN,
		TargetResourceID:   norm.targetResourceID,
		ExclusionStatus:    exclStatus,
		IsExcluded:         isExcluded,
		CorrelationAnchors: anchors,
		Metadata:           sanitizedMeta,
		LastUpdatedAt:      formatInspector2Timestamp(res.LastUpdatedAt),
		SourceRecordID:     resID,
	}
}

func normalizeTrustedAdvisorSource(raw tatypes.RecommendationSource) string {
	switch strings.ToLower(strings.TrimSpace(string(raw))) {
	case securityfindingv1.TrustedAdvisorSourceTACheck:
		return securityfindingv1.TrustedAdvisorSourceTACheck
	case securityfindingv1.TrustedAdvisorSourceSecurityHub:
		return securityfindingv1.TrustedAdvisorSourceSecurityHub
	case securityfindingv1.TrustedAdvisorSourceRDS:
		return securityfindingv1.TrustedAdvisorSourceRDS
	case securityfindingv1.TrustedAdvisorSourceWellArchitected:
		return securityfindingv1.TrustedAdvisorSourceWellArchitected
	case securityfindingv1.TrustedAdvisorSourceComputeOptimizer:
		return securityfindingv1.TrustedAdvisorSourceComputeOptimizer
	case securityfindingv1.TrustedAdvisorSourceCostOptimizationHub:
		return securityfindingv1.TrustedAdvisorSourceCostOptimizationHub
	default:
		return securityfindingv1.TrustedAdvisorSourceOther
	}
}

func normalizeTrustedAdvisorCheckStatus(raw tatypes.RecommendationStatus, errCount, warnCount int64) string {
	switch strings.ToLower(strings.TrimSpace(string(raw))) {
	case "error":
		return securityfindingv1.TrustedAdvisorStatusError
	case "warning":
		return securityfindingv1.TrustedAdvisorStatusWarning
	case "ok":
		return securityfindingv1.TrustedAdvisorStatusOK
	default:
		switch {
		case errCount > 0:
			return securityfindingv1.TrustedAdvisorStatusError
		case warnCount > 0:
			return securityfindingv1.TrustedAdvisorStatusWarning
		default:
			return securityfindingv1.TrustedAdvisorStatusOK
		}
	}
}

func normalizeTrustedAdvisorResourceStatus(raw tatypes.ResourceStatus) string {
	switch strings.ToLower(strings.TrimSpace(string(raw))) {
	case "error":
		return securityfindingv1.TrustedAdvisorStatusError
	case "warning":
		return securityfindingv1.TrustedAdvisorStatusWarning
	default:
		return securityfindingv1.TrustedAdvisorStatusOK
	}
}

func normalizeTrustedAdvisorExclusion(raw tatypes.ExclusionStatus) (string, *bool) {
	switch strings.ToLower(strings.TrimSpace(string(raw))) {
	case "excluded":
		v := true
		return "EXCLUDED", &v
	case "included":
		v := false
		return "INCLUDED", &v
	default:
		return "", nil
	}
}

func normalizeTrustedAdvisorPillars(pillars []tatypes.RecommendationPillar) []string {
	if len(pillars) == 0 {
		return nil
	}
	raw := make([]string, 0, len(pillars))
	for _, p := range pillars {
		if norm := strings.ToLower(strings.TrimSpace(string(p))); norm != "" {
			raw = append(raw, norm)
		}
	}
	return compactNonEmptyStrings(raw...)
}

func primaryTrustedAdvisorCategory(pillars []string) string {
	for _, preferred := range []string{"security", "fault_tolerance", "operational_excellence", "performance", "service_limits"} {
		for _, p := range pillars {
			if p == preferred {
				return p
			}
		}
	}
	if len(pillars) > 0 {
		return pillars[0]
	}
	return ""
}

func primaryTrustedAdvisorAWSService(services []string) string {
	for _, s := range services {
		if trimmed := strings.ToLower(strings.TrimSpace(s)); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func trustedAdvisorCheckIDFromARN(checkARN string) string {
	if idx := strings.LastIndex(checkARN, ":check/"); idx >= 0 {
		return strings.TrimSpace(checkARN[idx+len(":check/"):])
	}
	return ""
}

func securityHubCanonicalControlID(checkID, checkARN, name string) string {
	for _, candidate := range []string{checkID, trustedAdvisorCheckIDFromARN(checkARN), name} {
		trimmed := strings.TrimSpace(candidate)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		for _, prefix := range []string{"security-hub-", "securityhub-"} {
			if strings.HasPrefix(lower, prefix) {
				trimmed = strings.TrimSpace(trimmed[len(prefix):])
				break
			}
		}
		if m := securityHubControlIDPattern.FindStringSubmatch(trimmed); len(m) == 2 {
			return m[1]
		}
	}
	return strings.TrimSpace(checkID)
}

func trustedAdvisorCheckDedupKey(accountID, source, checkID, checkARN, name string) string {
	if source == securityfindingv1.TrustedAdvisorSourceSecurityHub {
		controlID := securityHubCanonicalControlID(checkID, checkARN, name)
		return fmt.Sprintf("aws:securityhub:%s:control:%s", accountID, controlID)
	}
	return fmt.Sprintf("aws:%s:%s:%s", accountID, source, checkID)
}

func trustedAdvisorResourceDedupKey(
	accountID, region string,
	check collector.TrustedAdvisorCheckObservation,
	resourceID, resourceARN, targetResourceID string,
	rawMetadata map[string]string,
) string {
	targetRef := firstNonBlankString(resourceARN, targetResourceID, resourceID)
	if check.Source == securityfindingv1.TrustedAdvisorSourceSecurityHub {
		if findingARN := extractSecurityHubFindingARN(rawMetadata); findingARN != "" {
			return findingARN
		}
		controlID := securityHubCanonicalControlID(check.CheckID, "", check.Name)
		dedupRegion := firstNonBlankString(region, "global")
		return fmt.Sprintf("aws:securityhub:%s:%s:control:%s:%s", accountID, dedupRegion, controlID, targetRef)
	}
	return fmt.Sprintf("aws:%s:%s:%s", accountID, check.CheckID, targetRef)
}

func extractSecurityHubFindingARN(rawMetadata map[string]string) string {
	for k, v := range rawMetadata {
		normKey := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(k), " ", "_"), "-", "_"))
		switch normKey {
		case "finding_arn", "findingarn", "security_hub_finding_arn", "finding_id":
			val := strings.TrimSpace(v)
			if parsed, ok := parseOptionalARN(val); ok && parsed.Service == "securityhub" {
				return val
			}
		}
	}
	return ""
}

func trustedAdvisorConsoleURL(partition, region, recID string) string {
	if region == "" || recID == "" {
		return ""
	}
	return fmt.Sprintf("https://%s.%s/trustedadvisor/home?region=%s#/recommendations/%s",
		url.PathEscape(region), consoleDomainForPartition(partition), url.QueryEscape(region), url.PathEscape(recID))
}

func clampNonNegativeInt64(p *int64) int64 {
	if p == nil || *p < 0 {
		return 0
	}
	return *p
}

func appendRecordTrustedAdvisorObservations(
	checks *[]collector.TrustedAdvisorCheckObservation,
	resources *[]collector.TrustedAdvisorResourceObservation,
	item collector.Record,
	accountID string,
) {
	for _, check := range item.TrustedAdvisorChecks {
		check.Boundary.AccountID = accountID
		*checks = append(*checks, check)
	}
	for _, res := range item.TrustedAdvisorResources {
		res.Boundary.AccountID = accountID
		*resources = append(*resources, res)
	}
}
