// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"math"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsguardduty "github.com/aws/aws-sdk-go-v2/service/guardduty"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const (
	guardDutyListFindingsPageSize = 50
	guardDutyGetFindingsBatchSize = 50
	guardDutyMaxTitleRunes        = 256
	guardDutyMaxUserAgentRunes    = 512
)

func configureGuardDutyLoader(registry map[string]Loader, cfg Config, now func() time.Time) map[string]Loader {
	if !slices.Contains(cfg.Services, "guardduty") {
		return registry
	}
	selected := make(map[string]Loader, len(registry))
	for name, load := range registry {
		selected[name] = load
	}
	findingsCfg := cfg.GuardDutyFindings
	selected["guardduty"] = func(ctx context.Context, awsCfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		return listGuardDutyWithConfig(ctx, awsCfg, identity, findingsCfg, now())
	}
	return selected
}

func appendRecordSecurityFindings(dst []collector.SecurityFindingObservation, src []collector.SecurityFindingObservation, accountID string) []collector.SecurityFindingObservation {
	for _, finding := range src {
		finding.Boundary.AccountID = accountID
		dst = append(dst, finding)
	}
	return dst
}

func guardDutyDetectorFindings(
	ctx context.Context,
	client *awsguardduty.Client,
	detectorID, region string,
	identity VerifiedIdentity,
	cfg GuardDutyFindingsConfig,
	now time.Time,
) ([]collector.SecurityFindingObservation, []optionalDenial, error) {
	maxFindings := cfg.MaxFindings
	if maxFindings <= 0 {
		maxFindings = defaultGuardDutyMaxFindings
	}
	criteria := guardDutyFindingCriteria(cfg, now)
	sortCriteria := &guarddutytypes.SortCriteria{
		AttributeName: aws.String("updatedAt"),
		OrderBy:       guarddutytypes.OrderByDesc,
	}

	var denials []optionalDenial
	var findingIDs []string
	seenIDs := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	var nextToken *string
	var capped bool

	for pages := 0; ; pages++ {
		if pages >= maxLivePaginationPages {
			denials = append(denials, newPaginationTruncatedDenial("ListFindings", detectorID, maxLivePaginationPages))
			break
		}
		remaining := maxFindings - len(findingIDs)
		if remaining <= 0 {
			break
		}
		pageSize := int32(guardDutyListFindingsPageSize)
		if remaining < guardDutyListFindingsPageSize {
			pageSize = int32(remaining + 1)
		}
		out, err := client.ListFindings(ctx, &awsguardduty.ListFindingsInput{
			DetectorId:      aws.String(detectorID),
			FindingCriteria: criteria,
			SortCriteria:    sortCriteria,
			MaxResults:      aws.Int32(pageSize),
			NextToken:       nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("ListFindings", detectorID, "guardduty-findings-unavailable", code))
				return nil, denials, nil
			}
			return nil, nil, fmt.Errorf("guardduty list findings: %w", err)
		}
		for _, rawID := range out.FindingIds {
			id := strings.TrimSpace(rawID)
			if id == "" {
				continue
			}
			if _, dup := seenIDs[id]; dup {
				continue
			}
			if len(findingIDs) >= maxFindings {
				capped = true
				break
			}
			seenIDs[id] = struct{}{}
			findingIDs = append(findingIDs, id)
		}
		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if capped {
			break
		}
		if len(findingIDs) >= maxFindings {
			if token != "" {
				capped = true
			}
			break
		}
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			denials = append(denials, newPaginationTokenCycleDenial("ListFindings", detectorID))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}

	if capped {
		denials = append(denials, optionalDenial{
			operation:   "ListFindings",
			resource:    detectorID,
			effect:      "guardduty-findings-cap-truncated",
			message:     fmt.Sprintf("ListFindings capped at %d finding(s) for %s; remaining findings omitted", maxFindings, detectorID),
			attributes:  map[string]any{"finding_limit": maxFindings},
			warningKind: awsv1.WarningKindLoaderFailed,
			errorClass:  awsv1.ErrorClassLoaderError,
		})
	}
	if len(findingIDs) == 0 {
		return nil, denials, nil
	}

	findings := make([]collector.SecurityFindingObservation, 0, len(findingIDs))
	seenDedup := make(map[string]struct{}, len(findingIDs))
	for start := 0; start < len(findingIDs); start += guardDutyGetFindingsBatchSize {
		end := min(start+guardDutyGetFindingsBatchSize, len(findingIDs))
		out, err := client.GetFindings(ctx, &awsguardduty.GetFindingsInput{
			DetectorId:   aws.String(detectorID),
			FindingIds:   findingIDs[start:end],
			SortCriteria: sortCriteria,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("GetFindings", detectorID, "guardduty-findings-unavailable", code))
				break
			}
			return nil, nil, fmt.Errorf("guardduty get findings: %w", err)
		}
		for _, item := range out.Findings {
			if cfg.MinSeverity != nil && item.Severity != nil && *item.Severity < *cfg.MinSeverity {
				continue
			}
			mapped, ok := mapGuardDutyFinding(item, detectorID, region, identity)
			if !ok {
				continue
			}
			if _, dup := seenDedup[mapped.DedupKey]; dup {
				continue
			}
			seenDedup[mapped.DedupKey] = struct{}{}
			findings = append(findings, mapped)
		}
	}
	return findings, denials, nil
}

func guardDutyFindingCriteria(cfg GuardDutyFindingsConfig, now time.Time) *guarddutytypes.FindingCriteria {
	criterion := map[string]guarddutytypes.Condition{
		"service.archived": {Equals: []string{"false"}},
	}
	if cfg.MinSeverity != nil && *cfg.MinSeverity > 0 {
		floor := int64(math.Floor(*cfg.MinSeverity))
		criterion["severity"] = guarddutytypes.Condition{GreaterThanOrEqual: aws.Int64(floor)}
	}
	if cfg.LookbackDays > 0 {
		cutoff := now.UTC().Add(-time.Duration(cfg.LookbackDays) * 24 * time.Hour).UnixMilli()
		criterion["updatedAt"] = guarddutytypes.Condition{GreaterThanOrEqual: aws.Int64(cutoff)}
	}
	return &guarddutytypes.FindingCriteria{Criterion: criterion}
}

func mapGuardDutyFinding(f guarddutytypes.Finding, detectorID, region string, identity VerifiedIdentity) (collector.SecurityFindingObservation, bool) {
	findingID := strings.TrimSpace(aws.ToString(f.Id))
	findingType := strings.TrimSpace(aws.ToString(f.Type))
	if findingID == "" || findingType == "" {
		return collector.SecurityFindingObservation{}, false
	}

	findingRegion := firstNonBlankString(aws.ToString(f.Region), region)
	findingAccount := firstNonBlankString(aws.ToString(f.AccountId), identity.AccountID)
	partition := firstNonBlankString(aws.ToString(f.Partition), identity.Partition, partitionForRegion(findingRegion))
	findingARN := strings.TrimSpace(aws.ToString(f.Arn))
	dedupKey := findingARN
	if dedupKey == "" && partition != "" && findingRegion != "" && findingAccount != "" && detectorID != "" {
		dedupKey = fmt.Sprintf("arn:%s:guardduty:%s:%s:detector/%s/finding/%s", partition, findingRegion, findingAccount, detectorID, findingID)
	}
	if dedupKey == "" {
		dedupKey = findingID
	}

	effectiveDetectorID := detectorID
	recordState := securityfindingv1.RecordStateActive
	var eventCount *int64
	var firstSeenPtr, lastSeenPtr *string
	if f.Service != nil {
		effectiveDetectorID = firstNonBlankString(aws.ToString(f.Service.DetectorId), detectorID)
		if aws.ToBool(f.Service.Archived) {
			recordState = securityfindingv1.RecordStateArchived
		}
		if f.Service.Count != nil && *f.Service.Count >= 0 {
			c := int64(*f.Service.Count)
			eventCount = &c
		}
		firstSeenPtr = f.Service.EventFirstSeen
		lastSeenPtr = f.Service.EventLastSeen
	}

	var score *float64
	if f.Severity != nil && !math.IsNaN(*f.Severity) && !math.IsInf(*f.Severity, 0) && *f.Severity >= 0 && *f.Severity <= 100 {
		v := *f.Severity
		score = &v
	}

	actionType, actionSummary, actorSummary := guardDutyActionAndActor(f, partition, findingAccount)
	return collector.SecurityFindingObservation{
		Boundary: collector.Boundary{
			AccountID:   findingAccount,
			Region:      findingRegion,
			ServiceKind: catalog.ServiceGuardDuty,
		},
		Provider:          "aws",
		SourceService:     catalog.ServiceGuardDuty,
		ProductName:       "GuardDuty",
		FindingID:         findingID,
		FindingARN:        findingARN,
		DetectorID:        effectiveDetectorID,
		DedupKey:          dedupKey,
		Category:          securityfindingv1.CategoryThreat,
		FindingType:       findingType,
		Title:             sanitizeBoundedText(aws.ToString(f.Title), guardDutyMaxTitleRunes),
		SeverityScore:     score,
		SeverityLabel:     guardDutySeverityLabel(f.Severity),
		RecordState:       recordState,
		FirstSeenAt:       normalizeGuardDutyTimestamp(firstSeenPtr, f.CreatedAt),
		LastSeenAt:        normalizeGuardDutyTimestamp(lastSeenPtr, f.UpdatedAt),
		EventCount:        eventCount,
		ActionType:        actionType,
		ActionSummary:     actionSummary,
		ActorSummary:      actorSummary,
		AffectedResources: guardDutyAffectedResources(f, partition, findingRegion, findingAccount),
		ConsoleURL:        guardDutyFindingConsoleURL(partition, findingRegion, findingID),
		SourceRecordID:    findingID,
	}, true
}

func guardDutySeverityLabel(score *float64) string {
	if score == nil || math.IsNaN(*score) || math.IsInf(*score, 0) {
		return securityfindingv1.SeverityLabelInformational
	}
	s := *score
	switch {
	case s >= 9.0:
		return securityfindingv1.SeverityLabelCritical
	case s >= 7.0:
		return securityfindingv1.SeverityLabelHigh
	case s >= 4.0:
		return securityfindingv1.SeverityLabelMedium
	case s >= 0.1:
		return securityfindingv1.SeverityLabelLow
	default:
		return securityfindingv1.SeverityLabelInformational
	}
}

func guardDutyFindingConsoleURL(partition, region, findingID string) string {
	if region == "" || findingID == "" {
		return ""
	}
	domain := "console.aws.amazon.com"
	switch partition {
	case "aws-us-gov":
		domain = "console.amazonaws-us-gov.com"
	case "aws-cn":
		domain = "console.amazonaws.cn"
	}
	return fmt.Sprintf("https://%s.%s/guardduty/home?region=%s#/findings?search=%s",
		url.PathEscape(region), domain, url.QueryEscape(region), url.QueryEscape("id="+findingID))
}

func normalizeGuardDutyTimestamp(candidates ...*string) string {
	for _, c := range candidates {
		if c == nil {
			continue
		}
		raw := strings.TrimSpace(*c)
		if raw == "" {
			continue
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999999"} {
			if parsed, err := time.Parse(layout, raw); err == nil {
				return parsed.UTC().Format(time.RFC3339Nano)
			}
		}
	}
	return ""
}

func sanitizeBoundedText(raw string, maxRunes int) string {
	cleaned := strings.Join(strings.FieldsFunc(raw, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}), " ")
	runes := []rune(cleaned)
	if len(runes) <= maxRunes {
		return cleaned
	}
	return strings.TrimSpace(string(runes[:maxRunes]))
}

func strPtrIfNonEmpty(s string) *string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}
