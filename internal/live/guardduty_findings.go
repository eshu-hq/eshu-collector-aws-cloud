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
	"sync"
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

type findingBudget struct {
	mu        sync.Mutex
	limit     int
	remaining int
}

func newFindingBudget(disabled bool, maxFindings, defaultLimit int) *findingBudget {
	if disabled {
		return &findingBudget{}
	}
	limit := maxFindings
	if limit <= 0 {
		limit = defaultLimit
	}
	return &findingBudget{limit: limit, remaining: limit}
}

func newGuardDutyFindingBudget(cfg GuardDutyFindingsConfig) *findingBudget {
	return newFindingBudget(cfg.FindingsDisabled, cfg.MaxFindings, defaultGuardDutyMaxFindings)
}

func (b *findingBudget) snapshot() (limit, remaining int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.limit, b.remaining
}

func (b *findingBudget) consume(n int) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.remaining -= n
	if b.remaining < 0 {
		b.remaining = 0
	}
}

// fork returns a private copy of the budget for one loader invocation. The
// invocation spends from the copy and commits it only when the whole read
// succeeds, so a failed attempt that the end-of-pass retry repeats never
// leaves the claim-wide budget partly consumed.
func (b *findingBudget) fork() *findingBudget {
	limit, remaining := b.snapshot()
	return &findingBudget{limit: limit, remaining: remaining}
}

// commit charges the claim-wide budget for everything a forked invocation
// spent.
func (b *findingBudget) commit(child *findingBudget) {
	_, spentTo := child.snapshot()
	_, before := b.snapshot()
	b.consume(before - spentTo)
}

func configureFindingLoader(registry map[string]Loader, services []string, service string, load Loader) map[string]Loader {
	if !slices.Contains(services, service) {
		return registry
	}
	selected := make(map[string]Loader, len(registry))
	for name, existing := range registry {
		selected[name] = existing
	}
	selected[service] = load
	return selected
}

func configureGuardDutyLoader(registry map[string]Loader, cfg Config, now func() time.Time) map[string]Loader {
	findingsCfg := cfg.GuardDutyFindings
	budget := newGuardDutyFindingBudget(findingsCfg)
	return configureFindingLoader(registry, cfg.Services, "guardduty", func(ctx context.Context, awsCfg aws.Config, identity VerifiedIdentity) ([]collector.Record, error) {
		return listGuardDutyWithBudget(ctx, awsCfg, identity, findingsCfg, budget, now())
	})
}

// appendRecordSecurityFindings fans loader findings into dst under the claim
// account. A blank boundary account takes the claim account. A boundary
// account that differs from the claim account is skipped and counted, never
// rewritten: stamping the claim account onto a member account's finding would
// attribute it to the wrong account.
func appendRecordSecurityFindings(dst []collector.SecurityFindingObservation, src []collector.SecurityFindingObservation, accountID string) ([]collector.SecurityFindingObservation, int) {
	var skipped int
	for _, finding := range src {
		if findingAccountIsForeign(finding.Boundary.AccountID, accountID) {
			skipped++
			continue
		}
		finding.Boundary.AccountID = accountID
		dst = append(dst, finding)
	}
	return dst, skipped
}

func guardDutyDetectorFindings(
	ctx context.Context,
	client *awsguardduty.Client,
	detectorID, region string,
	identity VerifiedIdentity,
	cfg GuardDutyFindingsConfig,
	budget *findingBudget,
	now time.Time,
	tally *foreignAccountTally,
) ([]collector.SecurityFindingObservation, []optionalDenial, error) {
	if cfg.FindingsDisabled {
		return nil, nil, nil
	}
	if budget == nil {
		budget = newGuardDutyFindingBudget(cfg)
	}
	claimLimit, detectorCap := budget.snapshot()
	criteria := guardDutyFindingCriteria(cfg, identity.AccountID, now)
	sortCriteria := &guarddutytypes.SortCriteria{
		AttributeName: aws.String("updatedAt"),
		OrderBy:       guarddutytypes.OrderByDesc,
	}
	if detectorCap <= 0 {
		hasMore, denials, err := guardDutyDetectorHasAdditionalFindings(ctx, client, detectorID, criteria, sortCriteria)
		if err != nil {
			return nil, nil, err
		}
		if hasMore {
			denials = append(denials, guardDutyCapTruncatedDenial(detectorID, claimLimit))
		}
		return nil, denials, nil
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
		remaining := detectorCap - len(findingIDs)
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
			if len(findingIDs) >= detectorCap {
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
		if len(findingIDs) >= detectorCap {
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

	if len(findingIDs) == 0 {
		return nil, denials, nil
	}

	findings := make([]collector.SecurityFindingObservation, 0, len(findingIDs))
	var accessDenied bool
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
				accessDenied = true
				break
			}
			return nil, nil, fmt.Errorf("guardduty get findings: %w", err)
		}
		for _, item := range out.Findings {
			if findingAccountIsForeign(aws.ToString(item.AccountId), identity.AccountID) {
				tally.skip()
				continue
			}
			if cfg.MinSeverity != nil && !guardDutyFindingMeetsMinSeverity(item.Severity, *cfg.MinSeverity) {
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
	budget.consume(len(findings))
	if capped && !accessDenied {
		// Even when min_severity filtering kept nothing, the cap cut
		// the read: remaining findings were never evaluated. An
		// access-denied batch already explains the loss on its own.
		denials = append(denials, guardDutyCapTruncatedDenial(detectorID, claimLimit))
	}
	return findings, denials, nil
}

func guardDutyDetectorHasAdditionalFindings(
	ctx context.Context,
	client *awsguardduty.Client,
	detectorID string,
	criteria *guarddutytypes.FindingCriteria,
	sortCriteria *guarddutytypes.SortCriteria,
) (bool, []optionalDenial, error) {
	out, err := client.ListFindings(ctx, &awsguardduty.ListFindingsInput{
		DetectorId:      aws.String(detectorID),
		FindingCriteria: criteria,
		SortCriteria:    sortCriteria,
		MaxResults:      aws.Int32(1),
	})
	if err != nil {
		if code, denied := apiAccessDeniedCode(err); denied {
			return false, []optionalDenial{newPermissionDenial("ListFindings", detectorID, "guardduty-findings-unavailable", code)}, nil
		}
		return false, nil, fmt.Errorf("guardduty list findings: %w", err)
	}
	for _, rawID := range out.FindingIds {
		if strings.TrimSpace(rawID) != "" {
			return true, nil, nil
		}
	}
	return strings.TrimSpace(aws.ToString(out.NextToken)) != "", nil, nil
}

func guardDutyCapTruncatedDenial(detectorID string, limit int) optionalDenial {
	return optionalDenial{
		operation:   "ListFindings",
		resource:    detectorID,
		effect:      "guardduty-findings-cap-truncated",
		message:     fmt.Sprintf("ListFindings capped at %d finding(s) for %s; remaining findings omitted", limit, detectorID),
		attributes:  map[string]any{"finding_limit": limit},
		warningKind: awsv1.WarningKindLoaderFailed,
		errorClass:  awsv1.ErrorClassLoaderError,
	}
}

func guardDutyFindingMeetsMinSeverity(severity *float64, minSeverity float64) bool {
	if severity == nil || math.IsNaN(*severity) || math.IsInf(*severity, 0) {
		return minSeverity <= 0
	}
	return *severity >= minSeverity
}

func guardDutyFindingCriteria(cfg GuardDutyFindingsConfig, accountID string, now time.Time) *guarddutytypes.FindingCriteria {
	criterion := map[string]guarddutytypes.Condition{
		"service.archived": {Equals: []string{"false"}},
	}
	if strings.TrimSpace(accountID) != "" {
		criterion["accountId"] = guardDutyAccountCondition(accountID)
	}
	if cfg.MinSeverity != nil && *cfg.MinSeverity > 0 {
		floor := int64(math.Floor(*cfg.MinSeverity))
		criterion["severity"] = guarddutytypes.Condition{GreaterThanOrEqual: aws.Int64(floor)}
	}
	if cfg.LookbackDays > 0 {
		cutoff := now.UTC().AddDate(0, 0, -cfg.LookbackDays).UnixMilli()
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
		SeverityScore:     normalizeGuardDutySeverityScore(f.Severity),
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

func normalizeGuardDutySeverityScore(severity *float64) *float64 {
	if severity == nil || math.IsNaN(*severity) || math.IsInf(*severity, 0) {
		return nil
	}
	normalized := math.Round(*severity*100) / 10
	if normalized <= 0 {
		normalized = 0
	} else if normalized > 100 {
		normalized = 100
	}
	return &normalized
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

func consoleDomainForPartition(partition string) string {
	switch partition {
	case "aws-us-gov":
		return "console.amazonaws-us-gov.com"
	case "aws-cn":
		return "console.amazonaws.cn"
	default:
		return "console.aws.amazon.com"
	}
}

func guardDutyFindingConsoleURL(partition, region, findingID string) string {
	if region == "" || findingID == "" {
		return ""
	}
	return fmt.Sprintf("https://%s.%s/guardduty/home?region=%s#/findings?search=%s",
		url.PathEscape(region), consoleDomainForPartition(partition), url.QueryEscape(region), url.QueryEscape("id="+findingID))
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
