// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"sort"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const lookupWindowPadding = time.Hour

// AnchorKey keys a finding anchor on (finding_uid, updated_at).
type AnchorKey struct {
	FindingUID string
	UpdatedAt  string
}

// FindingAnchor is one eligible GuardDuty finding anchor.
type FindingAnchor struct {
	FindingUID    string
	UpdatedAt     string
	SeverityLabel string
	AnchorKind    string
	AnchorValue   string
	WindowStart   time.Time
	WindowEnd     time.Time
	SourceService string
}

// ExtractGuardDutyAnchors selects eligible GuardDuty findings from the same
// claim: source_service guardduty, HIGH/CRITICAL, non-sample, with a non-blank
// access_key_id (preferred) or principal_arn. Duplicates collapse.
func ExtractGuardDutyAnchors(findings []collector.SecurityFindingObservation, fallbackNow time.Time) []FindingAnchor {
	if fallbackNow.IsZero() {
		fallbackNow = time.Now().UTC()
	}
	seen := make(map[AnchorKey]struct{})
	anchors := make([]FindingAnchor, 0)
	for _, finding := range findings {
		anchor, ok := anchorFromFinding(finding, fallbackNow)
		if !ok {
			continue
		}
		key := AnchorKey{FindingUID: anchor.FindingUID, UpdatedAt: anchor.UpdatedAt}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		anchors = append(anchors, anchor)
	}
	sortAnchors(anchors)
	return anchors
}

func anchorFromFinding(finding collector.SecurityFindingObservation, fallbackNow time.Time) (FindingAnchor, bool) {
	if !strings.EqualFold(strings.TrimSpace(finding.SourceService), "guardduty") {
		return FindingAnchor{}, false
	}
	sev := strings.ToUpper(strings.TrimSpace(finding.SeverityLabel))
	if sev != securityfindingv1.SeverityLabelHigh && sev != securityfindingv1.SeverityLabelCritical {
		return FindingAnchor{}, false
	}
	if finding.IsSample != nil && *finding.IsSample {
		return FindingAnchor{}, false
	}
	if finding.ActorSummary == nil {
		return FindingAnchor{}, false
	}
	var anchorKind, anchorValue string
	if finding.ActorSummary.AccessKeyID != nil && strings.TrimSpace(*finding.ActorSummary.AccessKeyID) != "" {
		anchorKind = awsv1.CloudTrailAnchorKindAccessKeyID
		anchorValue = strings.TrimSpace(*finding.ActorSummary.AccessKeyID)
	} else if finding.ActorSummary.PrincipalARN != nil && strings.TrimSpace(*finding.ActorSummary.PrincipalARN) != "" {
		anchorKind = awsv1.CloudTrailAnchorKindPrincipalARN
		anchorValue = strings.TrimSpace(*finding.ActorSummary.PrincipalARN)
	} else {
		return FindingAnchor{}, false
	}
	findingUID := strings.TrimSpace(finding.FindingID)
	if findingUID == "" {
		findingUID = strings.TrimSpace(finding.DedupKey)
	}
	if findingUID == "" {
		return FindingAnchor{}, false
	}
	firstSeen := parseOptionalTime(finding.FirstSeenAt)
	lastSeen := parseOptionalTime(finding.LastSeenAt)
	anchorTime := fallbackNow.UTC()
	if !finding.Boundary.ObservedAt.IsZero() {
		anchorTime = finding.Boundary.ObservedAt.UTC()
	}
	windowStart, windowEnd := computeBoundedLookupWindow(firstSeen, lastSeen, anchorTime)
	updatedAt := ""
	switch {
	case !lastSeen.IsZero():
		updatedAt = lastSeen.UTC().Format(time.RFC3339Nano)
	case !firstSeen.IsZero():
		updatedAt = firstSeen.UTC().Format(time.RFC3339Nano)
	default:
		updatedAt = anchorTime.Format(time.RFC3339)
	}
	return FindingAnchor{
		FindingUID: findingUID, UpdatedAt: updatedAt, SeverityLabel: sev,
		AnchorKind: anchorKind, AnchorValue: anchorValue,
		WindowStart: windowStart, WindowEnd: windowEnd, SourceService: "guardduty",
	}, true
}

// computeBoundedLookupWindow returns [first-1h, last+1h] clamped to 24h,
// preserving the most recent 24h.
func computeBoundedLookupWindow(firstSeen, lastSeen, fallback time.Time) (time.Time, time.Time) {
	if firstSeen.IsZero() && lastSeen.IsZero() {
		firstSeen = fallback.UTC()
		lastSeen = fallback.UTC()
	} else if firstSeen.IsZero() {
		firstSeen = lastSeen.UTC()
	} else if lastSeen.IsZero() {
		lastSeen = firstSeen.UTC()
	}
	if lastSeen.Before(firstSeen) {
		firstSeen, lastSeen = lastSeen, firstSeen
	}
	start := firstSeen.UTC().Add(-lookupWindowPadding)
	end := lastSeen.UTC().Add(lookupWindowPadding)
	if end.Sub(start) > awsv1.CloudTrailActivityMaxWindow {
		start = end.Add(-awsv1.CloudTrailActivityMaxWindow)
	}
	return start, end
}

func parseOptionalTime(raw string) time.Time {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339Nano, trimmed)
	if err != nil {
		return time.Time{}
	}
	return parsed.UTC()
}

func sortAnchors(anchors []FindingAnchor) {
	sort.Slice(anchors, func(i, j int) bool {
		pi, pj := severityRank(anchors[i].SeverityLabel), severityRank(anchors[j].SeverityLabel)
		if pi != pj {
			return pi < pj
		}
		if anchors[i].FindingUID != anchors[j].FindingUID {
			return anchors[i].FindingUID < anchors[j].FindingUID
		}
		return anchors[i].UpdatedAt < anchors[j].UpdatedAt
	})
}

func severityRank(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case securityfindingv1.SeverityLabelCritical:
		return 0
	case securityfindingv1.SeverityLabelHigh:
		return 1
	default:
		return 2
	}
}

func dedupeAnchorsInBatch(anchors []FindingAnchor) []FindingAnchor {
	seen := make(map[AnchorKey]struct{}, len(anchors))
	out := make([]FindingAnchor, 0, len(anchors))
	for _, anchor := range anchors {
		key := AnchorKey{FindingUID: strings.TrimSpace(anchor.FindingUID), UpdatedAt: strings.TrimSpace(anchor.UpdatedAt)}
		if key.FindingUID == "" || key.UpdatedAt == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, anchor)
	}
	return out
}
