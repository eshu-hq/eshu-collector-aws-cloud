// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

// inspector2AnySeverity names the severity attribute of an emission stream
// that sends no severity criterion (min_severity INFORMATIONAL).
const inspector2AnySeverity = "ANY"

// inspector2EmissionResult is the merged outcome of every emission stream for
// one region.
type inspector2EmissionResult struct {
	findings []collector.SecurityFindingObservation
	denials  []optionalDenial
	// capped reports that at least one matching finding beyond the claim
	// budget was observed.
	capped bool
	// accessDenied reports that ListFindings was denied on an emission
	// stream, which suppresses the cap warning like the shared stream does.
	accessDenied bool
}

// inspector2EmissionMatch is one finding that passed the local filters,
// retained with the keys the cross-stream merge orders and dedupes on.
type inspector2EmissionMatch struct {
	score *float64
	arn   string
	obs   collector.SecurityFindingObservation
}

// inspector2EmissionSeverityLabels returns the severity labels, highest
// first, whose rank is at least minSeverity, from the four labels Inspector
// can filter on server side. A minSeverity of INFORMATIONAL (or any label of
// rank zero) returns a single empty label, meaning "send no severity
// criterion", so findings with INFORMATIONAL and UNTRIAGED severity stay
// reachable. The SDK Severity enum is pinned at six values by test so a new
// tier cannot be silently skipped here.
func inspector2EmissionSeverityLabels(minSeverity string) []string {
	minRank := securityHubSeverityRank(strings.ToUpper(strings.TrimSpace(minSeverity)))
	if minRank <= 0 {
		return []string{""}
	}
	var labels []string
	for _, label := range []string{
		securityfindingv1.SeverityLabelCritical,
		securityfindingv1.SeverityLabelHigh,
		securityfindingv1.SeverityLabelMedium,
		securityfindingv1.SeverityLabelLow,
	} {
		if securityHubSeverityRank(label) >= minRank {
			labels = append(labels, label)
		}
	}
	return labels
}

// inspector2EmissionFilters builds the FilterCriteria for one emission
// stream: active findings for the account, exactly one resource type, and at
// most one severity, each as a single EQUALS value. Multi-value lists are
// never sent because AWS does not document how values within one criterion
// field combine.
func inspector2EmissionFilters(accountID, resourceType, severity string) *inspectortypes.FilterCriteria {
	criteria := inspector2ActiveFindingFilters(accountID)
	criteria.ResourceType = []inspectortypes.StringFilter{{
		Comparison: inspectortypes.StringComparisonEquals,
		Value:      aws.String(resourceType),
	}}
	if severity != "" {
		criteria.Severity = []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(severity),
		}}
	}
	return criteria
}

// inspector2StreamEmission reads one dedicated ListFindings stream per
// (resource type, severity label) pair, in configuration order and one at a
// time, and merges the matches into at most remaining findings.
//
// Each stream is filtered server side to one resource type and one severity,
// so a selected type ranked past max_finding_pages of the shared posture
// stream is still reached. A stream stops after the page that brings it to
// remaining+1 local matches, on an empty token, at max_finding_pages, or on a
// repeated token. Every returned item still passes
// inspector2FindingMeetsFilters, so a server that ignores a criterion cannot
// widen emission. The merge orders by Inspector score descending (missing
// score last) then finding ARN ascending, dedupes by finding ARN and DedupKey,
// and keeps the first remaining findings; capped is set only when a further
// match was observed. Stream truncation, token cycles, and AccessDenied raise
// the existing warnings tagged stream=emission and never touch the posture
// accumulator. Any other error is returned wrapped so the end-of-pass
// throttle retry sees its class; nothing is charged to the budget here.
func inspector2StreamEmission(
	ctx context.Context,
	client *awsinspector2.Client,
	region string,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	remaining int,
	now time.Time,
	foreignSeen map[[16]byte]struct{},
	tally *foreignAccountTally,
) (inspector2EmissionResult, error) {
	var result inspector2EmissionResult
	labels := inspector2EmissionSeverityLabels(cfg.effectiveMinSeverity())
	var matches []inspector2EmissionMatch
streams:
	for _, resourceType := range cfg.ResourceTypes {
		for _, label := range labels {
			streamMatches, denial, err := inspector2ReadEmissionStream(ctx, client, region, identity, cfg, resourceType, label, remaining+1, now, foreignSeen, tally)
			if err != nil {
				return inspector2EmissionResult{}, err
			}
			matches = append(matches, streamMatches...)
			if denial == nil {
				continue
			}
			result.denials = append(result.denials, denial.denial)
			if denial.accessDenied {
				result.accessDenied = true
				break streams
			}
		}
	}
	result.findings, result.capped = inspector2MergeEmissionMatches(matches, remaining)
	return result, nil
}

// inspector2EmissionStreamDenial is the warning one emission stream raised.
type inspector2EmissionStreamDenial struct {
	denial       optionalDenial
	accessDenied bool
}

// inspector2ReadEmissionStream pages one emission stream until want local
// matches are held or the stream ends. It returns the matches in stream
// order and, when the stream ended early, the warning to raise.
func inspector2ReadEmissionStream(
	ctx context.Context,
	client *awsinspector2.Client,
	region string,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	resourceType, severity string,
	want int,
	now time.Time,
	foreignSeen map[[16]byte]struct{},
	tally *foreignAccountTally,
) ([]inspector2EmissionMatch, *inspector2EmissionStreamDenial, error) {
	accountID := strings.TrimSpace(identity.AccountID)
	filters := inspector2EmissionFilters(accountID, resourceType, severity)
	sortCriteria := inspector2SortCriteria()
	maxPages := cfg.effectiveMaxFindingPages()
	tag := func(d optionalDenial) optionalDenial {
		return inspector2EmissionDenial(d, region, resourceType, severity)
	}

	var matches []inspector2EmissionMatch
	seenFindings := make(map[[16]byte]struct{})
	seenTokens := make(map[string]struct{})
	var nextToken *string
	for pages := 0; ; pages++ {
		if pages >= maxPages {
			return matches, &inspector2EmissionStreamDenial{denial: tag(newPaginationTruncatedDenial("ListFindings", "region:"+region, maxPages))}, nil
		}
		out, err := client.ListFindings(ctx, &awsinspector2.ListFindingsInput{
			FilterCriteria: filters,
			SortCriteria:   sortCriteria,
			MaxResults:     aws.Int32(inspector2ListFindingsPageSize),
			NextToken:      nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denial := tag(newPermissionDenial("ListFindings", "region:"+region, "inspector2-findings-unavailable", code))
				return matches, &inspector2EmissionStreamDenial{denial: denial, accessDenied: true}, nil
			}
			return nil, nil, fmt.Errorf("inspector2 list findings (emission resource_type=%s severity=%s): %w", resourceType, inspector2EmissionSeverityAttr(severity), err)
		}
		for _, item := range out.Findings {
			if inspector2SkipForeignFinding(item, identity, accountID, foreignSeen, tally) {
				continue
			}
			findingKey := strings.TrimSpace(aws.ToString(item.FindingArn))
			if findingKey == "" {
				continue
			}
			digest := inspector2FindingDigestKey(findingKey)
			if _, dup := seenFindings[digest]; dup {
				continue
			}
			seenFindings[digest] = struct{}{}
			if !inspector2FindingMeetsFilters(item, cfg, now) {
				continue
			}
			mapped, ok := mapInspector2Finding(item, region, identity)
			if !ok {
				continue
			}
			matches = append(matches, inspector2EmissionMatch{score: item.InspectorScore, arn: findingKey, obs: mapped})
		}
		if len(matches) >= want {
			return matches, nil, nil
		}
		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			return matches, nil, nil
		}
		if _, dup := seenTokens[token]; dup {
			return matches, &inspector2EmissionStreamDenial{denial: tag(newPaginationTokenCycleDenial("ListFindings", "region:"+region))}, nil
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
}

// inspector2MergeEmissionMatches orders matches by score descending (missing
// score last) then finding ARN ascending, drops repeats by finding ARN and
// DedupKey, and returns the first limit findings. capped reports that a
// further unique match existed beyond limit.
func inspector2MergeEmissionMatches(matches []inspector2EmissionMatch, limit int) (findings []collector.SecurityFindingObservation, capped bool) {
	sort.SliceStable(matches, func(i, j int) bool {
		a, b := matches[i], matches[j]
		switch {
		case a.score == nil && b.score != nil:
			return false
		case a.score != nil && b.score == nil:
			return true
		case a.score != nil && b.score != nil && *a.score != *b.score:
			return *a.score > *b.score
		default:
			return a.arn < b.arn
		}
	})
	seenARN := make(map[string]struct{}, len(matches))
	seenDedup := make(map[string]struct{}, len(matches))
	for _, match := range matches {
		if _, dup := seenARN[match.arn]; dup {
			continue
		}
		if _, dup := seenDedup[match.obs.DedupKey]; dup {
			continue
		}
		seenARN[match.arn] = struct{}{}
		seenDedup[match.obs.DedupKey] = struct{}{}
		if len(findings) >= limit {
			return findings, true
		}
		findings = append(findings, match.obs)
	}
	return findings, false
}

func inspector2EmissionSeverityAttr(severity string) string {
	if severity == "" {
		return inspector2AnySeverity
	}
	return severity
}

// inspector2EmissionDenial tags a shared pagination or permission denial with
// the emission stream that raised it, so an operator can tell it from the
// posture stream's warning and see which resource type and severity were cut.
func inspector2EmissionDenial(base optionalDenial, region, resourceType, severity string) optionalDenial {
	label := inspector2EmissionSeverityAttr(severity)
	attrs := make(map[string]any, len(base.attributes)+3)
	for key, value := range base.attributes {
		attrs[key] = value
	}
	attrs["stream"] = "emission"
	attrs["resource_type"] = resourceType
	attrs["severity"] = label
	base.attributes = attrs
	base.resource = fmt.Sprintf("region:%s/emission/%s/%s", region, resourceType, label)
	if base.message != "" {
		base.message = fmt.Sprintf("%s (emission stream resource_type=%s severity=%s)", base.message, resourceType, label)
	}
	return base
}
