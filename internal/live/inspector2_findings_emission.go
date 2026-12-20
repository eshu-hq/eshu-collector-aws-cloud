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

// inspector2Any names the resource_type or severity attribute of an emission
// stream that sends no such criterion: no resource_types configured, or
// min_severity INFORMATIONAL.
const inspector2Any = "ANY"

// inspector2EmissionResult is the merged outcome of every emission stream for
// one region.
type inspector2EmissionResult struct {
	findings []collector.SecurityFindingObservation
	denials  []optionalDenial
	// capped reports that at least one matching finding beyond the claim
	// budget was observed.
	capped bool
	// accessDenied reports that ListFindings was denied on an emission
	// stream, which suppresses the cap warning.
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
// stream: active findings for the account, at most one resource type, and at
// most one severity, each as a single EQUALS value. Multi-value lists are
// never sent because AWS does not document how values within one criterion
// field combine.
func inspector2EmissionFilters(accountID, resourceType, severity string) *inspectortypes.FilterCriteria {
	criteria := inspector2ActiveFindingFilters(accountID)
	if resourceType != "" {
		criteria.ResourceType = []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(resourceType),
		}}
	}
	if severity != "" {
		criteria.Severity = []inspectortypes.StringFilter{{
			Comparison: inspectortypes.StringComparisonEquals,
			Value:      aws.String(severity),
		}}
	}
	return criteria
}

// inspector2StreamEmissionCaps reads one dedicated ListFindings stream per
// (resource type, severity label) pair, in configuration order and one at a
// time, and merges the matches into at most totalRemaining findings (the
// claim account at most claimRemaining; with delegated admission nil the
// two are the same number). Without resource_types there is one stream per
// severity label with no resource-type criterion.
//
// Each stream is filtered server side, so a selected type or severity ranked
// past max_finding_pages of the unfiltered findings is still reached. A stream
// stops after the page that brings it to totalRemaining+1 local matches, on
// an empty token, at max_finding_pages, or on a repeated token. Every
// returned item still passes inspector2FindingMeetsFilters, so a server that
// ignores a criterion cannot widen emission. The merge orders by Inspector
// score descending (missing score last) then finding ARN ascending, dedupes
// by finding ARN and DedupKey, and keeps the first findings under the caps;
// capped is
// set only when a further match was observed. Stream truncation, token cycles,
// and AccessDenied raise the existing warnings tagged stream=emission and never
// touch the posture accumulator. Any other error is returned wrapped so the
// end-of-pass throttle retry sees its class; nothing is charged to the budget
// here. Streams fetch toward the total cap, and the delegated merge
// admits the claim account up to claimRemaining and each member up to
// its own cap.
func inspector2StreamEmissionCaps(
	ctx context.Context,
	client *awsinspector2.Client,
	region string,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	claimRemaining, totalRemaining int,
	now time.Time,
	tally *foreignAccountTally,
	admission *delegatedAdmission,
) (inspector2EmissionResult, error) {
	var result inspector2EmissionResult
	labels := inspector2EmissionSeverityLabels(cfg.effectiveMinSeverity())
	resourceTypes := cfg.ResourceTypes
	if len(resourceTypes) == 0 {
		resourceTypes = []string{""}
	}
	var matches []inspector2EmissionMatch
streams:
	for _, resourceType := range resourceTypes {
		for _, label := range labels {
			streamMatches, denial, err := inspector2ReadEmissionStream(ctx, client, region, identity, cfg, resourceType, label, claimRemaining, totalRemaining+1, now, tally, admission)
			if err != nil {
				return inspector2EmissionResult{}, err
			}
			matches = append(matches, streamMatches...)
			if admission != nil {
				// Prune incrementally so heap stays bounded by the
				// surviving findings, not streams x totalRemaining.
				matches = pruneDelegatedEmissionMatches(matches, claimRemaining, admission)
			}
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
	if admission != nil {
		result.findings, result.capped = inspector2MergeEmissionMatchesDelegated(matches, claimRemaining, admission, tally)
	} else {
		result.findings, result.capped = inspector2MergeEmissionMatches(matches, totalRemaining)
	}
	return result, nil
}

// inspector2EmissionStreamDenial is the warning one emission stream raised.
type inspector2EmissionStreamDenial struct {
	denial       optionalDenial
	accessDenied bool
}

// inspector2ReadEmissionStream pages one emission stream until want local
// matches are held or the stream ends. With delegated admission, dropped
// or over-cap member findings never satisfy the early stop: the stream
// stops early only once claim matches exceed claimRemaining and member
// slots are saturated (or member findings are disabled), bounded by
// max_finding_pages, so a noisy member cannot starve the claim account.
// It returns the matches in stream order and, when the stream ended
// early, the warning to raise.
func inspector2ReadEmissionStream(
	ctx context.Context,
	client *awsinspector2.Client,
	region string,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	resourceType, severity string,
	claimRemaining, want int,
	now time.Time,
	tally *foreignAccountTally,
	admission *delegatedAdmission,
) ([]inspector2EmissionMatch, *inspector2EmissionStreamDenial, error) {
	accountID := strings.TrimSpace(identity.AccountID)
	filters := inspector2EmissionFilters(accountID, resourceType, severity)
	if admission != nil {
		filters = inspector2EmissionFiltersDelegated(accountID, admission.cfg, resourceType, severity)
	}
	sortCriteria := inspector2SortCriteria()
	maxPages := cfg.effectiveMaxFindingPages()
	tag := func(d optionalDenial) optionalDenial {
		return inspector2EmissionDenial(d, region, resourceType, severity)
	}

	var matches []inspector2EmissionMatch
	seenFindings := make(map[[16]byte]struct{})
	seenTokens := make(map[string]struct{})
	claimMatches := 0
	memberSeen := make(map[string]int)
	memberKept := make(map[string]int)
	excessKept := make(map[string]int)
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
			return nil, nil, fmt.Errorf("inspector2 list findings (emission resource_type=%s severity=%s): %w", inspector2EmissionAttr(resourceType), inspector2EmissionAttr(severity), err)
		}
		for _, item := range out.Findings {
			if admission != nil {
				if inspector2SkipEmissionFinding(item, identity, admission, tally) {
					continue
				}
			} else if inspector2SkipForeignFinding(item, identity, accountID, tally) {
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
			if admission != nil {
				acct := strings.TrimSpace(mapped.Boundary.AccountID)
				switch admission.classify(acct) {
				case daClaim:
					claimMatches++
				case daForeign:
					continue
				case daExcess:
					if excessKept[acct] >= 1 {
						continue
					}
					excessKept[acct]++
				case daMember:
					memberSeen[acct]++
					if memberKept[acct] > admission.memberCap {
						continue
					}
					memberKept[acct]++
				}
			}
			matches = append(matches, inspector2EmissionMatch{score: item.InspectorScore, arn: findingKey, obs: mapped})
		}
		if admission != nil {
			if claimMatches > claimRemaining && delegatedMemberSlotsSaturated(admission, memberSeen) {
				return matches, nil, nil
			}
		} else if len(matches) >= want {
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

// inspector2EmissionFiltersDelegated is inspector2EmissionFilters
// with the delegated-admin AwsAccountId filter on emission streams
// only: a single server account, or unfiltered for a multi-account
// delegated read (inspector2AccountFilters). The posture fold never
// uses it.
func inspector2EmissionFiltersDelegated(claimAccount string, da DelegatedAdminFindingsConfig, resourceType, severity string) *inspectortypes.FilterCriteria {
	criteria := inspector2EmissionFilters("", resourceType, severity)
	accounts, filtered := da.serverAccounts(claimAccount)
	criteria.AwsAccountId = inspector2AccountFilters(accounts, filtered)
	return criteria
}

func sortInspector2EmissionMatches(matches []inspector2EmissionMatch) {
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
}

// inspector2MergeEmissionMatches orders matches by score descending (missing
// score last) then finding ARN ascending, drops repeats by finding ARN and
// DedupKey, and returns the first limit findings. capped reports that a
// further unique match existed beyond limit.
func inspector2MergeEmissionMatches(matches []inspector2EmissionMatch, limit int) (findings []collector.SecurityFindingObservation, capped bool) {
	sortInspector2EmissionMatches(matches)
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

// inspector2MergeEmissionMatchesDelegated merges in the same
// deterministic score/ARN order, admitting the claim account up to
// claimLimit and each member through the admission tracker (its own
// cap and the distinct-member bound, in merge order). claimCapped
// reports a claim-account match dropped to the claim cap; member
// drops are counted on the tally by the tracker.
func inspector2MergeEmissionMatchesDelegated(
	matches []inspector2EmissionMatch,
	claimLimit int,
	admission *delegatedAdmission,
	tally *foreignAccountTally,
) (findings []collector.SecurityFindingObservation, claimCapped bool) {
	sortInspector2EmissionMatches(matches)
	seenARN := make(map[string]struct{}, len(matches))
	seenDedup := make(map[string]struct{}, len(matches))
	keptClaim := 0
	for _, match := range matches {
		if _, dup := seenARN[match.arn]; dup {
			continue
		}
		if _, dup := seenDedup[match.obs.DedupKey]; dup {
			continue
		}
		seenARN[match.arn] = struct{}{}
		seenDedup[match.obs.DedupKey] = struct{}{}
		account := match.obs.Boundary.AccountID
		switch admission.classify(account) {
		case daClaim:
			if keptClaim >= claimLimit {
				claimCapped = true
				continue
			}
			keptClaim++
			findings = append(findings, match.obs)
		case daForeign:
			// The emission streams already counted this account as
			// skipped; a server that ignored the criteria cannot widen
			// emission through the merge.
			continue
		default:
			if admission.tryEmitMember(account, match.obs.Boundary.Region, "", 0, tally) {
				findings = append(findings, match.obs)
			}
		}
	}
	return findings, claimCapped
}

// delegatedMemberSlotsSaturated reports whether every admittable
// member slot in one stream is full: member findings are disabled, or
// at least maxMembers distinct members each produced more findings
// than their cap.
func delegatedMemberSlotsSaturated(admission *delegatedAdmission, memberSeen map[string]int) bool {
	if admission.memberCap <= 0 {
		return true
	}
	if len(memberSeen) < admission.maxMembers {
		return false
	}
	for _, n := range memberSeen {
		if n <= admission.memberCap {
			return false
		}
	}
	return true
}

// pruneDelegatedEmissionMatches bounds buffered matches between
// streams to what the merge can keep: in merge (score/ARN) order, the
// first claimRemaining+1 claim matches and the first memberCap+1
// matches per member account (the +1 proves the cap drop), deduped by
// ARN and DedupKey.
func pruneDelegatedEmissionMatches(matches []inspector2EmissionMatch, claimRemaining int, admission *delegatedAdmission) []inspector2EmissionMatch {
	sortInspector2EmissionMatches(matches)
	seenARN := make(map[string]struct{}, len(matches))
	seenDedup := make(map[string]struct{}, len(matches))
	keptClaim := 0
	keptMember := make(map[string]int)
	pruned := matches[:0]
	for _, match := range matches {
		if _, dup := seenARN[match.arn]; dup {
			continue
		}
		if _, dup := seenDedup[match.obs.DedupKey]; dup {
			continue
		}
		seenARN[match.arn] = struct{}{}
		seenDedup[match.obs.DedupKey] = struct{}{}
		acct := strings.TrimSpace(match.obs.Boundary.AccountID)
		switch admission.classify(acct) {
		case daClaim:
			if keptClaim > claimRemaining {
				continue
			}
			keptClaim++
		case daForeign:
			continue
		default:
			if keptMember[acct] > admission.memberCap {
				continue
			}
			keptMember[acct]++
		}
		pruned = append(pruned, match)
	}
	return pruned
}

// inspector2EmissionAttr renders one stream criterion for warnings and errors.
func inspector2EmissionAttr(value string) string {
	if value == "" {
		return inspector2Any
	}
	return value
}

// inspector2EmissionDenial tags a shared pagination or permission denial with
// the emission stream that raised it, so an operator can tell it from the
// posture stream's warning and see which resource type and severity were cut.
func inspector2EmissionDenial(base optionalDenial, region, resourceType, severity string) optionalDenial {
	label := inspector2EmissionAttr(severity)
	resourceType = inspector2EmissionAttr(resourceType)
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
