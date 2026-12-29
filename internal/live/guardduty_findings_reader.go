// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsguardduty "github.com/aws/aws-sdk-go-v2/service/guardduty"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// guardDutyFindingReader pages ListFindings and GetFindings together for one
// detector. Ids go to GetFindings as they arrive so a sample finding that
// slips past the server-side filter is dropped before it counts toward the
// per-detector cap. Findings that real filtering removes later (minimum
// severity, foreign account) still count, matching the cap's id semantics.
type guardDutyFindingReader struct {
	client     *awsguardduty.Client
	lister     *guardDutyFindingLister
	detectorID string
	region     string
	identity   VerifiedIdentity
	cfg        GuardDutyFindingsConfig
	sortBy     *guarddutytypes.SortCriteria
	cap        int
	// admission, when set, runs the reader in delegated-admin mode:
	// cap bounds total fetched IDs, claimCap bounds claim-account IDs,
	// and each member's IDs spend only that member's cap.
	claimCap        int
	admission       *delegatedAdmission
	countedClaimIDs int
	claimCapped     bool
	tally           *foreignAccountTally
}

// read returns the kept findings, any optional denials, and whether the cap cut
// the read while ids were still unread. A GetFindings access denial reports its
// own denial and clears the truncation flag because it already explains the
// loss.
func (r *guardDutyFindingReader) read(ctx context.Context) ([]collector.SecurityFindingObservation, []optionalDenial, bool, error) {
	var (
		findings    []collector.SecurityFindingObservation
		denials     []optionalDenial
		pending     []string
		token       *string
		exhausted   bool
		counted     int
		listPages   int
		samplePages int
		dropped     int
	)
	seenIDs := make(map[string]struct{})
	seenTokens := make(map[string]struct{})
	seenDedup := make(map[string]struct{})
	defer func() {
		if dropped > 0 {
			loggerFromContext(ctx).InfoContext(ctx, "guardduty sample findings dropped client-side",
				"detector_id", r.detectorID, "region", r.region, "dropped", dropped)
		}
	}()

	for {
		remaining := r.cap - counted
		if remaining <= 0 {
			if r.admission != nil {
				if len(pending) == 0 && exhausted {
					return findings, denials, r.claimCapped, nil
				}
				claimDropped, probeDenials, denied, err := r.probeUnreadAtCap(ctx, pending, token, seenIDs)
				if err != nil {
					return nil, nil, false, err
				}
				denials = append(denials, probeDenials...)
				if denied {
					return findings, denials, false, nil
				}
				return findings, denials, r.claimCapped || claimDropped, nil
			}
			return findings, denials, len(pending) > 0 || !exhausted || r.claimCapped, nil
		}
		if len(pending) == 0 {
			if exhausted {
				return findings, denials, r.claimCapped, nil
			}
			if listPages >= maxLivePaginationPages {
				denials = append(denials, newPaginationTruncatedDenial("ListFindings", r.detectorID, maxLivePaginationPages))
				return findings, denials, false, nil
			}
			listPages++
			pageSize := int32(guardDutyListFindingsPageSize)
			if remaining < guardDutyListFindingsPageSize {
				pageSize = int32(remaining + 1)
			}
			out, err := r.lister.list(ctx, r.client, r.detectorID, r.region, pageSize, token)
			if err != nil {
				if code, denied := apiAccessDeniedCode(err); denied {
					denials = append(denials, newPermissionDenial("ListFindings", r.detectorID, "guardduty-findings-unavailable", code))
					return findings, denials, false, nil
				}
				return nil, nil, false, fmt.Errorf("guardduty list findings: %w", err)
			}
			for _, id := range nonBlankFindingIDs(out.FindingIds) {
				if _, dup := seenIDs[id]; dup {
					continue
				}
				seenIDs[id] = struct{}{}
				pending = append(pending, id)
			}
			next := strings.TrimSpace(aws.ToString(out.NextToken))
			switch _, cycle := seenTokens[next]; {
			case next == "":
				exhausted = true
			case cycle:
				denials = append(denials, newPaginationTokenCycleDenial("ListFindings", r.detectorID))
				exhausted = true
			default:
				seenTokens[next] = struct{}{}
				token = aws.String(next)
			}
			continue
		}

		batchSize := min(len(pending), remaining, guardDutyGetFindingsBatchSize)
		batch := pending[:batchSize]
		pending = pending[batchSize:]
		got, err := r.client.GetFindings(ctx, &awsguardduty.GetFindingsInput{
			DetectorId:   aws.String(r.detectorID),
			FindingIds:   batch,
			SortCriteria: r.sortBy,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				denials = append(denials, newPermissionDenial("GetFindings", r.detectorID, "guardduty-findings-unavailable", code))
				return findings, denials, false, nil
			}
			return nil, nil, false, fmt.Errorf("guardduty get findings: %w", err)
		}
		batchSamples := 0
		batchCounted := 0
		for _, item := range got.Findings {
			var memberAccount string
			if r.admission != nil {
				// Samples drop before classify: a synthetic sample
				// from a foreign or excess account must not fire the
				// delegated truncation warning.
				sample := guardDutySampleFlag(item)
				if !r.cfg.IncludeSampleFindings && sample != nil && *sample {
					batchSamples++
					continue
				}
				acct := aws.ToString(item.AccountId)
				switch class := r.admission.classify(acct); class {
				case daForeign:
					r.tally.skip()
					continue
				case daExcess:
					r.tally.dropExcessAccount()
					continue
				case daMember:
					memberAccount = strings.TrimSpace(acct)
				case daClaim:
				}
				// Only findings that spend a claim or admitted-member
				// cap count toward r.cap: foreign, excess, and
				// cap-dropped member findings must never starve the
				// claim account. maxLivePaginationPages bounds paging.
				if memberAccount == "" {
					r.countedClaimIDs++
					if r.countedClaimIDs > r.claimCap {
						r.claimCapped = true
						continue
					}
					batchCounted++
				} else if !r.admission.tryCountMemberID(memberAccount, r.tally) {
					continue
				} else {
					batchCounted++
				}
				if r.cfg.MinSeverity != nil && !guardDutyFindingMeetsMinSeverity(item.Severity, *r.cfg.MinSeverity) {
					continue
				}
				mapped, ok := mapGuardDutyFindingWithSample(item, r.detectorID, r.region, r.identity, sample)
				if !ok {
					continue
				}
				if _, dup := seenDedup[mapped.DedupKey]; dup {
					continue
				}
				seenDedup[mapped.DedupKey] = struct{}{}
				findings = append(findings, mapped)
				if memberAccount != "" {
					r.tally.noteAdmittedMember(memberAccount)
				}
				continue
			}
			if findingAccountIsForeign(aws.ToString(item.AccountId), r.identity.AccountID) {
				r.tally.skip()
				continue
			}
			sample := guardDutySampleFlag(item)
			if !r.cfg.IncludeSampleFindings && sample != nil && *sample {
				batchSamples++
				continue
			}
			if r.cfg.MinSeverity != nil && !guardDutyFindingMeetsMinSeverity(item.Severity, *r.cfg.MinSeverity) {
				continue
			}
			mapped, ok := mapGuardDutyFindingWithSample(item, r.detectorID, r.region, r.identity, sample)
			if !ok {
				continue
			}
			if _, dup := seenDedup[mapped.DedupKey]; dup {
				continue
			}
			seenDedup[mapped.DedupKey] = struct{}{}
			findings = append(findings, mapped)
		}
		if r.admission != nil {
			counted += batchCounted
		} else {
			counted += len(batch) - batchSamples
		}
		dropped += batchSamples
		if batchSamples > 0 {
			samplePages++
			if samplePages >= guardDutyMaxSampleSkipPages {
				denials = append(denials, guardDutySampleSkipTruncatedDenial(r.detectorID, samplePages))
				return findings, denials, false, nil
			}
		}
	}
}

// probeUnreadAtCap attributes findings left unread when the total
// delegated cap saturates: pending IDs are fetched directly, or one
// further ListFindings page is probed when none are buffered. A claim
// finding sets claimDropped; member and excess findings are tallied as
// delegated drops so neither warning is lost or falsely raised.
func (r *guardDutyFindingReader) probeUnreadAtCap(ctx context.Context, pending []string, token *string, seenIDs map[string]struct{}) (claimDropped bool, denials []optionalDenial, denied bool, err error) {
	ids := pending
	if len(ids) == 0 {
		out, listErr := r.lister.list(ctx, r.client, r.detectorID, r.region, guardDutyListFindingsPageSize, token)
		if listErr != nil {
			if code, isDenied := apiAccessDeniedCode(listErr); isDenied {
				return false, []optionalDenial{newPermissionDenial("ListFindings", r.detectorID, "guardduty-findings-unavailable", code)}, true, nil
			}
			return false, nil, false, fmt.Errorf("guardduty list findings: %w", listErr)
		}
		for _, id := range nonBlankFindingIDs(out.FindingIds) {
			if _, dup := seenIDs[id]; dup {
				continue
			}
			seenIDs[id] = struct{}{}
			ids = append(ids, id)
		}
	}
	for start := 0; start < len(ids); start += guardDutyGetFindingsBatchSize {
		batch := ids[start:min(len(ids), start+guardDutyGetFindingsBatchSize)]
		got, getErr := r.client.GetFindings(ctx, &awsguardduty.GetFindingsInput{
			DetectorId:   aws.String(r.detectorID),
			FindingIds:   batch,
			SortCriteria: r.sortBy,
		})
		if getErr != nil {
			if code, isDenied := apiAccessDeniedCode(getErr); isDenied {
				return false, []optionalDenial{newPermissionDenial("GetFindings", r.detectorID, "guardduty-findings-unavailable", code)}, true, nil
			}
			return false, nil, false, fmt.Errorf("guardduty get findings: %w", getErr)
		}
		for _, item := range got.Findings {
			if sample := guardDutySampleFlag(item); !r.cfg.IncludeSampleFindings && sample != nil && *sample {
				continue
			}
			switch r.admission.classify(aws.ToString(item.AccountId)) {
			case daClaim:
				claimDropped = true
			case daMember:
				r.tally.dropMemberCap()
			case daExcess:
				r.tally.dropExcessAccount()
			case daForeign:
				r.tally.skip()
			}
		}
	}
	return claimDropped, nil, false, nil
}
