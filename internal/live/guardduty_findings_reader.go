// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"log/slog"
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
			slog.Default().Info("guardduty sample findings dropped client-side",
				"detector_id", r.detectorID, "region", r.region, "dropped", dropped)
		}
	}()

	for {
		remaining := r.cap - counted
		if remaining <= 0 {
			if r.admission != nil {
				// counted only grows on findings that spend a claim
				// or member cap, so a full counted means the claim
				// cap saturated too; member-only saturation is
				// reported through the tally, not the claim denial.
				return findings, denials, r.claimCapped || r.countedClaimIDs >= r.claimCap, nil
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
					batchCounted++
					if r.countedClaimIDs > r.claimCap {
						r.claimCapped = true
						continue
					}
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
