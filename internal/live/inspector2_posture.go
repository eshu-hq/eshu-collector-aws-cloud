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
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const inspector2ListCoveragePageSize = 100

type inspector2PostureEntry struct {
	accountID                      string
	region                         string
	resourceType                   string
	resourceID                     string
	resourceARN                    string
	imageDigest                    string
	imageTags                      []string
	repositoryName                 string
	platform                       string
	scanStatus                     string
	scanStatusReason               string
	hasCoverage                    bool
	hasPackageCoverage             bool
	lastScannedAt                  time.Time
	criticalCount                  int64
	highCount                      int64
	mediumCount                    int64
	lowCount                       int64
	informationalCount             int64
	totalFindingsCount             int64
	publicExploitCount             int64
	criticalWithExploitAndFixCount int64
	fixOSUpdate                    int64
	fixKernelReboot                int64
	fixAppDep                      int64
	noFixYet                       int64
}

type inspector2PostureAccumulator struct {
	region              string
	identity            VerifiedIdentity
	entries             map[string]*inspector2PostureEntry
	coverageDenied      bool
	coverageTruncated   bool
	coverageTruncReason string
	findingsTruncated   bool
	findingsTruncReason string
	// coveragePages and findingPages count the pages read from each stream.
	coveragePages int
	findingPages  int
	// admitKeys, when non-nil, restricts the findings fold to the posture
	// cycle's candidate resource keys; findings for other resources fold
	// into spill instead (or are skipped when spill is nil), so a cycle
	// slice never grows past its candidates plus admitted spill.
	admitKeys map[string]struct{}
	spill     *inspector2PostureAccumulator
	// coveredKeys holds every resource key ListCoverage named for this
	// region during the cycle read (any slice position, ECR digest
	// aliases included), so a covered resource outside the current
	// slice never folds into spill as a degraded finding-only row.
	coveredKeys map[string]struct{}
}

// inCovered reports whether ListCoverage named this finding resource.
func (a *inspector2PostureAccumulator) inCovered(id inspector2PostureIdentity) bool {
	if _, ok := a.coveredKeys[postureIdentityKey(id)]; ok {
		return true
	}
	if id.resourceType == inspector2ResourceTypeECRImage && id.imageDigest != "" {
		_, ok := a.coveredKeys[inspector2ResourceTypeECRImage+"\x00"+id.imageDigest]
		return ok
	}
	return false
}

// postureIdentityKey is the sorted resource key of one posture identity:
// its catalog resource type and ID. The posture cycle watermark is one of
// these keys.
func postureIdentityKey(id inspector2PostureIdentity) string {
	return id.resourceType + "\x00" + id.resourceID
}

// admits reports whether the cycle candidate set admits one finding
// resource: by its own key, by its ECR digest key (a digest-only coverage
// candidate the finding then promotes), or because coverage already
// seeded the entry.
func (a *inspector2PostureAccumulator) admits(id inspector2PostureIdentity) bool {
	key := postureIdentityKey(id)
	if _, ok := a.admitKeys[key]; ok {
		return true
	}
	if id.resourceType == inspector2ResourceTypeECRImage && id.imageDigest != "" {
		if _, ok := a.admitKeys[inspector2ResourceTypeECRImage+"\x00"+id.imageDigest]; ok {
			return true
		}
	}
	_, seeded := a.entries[key]
	return seeded
}

func newInspector2PostureAccumulator(region string, identity VerifiedIdentity) *inspector2PostureAccumulator {
	return &inspector2PostureAccumulator{
		region:   region,
		identity: identity,
		entries:  make(map[string]*inspector2PostureEntry),
	}
}

// appendRecordVulnerabilityPostures fans loader postures into dst under the
// claim account. A blank boundary account takes the claim account. A boundary
// account that differs from the claim account is skipped and counted, never
// rewritten.
func appendRecordVulnerabilityPostures(
	dst []collector.VulnerabilityPostureObservation,
	src []collector.VulnerabilityPostureObservation,
	accountID string,
) ([]collector.VulnerabilityPostureObservation, int) {
	var skipped int
	for _, posture := range src {
		if findingAccountIsForeign(posture.Boundary.AccountID, accountID) {
			skipped++
			continue
		}
		posture.Boundary.AccountID = accountID
		dst = append(dst, posture)
	}
	return dst, skipped
}

func (a *inspector2PostureAccumulator) seedFromCoverage(
	ctx context.Context,
	client *awsinspector2.Client,
	cfg Inspector2FindingsConfig,
) ([]optionalDenial, error) {
	var denials []optionalDenial
	var nextToken *string
	seenTokens := make(map[string]struct{})
	regionResource := "region:" + a.region
	maxPages := cfg.effectiveMaxCoveragePages()

	filterCriteria := coverageFilterCriteria(a.identity.AccountID, "")

	for pages := 0; ; pages++ {
		if pages >= maxPages {
			a.coverageTruncated = true
			a.coverageTruncReason = "COVERAGE_PAGINATION_TRUNCATED"
			denials = append(denials, newPaginationTruncatedDenial("ListCoverage", regionResource, maxPages))
			break
		}
		out, err := client.ListCoverage(ctx, &awsinspector2.ListCoverageInput{
			FilterCriteria: filterCriteria,
			MaxResults:     aws.Int32(inspector2ListCoveragePageSize),
			NextToken:      nextToken,
		})
		if err != nil {
			if code, denied := apiAccessDeniedCode(err); denied {
				a.coverageDenied = true
				denials = append(denials, newPermissionDenial("ListCoverage", regionResource, "inspector2-coverage-unavailable", code))
				return denials, nil
			}
			return denials, fmt.Errorf("inspector2 list coverage: %w", err)
		}
		a.coveragePages++

		for _, covered := range out.CoveredResources {
			a.observeCoverage(covered)
		}

		token := strings.TrimSpace(aws.ToString(out.NextToken))
		if token == "" {
			break
		}
		if _, dup := seenTokens[token]; dup {
			a.coverageTruncated = true
			a.coverageTruncReason = "COVERAGE_PAGINATION_TOKEN_CYCLE"
			denials = append(denials, newPaginationTokenCycleDenial("ListCoverage", regionResource))
			break
		}
		seenTokens[token] = struct{}{}
		nextToken = aws.String(token)
	}
	return denials, nil
}

func (a *inspector2PostureAccumulator) observeCoverage(c inspectortypes.CoveredResource) {
	id, ok := extractCoveragePostureIdentity(c, a.region, a.identity)
	if !ok {
		return
	}
	entry := a.getOrCreateEntry(id)
	status, reason := normalizeInspector2ScanStatus(c.ScanStatus)
	var scannedAt time.Time
	if c.LastScannedAt != nil && !c.LastScannedAt.IsZero() {
		scannedAt = c.LastScannedAt.UTC()
	}

	if c.ScanType == inspectortypes.ScanTypePackage {
		if !entry.hasPackageCoverage {
			// PACKAGE coverage is authoritative for vulnerability scanning and
			// replaces any prior NETWORK/CODE status, reason, and timestamp.
			entry.scanStatus = status
			entry.scanStatusReason = reason
			entry.lastScannedAt = scannedAt
			entry.hasPackageCoverage = true
		} else {
			mergeInspector2CoverageStatus(entry, status, reason, scannedAt)
		}
		entry.hasCoverage = true
		return
	}
	if entry.hasPackageCoverage {
		return
	}
	if !entry.hasCoverage {
		entry.scanStatus = status
		entry.scanStatusReason = reason
		entry.lastScannedAt = scannedAt
		entry.hasCoverage = true
		return
	}
	mergeInspector2CoverageStatus(entry, status, reason, scannedAt)
}

func mergeInspector2CoverageStatus(entry *inspector2PostureEntry, status, reason string, scannedAt time.Time) {
	if inspector2ScanStatusPriority(status) > inspector2ScanStatusPriority(entry.scanStatus) {
		entry.scanStatus = status
		entry.scanStatusReason = reason
	} else if entry.scanStatus == status && entry.scanStatusReason == "" && reason != "" {
		entry.scanStatusReason = reason
	}
	if !scannedAt.IsZero() && scannedAt.After(entry.lastScannedAt) {
		entry.lastScannedAt = scannedAt
	}
}

func (a *inspector2PostureAccumulator) observeFinding(f inspectortypes.Finding) {
	if len(f.Resources) == 0 {
		return
	}
	sevLabel, _ := inspector2SeverityLabelAndScore(f.Severity, f.InspectorScore)
	hasExploit := f.ExploitAvailable == inspectortypes.ExploitAvailableYes
	bucket := classifyInspector2FixBucket(f)
	hasFix := bucket != fixBucketNoFixYet

	seenOnFinding := make(map[string]struct{}, len(f.Resources))
	for _, r := range f.Resources {
		id, ok := extractFindingResourcePostureIdentity(r, a.region, a.identity)
		if !ok {
			continue
		}
		target := a
		if a.admitKeys != nil && !a.admits(id) {
			if a.inCovered(id) {
				// Covered, but not in this slice: its row arrives (or
				// arrived) with full coverage on its own slice. Only
				// resources absent from ListCoverage spill.
				continue
			}
			if a.spill == nil {
				continue
			}
			target = a.spill
		}
		entry := target.getOrCreateEntry(id)
		dedupKey := entry.resourceType + "\x00" + entry.resourceID
		if _, dup := seenOnFinding[dedupKey]; dup {
			continue
		}
		seenOnFinding[dedupKey] = struct{}{}

		entry.totalFindingsCount++
		switch sevLabel {
		case securityfindingv1.SeverityLabelCritical:
			entry.criticalCount++
		case securityfindingv1.SeverityLabelHigh:
			entry.highCount++
		case securityfindingv1.SeverityLabelMedium:
			entry.mediumCount++
		case securityfindingv1.SeverityLabelLow:
			entry.lowCount++
		default:
			entry.informationalCount++
		}
		if hasExploit {
			entry.publicExploitCount++
			if sevLabel == securityfindingv1.SeverityLabelCritical && hasFix {
				entry.criticalWithExploitAndFixCount++
			}
		}
		switch bucket {
		case fixBucketOSUpdate:
			entry.fixOSUpdate++
		case fixBucketKernelReboot:
			entry.fixKernelReboot++
		case fixBucketAppDep:
			entry.fixAppDep++
		default:
			entry.noFixYet++
		}
	}
}

func (a *inspector2PostureAccumulator) markCoverageTruncated(reason string) {
	a.coverageTruncated = true
	if a.coverageTruncReason == "" {
		a.coverageTruncReason = strings.TrimSpace(reason)
	}
}

func (a *inspector2PostureAccumulator) markFindingsTruncated(reason string) {
	a.findingsTruncated = true
	if a.findingsTruncReason == "" {
		a.findingsTruncReason = strings.TrimSpace(reason)
	}
}

func (a *inspector2PostureAccumulator) getOrCreateEntry(id inspector2PostureIdentity) *inspector2PostureEntry {
	key := id.resourceType + "\x00" + id.resourceID
	entry, ok := a.entries[key]
	if !ok && id.resourceType == inspector2ResourceTypeECRImage && id.imageDigest != "" {
		// Promote a digest-only coverage entry when a finding supplies repository_name.
		digestKey := inspector2ResourceTypeECRImage + "\x00" + id.imageDigest
		if existing, found := a.entries[digestKey]; found && existing.repositoryName == "" && id.repositoryName != "" {
			delete(a.entries, digestKey)
			existing.resourceID = id.resourceID
			a.entries[key] = existing
			entry = existing
			ok = true
		}
	}
	if !ok {
		entry = &inspector2PostureEntry{
			accountID:    firstNonBlankString(id.accountID, a.identity.AccountID),
			region:       firstNonBlankString(id.region, a.region),
			resourceType: id.resourceType,
			resourceID:   id.resourceID,
			scanStatus:   securityfindingv1.ScanStatusUnknown,
		}
		a.entries[key] = entry
	}
	mergeInspector2PostureMetadata(entry, id)
	return entry
}

func mergeInspector2PostureMetadata(entry *inspector2PostureEntry, id inspector2PostureIdentity) {
	if entry.accountID == "" {
		entry.accountID = id.accountID
	}
	if entry.region == "" {
		entry.region = id.region
	}
	if entry.resourceARN == "" && id.resourceARN != "" {
		entry.resourceARN = id.resourceARN
	}
	if entry.imageDigest == "" && id.imageDigest != "" {
		entry.imageDigest = id.imageDigest
	}
	if entry.repositoryName == "" && id.repositoryName != "" {
		entry.repositoryName = id.repositoryName
	}
	if len(id.imageTags) > 0 {
		entry.imageTags = mergeUniqueStrings(entry.imageTags, id.imageTags)
	}
	if plat := sanitizeBoundedText(id.platform, 128); plat != "" {
		if entry.platform == "" || (inspector2PlatformIsGeneric(entry.platform) && !inspector2PlatformIsGeneric(plat)) {
			entry.platform = plat
		}
	}
}

func mergeUniqueStrings(existing, incoming []string) []string {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	out := make([]string, 0, len(existing)+len(incoming))
	for _, s := range existing {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	for _, s := range incoming {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func (a *inspector2PostureAccumulator) observations(now time.Time) []collector.VulnerabilityPostureObservation {
	if len(a.entries) == 0 {
		return nil
	}
	keys := make([]string, 0, len(a.entries))
	for k := range a.entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	observedAt := now.UTC().Format(time.RFC3339Nano)
	truncated := a.findingsTruncated || a.coverageTruncated
	truncReason := a.truncationReason()

	out := make([]collector.VulnerabilityPostureObservation, 0, len(keys))
	for _, k := range keys {
		e := a.entries[k]
		scanStatus := e.scanStatus
		scanReason := e.scanStatusReason
		if !e.hasCoverage && a.coverageDenied && scanReason == "" {
			scanReason = "COVERAGE_ACCESS_DENIED"
		}
		if truncated {
			scanStatus = securityfindingv1.ScanStatusTruncated
			scanReason = truncReason
		}
		truncCopy := truncated
		var lastScanned string
		if !e.lastScannedAt.IsZero() {
			lastScanned = e.lastScannedAt.UTC().Format(time.RFC3339Nano)
		}
		out = append(out, collector.VulnerabilityPostureObservation{
			Boundary: collector.Boundary{
				AccountID:   firstNonBlankString(e.accountID, a.identity.AccountID),
				Region:      firstNonBlankString(e.region, a.region),
				ServiceKind: catalog.ServiceInspector2,
			},
			Provider:                       "aws",
			SourceService:                  catalog.ServiceInspector2,
			ResourceType:                   e.resourceType,
			ResourceID:                     e.resourceID,
			ResourceARN:                    e.resourceARN,
			ImageDigest:                    e.imageDigest,
			ImageTags:                      append([]string(nil), e.imageTags...),
			RepositoryName:                 e.repositoryName,
			Platform:                       e.platform,
			ScanStatus:                     scanStatus,
			ScanStatusReason:               scanReason,
			LastScannedAt:                  lastScanned,
			ObservedAt:                     observedAt,
			CriticalCount:                  e.criticalCount,
			HighCount:                      e.highCount,
			MediumCount:                    e.mediumCount,
			LowCount:                       e.lowCount,
			InformationalCount:             e.informationalCount,
			TotalFindingsCount:             e.totalFindingsCount,
			PublicExploitCount:             e.publicExploitCount,
			CriticalWithExploitAndFixCount: e.criticalWithExploitAndFixCount,
			FixOSUpdate:                    e.fixOSUpdate,
			FixKernelReboot:                e.fixKernelReboot,
			FixAppDep:                      e.fixAppDep,
			NoFixYet:                       e.noFixYet,
			Truncated:                      &truncCopy,
			SourceRecordID:                 e.resourceType + ":" + e.resourceID,
		})
	}
	return out
}

func (a *inspector2PostureAccumulator) truncationReason() string {
	switch {
	case a.findingsTruncated && a.coverageTruncated:
		return a.findingsTruncReason + "," + a.coverageTruncReason
	case a.findingsTruncated:
		return firstNonBlankString(a.findingsTruncReason, "FINDINGS_PAGINATION_TRUNCATED")
	case a.coverageTruncated:
		return firstNonBlankString(a.coverageTruncReason, "COVERAGE_PAGINATION_TRUNCATED")
	default:
		return ""
	}
}
