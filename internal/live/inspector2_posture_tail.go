// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	awsinspector2 "github.com/aws/aws-sdk-go-v2/service/inspector2"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// A region's vulnerability posture is the one unbounded part of Inspector v2:
// ListCoverage plus a fold of every active finding. It is read last, after
// every service of every region and after the end-of-pass throttle retries, so
// it spends only the claim time nothing else needs
// (eshu-hq/eshu-collector-aws-cloud#105). A read that ends early keeps what it
// folded, marks those rows truncated, and raises one warning with effect
// posture-truncated; core keeps the region's prior posture on that effect.

// effectPostureTruncated is the warning effect of a posture read that did not
// finish. It is deliberately not loader-failed: the region's other Inspector v2
// facts are complete and current.
const effectPostureTruncated = "posture-truncated"

// Truncation reasons a posture read adds to scan_status_reason and reports as
// the warning error_code.
const (
	reasonCoverageClaimBudget = "COVERAGE_CLAIM_BUDGET_TRUNCATED"
	reasonFindingsClaimBudget = "FINDINGS_CLAIM_BUDGET_TRUNCATED"
	reasonCoverageReadError   = "COVERAGE_READ_ERROR_TRUNCATED"
	reasonFindingsReadError   = "FINDINGS_READ_ERROR_TRUNCATED"
	reasonRecordBudget        = "RECORD_BUDGET_TRUNCATED"
	reasonPayloadBudget       = "PAYLOAD_BUDGET_TRUNCATED"
	reasonPostureCycle        = "POSTURE_CYCLE_PARTIAL"
)

// stop_reason values of the warning.
const (
	stopClaimDeadline = "claim_deadline"
	stopRecordBudget  = "record_budget"
	stopPayloadBudget = "payload_budget"
	stopReadError     = "read_error"
	stopPostureCycle  = "posture_cycle"
)

// The two streams of a posture read, as the warning names them.
const (
	postureStreamCoverage = "coverage"
	postureStreamFindings = "findings"
)

// postureTail is one region's posture read, queued while the services are read.
// tally is the foreign-account count of the recorded bounded read, which the
// posture read adds to.
type postureTail struct {
	region string
	tally  *foreignAccountTally
}

// postureCut says where and why a region's posture stopped early.
type postureCut struct {
	stream, stopReason, errorClass, reason string
	// awsCode is the error code of a read error; empty for a deadline cut.
	awsCode              string
	pagesRead, pageLimit int
}

// postureRead is what one region's posture read produced.
type postureRead struct {
	postures []collector.VulnerabilityPostureObservation
	denials  []optionalDenial
	// cut is nil when both streams were read to their end or to a page bound.
	cut                         *postureCut
	coveragePages, findingPages int
	// Posture cycle signals for the posture read log line; zero on the
	// legacy one-pass tail.
	cycleType                      string
	cycleSliceRows, cycleShardRows int
	cycleClaims                    int
	cycleAgeSeconds                int64
	cycleComplete                  bool
}

// readInspector2Posture reads one region's posture: ListCoverage, then the fold
// of every active finding. The claim deadline or any other read error ends it
// early and keeps what was folded; only a canceled claim is returned as an
// error.
func readInspector2Posture(
	ctx context.Context,
	client *awsinspector2.Client,
	region string,
	identity VerifiedIdentity,
	cfg Inspector2FindingsConfig,
	tally *foreignAccountTally,
	now time.Time,
) (postureRead, error) {
	var read postureRead
	acc := newInspector2PostureAccumulator(region, identity)
	stream := postureStreamCoverage
	err := ctx.Err()
	if err == nil {
		read.denials, err = acc.seedFromCoverage(ctx, client, cfg)
	}
	if err == nil {
		stream = postureStreamFindings
		var denials []optionalDenial
		denials, err = inspector2FoldFindings(ctx, client, identity, cfg, acc, tally)
		read.denials = append(read.denials, denials...)
	}
	read.coveragePages, read.findingPages = acc.coveragePages, acc.findingPages
	if err != nil {
		cut, canceled := cutPosture(ctx, stream, err)
		if canceled != nil {
			return read, fmt.Errorf("inspector2 posture read in %s: %w", region, canceled)
		}
		switch stream {
		case postureStreamCoverage:
			cut.pagesRead, cut.pageLimit = acc.coveragePages, cfg.effectiveMaxCoveragePages()
			acc.markCoverageTruncated(cut.reason)
		default:
			cut.pagesRead, cut.pageLimit = acc.findingPages, cfg.effectiveMaxFindingPages()
			acc.markFindingsTruncated(cut.reason)
		}
		read.cut = &cut
	}
	read.postures = dropForeignAccountPostures(acc.observations(now), strings.TrimSpace(identity.AccountID), tally)
	return read, nil
}

// cutPosture classifies the error that stopped a posture stream. A canceled
// claim context is not a truncation: context.Canceled is returned so the claim
// fails. Otherwise an expired claim deadline wins over whatever the interrupted
// call reported, a canceled call included.
func cutPosture(ctx context.Context, stream string, err error) (postureCut, error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return postureCut{}, context.Canceled
	}
	cut := postureCut{stream: stream}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		cut.stopReason, cut.errorClass = stopClaimDeadline, awsv1.ErrorClassNetworkTimeout
		cut.reason = reasonFindingsClaimBudget
		if stream == postureStreamCoverage {
			cut.reason = reasonCoverageClaimBudget
		}
		return cut, nil
	}
	cut.stopReason = stopReadError
	cut.errorClass, cut.awsCode = loaderErrorClass(err)
	cut.reason = reasonFindingsReadError
	if stream == postureStreamCoverage {
		cut.reason = reasonCoverageReadError
	}
	return cut, nil
}

// postureTruncatedWarning builds the one warning a truncated region raises. Its
// operation, resource, and effect are part of the fact's identity.
func postureTruncatedWarning(accountID, region string, cut postureCut) collector.WarningObservation {
	operation := "ListFindings"
	if cut.stream == postureStreamCoverage {
		operation = "ListCoverage"
	}
	message := fmt.Sprintf("inspector2/%s vulnerability posture truncated: %s read stopped by %s after %d of at most %d page(s)",
		region, cut.stream, cut.stopReason, cut.pagesRead, cut.pageLimit)
	if cut.stopReason == stopRecordBudget {
		message = fmt.Sprintf("inspector2/%s vulnerability posture truncated: rows exceed the claim record budget", region)
	}
	if cut.stopReason == stopPostureCycle {
		message = fmt.Sprintf("inspector2/%s vulnerability posture truncated: posture cycle slice, the rest follows on later claims", region)
	}
	attributes := map[string]any{
		"operation": operation, "resource": "region:" + region, "effect": effectPostureTruncated,
		"error_code": cut.reason, "stream": cut.stream, "pages_read": cut.pagesRead,
		"page_limit": cut.pageLimit, "stop_reason": cut.stopReason,
	}
	if cut.awsCode != "" {
		attributes["aws_error_code"] = cut.awsCode
	}
	return collector.WarningObservation{
		Boundary:    collector.Boundary{AccountID: accountID, Region: region, ServiceKind: catalog.ServiceInspector2},
		WarningKind: awsv1.WarningKindLoaderFailed, ErrorClass: cut.errorClass,
		Message:        message,
		SourceRecordID: catalog.ServiceInspector2 + ":" + region,
		Attributes:     attributes,
	}
}

// readPostureTails reads every queued region's posture, in region-name
// order, and folds each into the outcome. The name order keeps the posture
// rows (and the record-budget cut that drops from the end of them) stable
// when the claim-budget rotation read the services in another order. Only
// a canceled claim is an error.
func (c Collector) readPostureTails(ctx context.Context, outcome *Outcome, config Config, readers map[string]regionReader) error {
	tails := outcome.postureTails
	outcome.postureTails = nil
	slices.SortStableFunc(tails, func(a, b postureTail) int {
		return strings.Compare(a.region, b.region)
	})
	if len(tails) > 0 && postureCycleEnabled(config) {
		return c.readPostureTailsCycle(ctx, outcome, config, tails, readers)
	}
	postureCfg := config.Inspector2Findings
	postureCfg.DelegatedAdmin = resolveDelegated(postureCfg.DelegatedAdmin, config.DelegatedAdminFindings)
	for _, tail := range tails {
		reader := readers[tail.region]
		start := time.Now()
		var readRetries atomic.Int64
		read, err := readInspector2Posture(contextWithReadRetryCounter(ctx, &readRetries), awsinspector2.NewFromConfig(reader.cfg), tail.region,
			reader.identity, postureCfg, tail.tally, c.now())
		outcome.recordForeignAccountSkips(ctx, config.AccountID, catalog.ServiceInspector2, tail.region, tail.tally)
		c.logPostureRead(ctx, config.AccountID, tail.region, time.Since(start), read, int(readRetries.Load()), err)
		if err != nil {
			return err
		}
		outcome.recordPostureRead(ctx, config, tail.region, read)
	}
	return nil
}

// logPostureRead leaves one structured line per region's posture read.
// ctx carries the claim's active span so the canonical handler stamps
// trace_id/span_id on the record and on the posture telemetry.
func (c Collector) logPostureRead(ctx context.Context, accountID, region string, elapsed time.Duration, read postureRead, sdkRetries int, err error) {
	outcome, stop, code := readOutcomeOK, "", ""
	switch {
	case err != nil:
		outcome = "canceled"
	case read.cut != nil:
		outcome, stop, code = "truncated", read.cut.stopReason, read.cut.reason
	case len(read.denials) > 0:
		outcome = readOutcomeOptionalDenial
	}
	log := c.logger().With("account_id", accountID, "service", catalog.ServiceInspector2, "region", region)
	attrs := []any{
		"duration_ms", elapsed.Milliseconds(), "coverage_pages", read.coveragePages,
		"finding_pages", read.findingPages, "rows", len(read.postures),
		"outcome", outcome, "stop_reason", stop, "error_code", code,
		"sdk_retries", sdkRetries,
		"cycle_type", read.cycleType, "cycle_slice_rows", read.cycleSliceRows,
		"cycle_shard_rows", read.cycleShardRows, "cycle_claims", read.cycleClaims,
		"cycle_age_seconds", read.cycleAgeSeconds, "cycle_complete", read.cycleComplete,
	}
	recordPostureTelemetry(ctx, outcome, read.coveragePages, read.findingPages, elapsed)
	if outcome == readOutcomeOK || outcome == readOutcomeOptionalDenial {
		log.InfoContext(ctx, "posture read", attrs...)
		return
	}
	log.WarnContext(ctx, "posture read", attrs...)
}

// recordPostureRead folds one region's posture into the outcome: the rows, the
// optional-denial warnings the read raised, and the one truncation warning.
func (o *Outcome) recordPostureRead(ctx context.Context, config Config, region string, read postureRead) {
	accountID := config.AccountID
	if len(read.denials) > 0 {
		// One warning per denial and one line for all of them, counted as the
		// posture's own (inspector2_record_budget.go).
		o.degradeServiceAttempt(catalog.ServiceInspector2, region)
		o.recordDenials(accountID, catalog.ServiceInspector2, region, &optionalReadDenied{denials: read.denials})
		o.postureWarnings += len(read.denials)
		o.postureWarningLines++
	}
	start := len(o.VulnerabilityPostures)
	var skipped int
	o.VulnerabilityPostures, skipped = appendRecordVulnerabilityPostures(o.VulnerabilityPostures, read.postures, accountID)
	o.SkippedForeignAccount += skipped
	if skipped > 0 {
		logFanOutForeignAccountSkips(ctx, catalog.ServiceInspector2, region, accountID, skipped)
	}
	o.postureRegions = append(o.postureRegions, postureRegion{
		region: region, start: start, end: len(o.VulnerabilityPostures),
		findingPages: read.findingPages, findingPageLimit: config.Inspector2Findings.effectiveMaxFindingPages(),
		warned: read.cut != nil,
	})
	if read.cut != nil {
		o.recordPostureWarning(accountID, region, *read.cut)
	}
}

// recordPostureWarning adds the truncation warning of one region. The warning
// line makes the claim partial, which is what lets the typed warning be emitted.
func (o *Outcome) recordPostureWarning(accountID, region string, cut postureCut) {
	// A truncated posture read is degraded coverage, never a clean read.
	o.degradeServiceAttempt(catalog.ServiceInspector2, region)
	o.Warnings = append(o.Warnings, fmt.Sprintf("%s/%s: vulnerability posture truncated (%s)",
		catalog.ServiceInspector2, region, cut.stopReason))
	warning := postureTruncatedWarning(accountID, region, cut)
	o.stampLoaderFailedObservation(&warning)
	o.WarningObservations = append(o.WarningObservations, warning)
	o.postureWarnings++
	o.postureWarningLines++
}
