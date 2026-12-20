// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

const (
	// DefaultMaxAnchorsPerGeneration caps anchors per (account, region).
	DefaultMaxAnchorsPerGeneration = 20
	// WarningKindCloudTrailLookupCapped marks cap warnings.
	WarningKindCloudTrailLookupCapped = "cloudtrail_lookup_capped"
	errorClassAnchorCapReached        = "anchor_cap_reached"
	errorClassEventCapReached         = "event_cap_reached"
	lookupOperationName               = "LookupEvents"

	lookupOutcomeOK         = "ok"
	lookupOutcomeEmpty      = "empty"
	lookupOutcomePermission = "permission_denied"
	lookupOutcomeThrottled  = "throttled"
	lookupOutcomeCapped     = "capped"
	lookupOutcomeError      = "error"
	cloudTrailServiceKind   = "cloudtrail"
)

// ActivityEnricher performs opt-in bounded enrichment for one boundary.
type ActivityEnricher struct {
	Client       ActivityLookupClient
	TargetConfig CloudTrailLookupConfig
	EnvEnabled   bool
	MaxAnchors   int
	Logger       *slog.Logger
	Clock        func() time.Time
}

func hashLookupAnchor(kind, value string) string {
	sum := sha256.Sum256([]byte(kind + ":" + value))
	return hex.EncodeToString(sum[:8])
}

func lookupWarning(boundary collector.Boundary, kind, class, message, effect string, attrs map[string]any) collector.WarningObservation {
	merged := map[string]any{
		"operation": lookupOperationName,
		"resource":  "region:" + boundary.Region,
		"effect":    effect,
	}
	for k, v := range attrs {
		merged[k] = v
	}
	return collector.WarningObservation{
		Boundary: boundary, WarningKind: kind, ErrorClass: class, Message: message,
		SourceRecordID: lookupOperationName + ":" + boundary.Region + ":" + effect,
		Attributes:     merged,
	}
}

func lookupDeadlineWarning(boundary collector.Boundary, skipped int) collector.WarningObservation {
	return lookupWarning(boundary, awsv1.WarningKindLoaderFailed, awsv1.ErrorClassNetworkTimeout,
		"cloudtrail:LookupEvents stopped: collection deadline exceeded", "cloudtrail-lookup-deadline-exceeded",
		map[string]any{"stop_reason": stopClaimDeadline, "skipped_anchors": skipped})
}

// Enrich runs bounded enrichment. Permission, throttle, cap, transient
// errors, and an expired collection deadline become warnings and never fail
// the claim; context cancellation and a missing client when enabled return an
// error. A deadline stops the remaining anchors and keeps every summary
// already collected.
func (e *ActivityEnricher) Enrich(ctx context.Context, boundary collector.Boundary, anchors []FindingAnchor) ([]collector.CloudTrailActivitySummaryObservation, []collector.WarningObservation, error) {
	if e == nil || !IsLookupEnabled(e.TargetConfig, e.EnvEnabled) {
		return nil, nil, nil
	}
	if e.Client == nil {
		return nil, nil, fmt.Errorf("cloudtrail activity lookup client is required when lookup is enabled")
	}
	if strings.TrimSpace(boundary.ServiceKind) == "" {
		boundary.ServiceKind = cloudTrailServiceKind
	}
	if boundary.ObservedAt.IsZero() {
		boundary.ObservedAt = e.now()
	}
	eligible := dedupeAnchorsInBatch(anchors)
	if len(eligible) == 0 {
		return nil, nil, nil
	}
	sortAnchors(eligible)
	maxAnchors := e.MaxAnchors
	if maxAnchors <= 0 || maxAnchors > DefaultMaxAnchorsPerGeneration {
		maxAnchors = DefaultMaxAnchorsPerGeneration
	}
	var summaries []collector.CloudTrailActivitySummaryObservation
	var warnings []collector.WarningObservation
	if len(eligible) > maxAnchors {
		dropped := len(eligible) - maxAnchors
		eligible = eligible[:maxAnchors]
		warnings = append(warnings, lookupWarning(boundary, WarningKindCloudTrailLookupCapped, errorClassAnchorCapReached,
			fmt.Sprintf("cloudtrail bounded lookup capped at %d anchors (%d dropped)", maxAnchors, dropped),
			"cloudtrail-lookup-anchor-cap", map[string]any{"cap_kind": "anchors", "max_anchors": maxAnchors, "dropped_anchors": dropped}))
	}
	var throttledCount, truncatedCount, errorCount int
	deadlineHit := false
	skippedAnchors := 0
	for idx, anchor := range eligible {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				deadlineHit, skippedAnchors = true, len(eligible)-idx
				break
			}
			return summaries, warnings, fmt.Errorf("cloudtrail activity enrichment canceled: %w", err)
		}
		res, err := e.Client.LookupActivity(ctx, ActivityLookupRequest{
			AnchorKind: anchor.AnchorKind, AnchorValue: anchor.AnchorValue,
			WindowStart: anchor.WindowStart, WindowEnd: anchor.WindowEnd,
			MaxEvents: awsv1.CloudTrailActivityMaxEvents,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				e.audit(ctx, boundary, anchor, 0, lookupOutcomeError, false, classifyLookupErrorReason(err))
				return summaries, warnings, fmt.Errorf("cloudtrail activity lookup canceled: %w", err)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				e.audit(ctx, boundary, anchor, 0, lookupOutcomeError, false, classifyLookupErrorReason(err))
				deadlineHit, skippedAnchors = true, len(eligible)-idx-1
				break
			}
			outcome := classifyLookupOutcome(err)
			e.audit(ctx, boundary, anchor, 0, outcome, false, classifyLookupErrorReason(err))
			if errors.Is(err, ErrLookupPermissionDenied) {
				warnings = append(warnings, lookupWarning(boundary, awsv1.WarningKindPermissionDenied, awsv1.ErrorClassAccessDenied,
					"cloudtrail:LookupEvents denied by IAM or SCP policy", "cloudtrail-lookup-permission-denied",
					map[string]any{"finding_uid": anchor.FindingUID}))
				break
			}
			if errors.Is(err, ErrLookupThrottled) {
				throttledCount++
				continue
			}
			errorCount++
			continue
		}
		events := res.Events
		truncated := res.Truncated
		if len(events) > awsv1.CloudTrailActivityMaxEvents {
			events = events[:awsv1.CloudTrailActivityMaxEvents]
			truncated = true
		}
		outcome := lookupOutcomeOK
		switch {
		case truncated:
			outcome = lookupOutcomeCapped
			truncatedCount++
		case len(events) == 0:
			outcome = lookupOutcomeEmpty
		}
		e.audit(ctx, boundary, anchor, len(events), outcome, truncated, "")
		source := strings.TrimSpace(anchor.SourceService)
		if source == "" {
			source = "guardduty"
		}
		summaries = append(summaries, collector.CloudTrailActivitySummaryObservation{
			Boundary: boundary, AnchorFindingUID: anchor.FindingUID, AnchorFindingUpdatedAt: anchor.UpdatedAt,
			AnchorKind: anchor.AnchorKind, AnchorValue: anchor.AnchorValue,
			WindowStart: anchor.WindowStart.UTC().Format(time.RFC3339), WindowEnd: anchor.WindowEnd.UTC().Format(time.RFC3339),
			Events: events, Truncated: truncated, SourceService: source,
		})
	}
	if deadlineHit {
		warnings = append(warnings, lookupDeadlineWarning(boundary, skippedAnchors))
	}
	if truncatedCount > 0 {
		warnings = append(warnings, lookupWarning(boundary, WarningKindCloudTrailLookupCapped, errorClassEventCapReached,
			fmt.Sprintf("cloudtrail bounded lookup truncated %d anchor(s) at %d events", truncatedCount, awsv1.CloudTrailActivityMaxEvents),
			"cloudtrail-lookup-event-cap", map[string]any{"cap_kind": "events", "max_events": awsv1.CloudTrailActivityMaxEvents, "truncated_anchors": truncatedCount}))
	}
	if throttledCount > 0 {
		warnings = append(warnings, lookupWarning(boundary, collector.WarningThrottleSustained, awsv1.ErrorClassThrottled,
			fmt.Sprintf("cloudtrail:LookupEvents throttled for %d anchor(s)", throttledCount),
			"cloudtrail-lookup-throttled", map[string]any{"throttled_anchors": throttledCount}))
	}
	if errorCount > 0 {
		warnings = append(warnings, lookupWarning(boundary, awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError,
			fmt.Sprintf("cloudtrail:LookupEvents failed for %d anchor(s)", errorCount),
			"cloudtrail-lookup-failed", map[string]any{"failed_anchors": errorCount}))
	}
	return summaries, warnings, nil
}

func (e *ActivityEnricher) now() time.Time {
	if e != nil && e.Clock != nil {
		return e.Clock().UTC()
	}
	return time.Now().UTC()
}

func (e *ActivityEnricher) audit(ctx context.Context, boundary collector.Boundary, anchor FindingAnchor, eventCount int, outcome string, truncated bool, errorReason string) {
	logger := e.Logger
	if logger == nil {
		return
	}
	attrs := []any{
		"finding_uid", anchor.FindingUID, "account_id", boundary.AccountID, "region", boundary.Region,
		"anchor_kind", anchor.AnchorKind, "anchor_hash", hashLookupAnchor(anchor.AnchorKind, anchor.AnchorValue),
		"window_start", anchor.WindowStart.UTC().Format(time.RFC3339), "window_end", anchor.WindowEnd.UTC().Format(time.RFC3339),
		"event_count", eventCount, "outcome", outcome, "truncated", truncated,
	}
	if errorReason != "" {
		attrs = append(attrs, "error_reason", errorReason)
		logger.WarnContext(ctx, "aws cloudtrail bounded lookup failed", attrs...)
		return
	}
	logger.InfoContext(ctx, "aws cloudtrail bounded lookup completed", attrs...)
}

func classifyLookupOutcome(err error) string {
	switch {
	case errors.Is(err, ErrLookupPermissionDenied):
		return lookupOutcomePermission
	case errors.Is(err, ErrLookupThrottled):
		return lookupOutcomeThrottled
	default:
		return lookupOutcomeError
	}
}

func classifyLookupErrorReason(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "context_deadline_exceeded"
	case errors.Is(err, ErrLookupPermissionDenied):
		return "permission_denied"
	case errors.Is(err, ErrLookupThrottled):
		return "throttled"
	}
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		if code := sanitizeLookupToken(coded.ErrorCode(), 64); code != "" {
			return "api_error:" + code
		}
	}
	if typ := sanitizeLookupToken(fmt.Sprintf("%T", err), 64); typ != "" {
		return "error_type:" + typ
	}
	return "unknown_error"
}

func sanitizeLookupToken(raw string, maxLen int) string {
	trimmed := strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range trimmed {
		if b.Len() >= maxLen {
			break
		}
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' || r == ':' || r == '*':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// enrichCloudTrailActivity groups this claim's GuardDuty findings by region
// and enriches each region. Failures degrade to warnings and never fail the
// claim: an expired collection deadline records one deadline warning, stops
// the remaining regions, and keeps everything already collected.
func (c Collector) enrichCloudTrailActivity(ctx context.Context, outcome *Outcome, config Config, envEnabled bool) error {
	if !IsLookupEnabled(config.CloudTrailLookup, envEnabled) {
		return nil
	}
	byRegion := make(map[string][]collector.SecurityFindingObservation)
	for _, f := range outcome.SecurityFindings {
		// CloudTrail enrichment stays claim-account scoped: member
		// findings admitted by delegated-admin collection must not
		// spend the claim account's lookup budget or emit summaries
		// stamped with the claim account.
		if findingAccountIsForeign(f.Boundary.AccountID, config.AccountID) {
			continue
		}
		region := strings.TrimSpace(f.Boundary.Region)
		if region == "" {
			continue
		}
		byRegion[region] = append(byRegion[region], f)
	}
	regions := make([]string, 0, len(byRegion))
	for r := range byRegion {
		regions = append(regions, r)
	}
	sort.Strings(regions)
	for _, region := range regions {
		anchors := ExtractGuardDutyAnchors(byRegion[region], c.now())
		if len(anchors) == 0 {
			continue
		}
		boundary := collector.Boundary{AccountID: config.AccountID, Region: region, ServiceKind: cloudTrailServiceKind, ObservedAt: c.now()}
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				w := lookupDeadlineWarning(boundary, len(anchors))
				outcome.WarningObservations = append(outcome.WarningObservations, w)
				outcome.Warnings = append(outcome.Warnings, "cloudtrail/"+region+": "+w.Message)
				return nil
			}
			return fmt.Errorf("cloudtrail activity enrichment canceled: %w", err)
		}
		client, err := c.cloudTrailLookupClient(ctx, config, region)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				return fmt.Errorf("cloudtrail lookup client canceled: %w", err)
			}
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				w := lookupDeadlineWarning(boundary, len(anchors))
				outcome.WarningObservations = append(outcome.WarningObservations, w)
				outcome.Warnings = append(outcome.Warnings, "cloudtrail/"+region+": "+w.Message)
				return nil
			}
			w := lookupWarning(boundary, awsv1.WarningKindLoaderFailed, awsv1.ErrorClassLoaderError,
				"cloudtrail:LookupEvents client unavailable for "+region, "cloudtrail-lookup-failed", map[string]any{"failed_anchors": len(anchors)})
			outcome.WarningObservations = append(outcome.WarningObservations, w)
			outcome.Warnings = append(outcome.Warnings, "cloudtrail/"+region+": lookup client unavailable")
			continue
		}
		enricher := &ActivityEnricher{Client: client, TargetConfig: config.CloudTrailLookup, EnvEnabled: envEnabled, Logger: c.logger(), Clock: c.now}
		summaries, warnings, err := enricher.Enrich(ctx, boundary, anchors)
		if err != nil {
			return err
		}
		outcome.CloudTrailActivitySummaries = append(outcome.CloudTrailActivitySummaries, summaries...)
		for _, w := range warnings {
			outcome.WarningObservations = append(outcome.WarningObservations, w)
			outcome.Warnings = append(outcome.Warnings, "cloudtrail/"+region+": "+w.Message)
		}
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return fmt.Errorf("cloudtrail activity enrichment canceled: %w", err)
		}
	}
	return nil
}

func (c Collector) cloudTrailLookupClient(ctx context.Context, config Config, region string) (ActivityLookupClient, error) {
	reader, err := c.openRegion(ctx, config, region)
	if err != nil {
		return nil, err
	}
	if c.CloudTrailLookupFactory != nil {
		client := c.CloudTrailLookupFactory(ctx, reader.cfg, config.AccountID, region)
		if client == nil {
			return nil, fmt.Errorf("cloudtrail lookup factory returned nil client")
		}
		return client, nil
	}
	return NewLookupClient(reader.cfg, region, sharedLookupLimiter(config.AccountID, region)), nil
}
