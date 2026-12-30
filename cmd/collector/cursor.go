// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

// The host-owned scope cursor is a Class D
// typed-evidence digest cursor here: every claim still runs the full
// bounded collection, and the cursor value is ScopeCursorDigest over the
// whole emitted fact stream. A clean complete claim whose digest equals a
// guarded, fresh host cursor reports unchanged with zero facts. There is no
// delta-hint consumer and no partial-slice complete: the host treats a
// non-Git complete as a full snapshot.
//
// Note: a result that commits but is not clean advances to
// collector.ScopeCursorUnconfirmed
// instead of holding, because a hold leaves the previous clean digest
// stored against a generation (with host carry-forward rows) that is no
// longer active, and a later clean claim with that digest would wrongly
// confirm it. A confirmed unchanged emits no cursor: the host's
// TouchUnchangedWriter keeps the stored row, including its full_at, so the
// 24h backstop keeps counting from the last full emission.

// cursorBackstopMaxAge forces a full emit once the stored full_at is at
// least this old, whatever the digest says.
const cursorBackstopMaxAge = 24 * time.Hour

// cursorReasonUnconfirmed labels the sentinel advance on stderr. The host
// counts it as an ordinary advance, so this reason is what keeps the
// degraded-claim rate visible to operators.
const cursorReasonUnconfirmed = "unconfirmed_degraded"

// hostCursor is the host-injected cursor state for one claim, extracted
// from Request.Config before any config parsing. A malformed or oversized
// injection fails open: found is false and invalidReason names why, so the
// claim runs a full scan instead of failing terminal.
type hostCursor struct {
	state         scopecursor.State
	found         bool
	invalidReason string
}

// extractHostCursor strips host_scope_cursor from the request config and
// returns the remaining config for the normal parsers. The caller's map is
// never mutated.
func extractHostCursor(config map[string]any) (hostCursor, map[string]any) {
	state, found, stripped, invalidReason := scopecursor.ExtractFromConfig(config)
	return hostCursor{state: state, found: found, invalidReason: invalidReason}, stripped
}

// cursorFingerprintInput is the fixed struct hashed into
// config_fingerprint: the effective non-secret configuration that shapes
// one scope's emission. It never carries credentials (the external ID, the
// redaction key or its env reference), the per-claim rotation seed or work
// key, the generation, the fencing token, the freshness hint, or the
// snapshot directory. The role ARN enters only as its SHA-256. Leaving the
// redaction key out is safe only because a rotated key changes the ECS
// marker payloads, which moves ScopeCursorDigest; the fingerprint is
// defense in depth, the full-stream digest is the correctness guard.
type cursorFingerprintInput struct {
	Mode             string                            `json:"mode"`
	ScopeID          string                            `json:"scope_id"`
	InstanceID       string                            `json:"instance_id"`
	InputPath        string                            `json:"input_path,omitempty"`
	SourceURI        string                            `json:"source_uri"`
	AccountID        string                            `json:"account_id,omitempty"`
	Regions          []string                          `json:"regions,omitempty"`
	Services         []string                          `json:"services,omitempty"`
	RoleARNSHA256    string                            `json:"role_arn_sha256,omitempty"`
	Limits           collector.ResourceUse             `json:"limits"`
	GuardDuty        live.GuardDutyFindingsConfig      `json:"guardduty"`
	SecurityHub      live.SecurityHubFindingsConfig    `json:"securityhub"`
	Inspector2       live.Inspector2FindingsConfig     `json:"inspector2"`
	DelegatedAdmin   live.DelegatedAdminFindingsConfig `json:"delegated_admin"`
	TrustedAdvisor   live.TrustedAdvisorConfig         `json:"trusted_advisor"`
	CloudTrailLookup live.CloudTrailLookupConfig       `json:"cloudtrail_lookup"`
	SSMHostInventory live.SSMHostInventoryConfig       `json:"ssm_host_inventory"`
	Retry            live.RetryConfig                  `json:"retry"`
}

// cursorConfigFingerprint hashes the effective non-secret configuration of
// one parsed plan (cursorFingerprintInputFor).
func cursorConfigFingerprint(plan stdioPlan) string {
	// A fixed struct of strings, numbers, bools, slices, and string maps
	// always marshals; an empty fingerprint fails GuardMatch, so a future
	// unencodable field degrades to a full emit, never a false unchanged.
	encoded, err := json.Marshal(cursorFingerprintInputFor(plan))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// cursorFingerprintInputFor builds the fingerprint input. Region and
// service lists are sorted and deduplicated so allowlist order never moves
// the fingerprint.
func cursorFingerprintInputFor(plan stdioPlan) cursorFingerprintInput {
	input := cursorFingerprintInput{
		Mode:       "file",
		ScopeID:    strings.TrimSpace(plan.claim.Scope.ID),
		InstanceID: strings.TrimSpace(plan.claim.InstanceID),
		InputPath:  plan.inputPath,
		SourceURI:  strings.TrimSpace(plan.sourceURI),
		Limits:     plan.limits,
	}
	if plan.liveMode {
		cfg := plan.live
		input.Mode = "live"
		input.InputPath = ""
		input.SourceURI = strings.TrimSpace(cfg.SourceURI)
		input.Limits = cfg.Limits
		input.AccountID = cfg.AccountID
		input.Regions = sortedUnique(cfg.Regions)
		input.Services = sortedUnique(cfg.Services)
		if role := strings.TrimSpace(cfg.RoleARN); role != "" {
			sum := sha256.Sum256([]byte(role))
			input.RoleARNSHA256 = hex.EncodeToString(sum[:])
		}
		input.GuardDuty = cfg.GuardDutyFindings
		input.SecurityHub = cfg.SecurityHubFindings
		input.Inspector2 = cfg.Inspector2Findings
		input.DelegatedAdmin = cfg.DelegatedAdminFindings
		input.TrustedAdvisor = cfg.TrustedAdvisor
		input.CloudTrailLookup = cfg.CloudTrailLookup
		input.SSMHostInventory = cfg.SSMHostInventory
		input.Retry = cfg.Retry
	}
	return input
}

func sortedUnique(values []string) []string {
	out := slices.Clone(values)
	slices.Sort(out)
	return slices.Compact(out)
}

// applyHostCursor decides the cursor for one collected result before
// paging and, when a guarded fresh cursor confirms a clean complete
// collection, replaces the result with an unchanged outcome. It writes one
// cursor_decision line per claim (plus one ignored_invalid line for a
// malformed injection) to stderr.
//
//   - retryable and terminal results never carry a cursor.
//   - an unchanged result from the legacy freshness.previousDigest path
//     (reachable only without a valid host cursor) carries none.
//   - a result that commits but is not clean keeps every fact and advances
//     to the unconfirmed sentinel, never a hold.
//   - a clean complete result whose digest equals a guard-matching cursor
//     younger than the backstop becomes unchanged with no cursor.
//   - any other clean complete result emits in full and advances the cursor
//     to its digest with fresh guard metadata.
func applyHostCursor(ctx context.Context, result sdk.Result, cursor hostCursor, fingerprint string, now time.Time, logger *slog.Logger) (sdk.Result, *scopecursor.Update) {
	if cursor.invalidReason != "" {
		scopecursor.LogDecisionContext(ctx, logger, scopecursor.DecisionIgnoredInvalid, cursor.invalidReason)
	}
	switch result.State {
	case sdk.ResultRetryable, sdk.ResultTerminal:
		return result, nil
	case sdk.ResultUnchanged:
		scopecursor.LogDecisionContext(ctx, logger, scopecursor.DecisionUnchanged, "previous_digest")
		return result, nil
	}
	fullAt := result.Generation.ObservedAt
	if fullAt.IsZero() {
		fullAt = now
	}
	metadata := scopecursor.NewMetadata(fingerprint, collector.ScopeCursorDigestVersion, fullAt, nil)
	digest, err := collector.ScopeCursorDigest(result.Facts)
	if err != nil || !collector.ScopeCursorClean(result.State, result.Statuses, result.Facts) {
		scopecursor.LogDecisionContext(ctx, logger, scopecursor.DecisionAdvanced, cursorReasonUnconfirmed)
		return result, &scopecursor.Update{CursorValue: collector.ScopeCursorUnconfirmed, Metadata: metadata}
	}
	decision, reason := scopecursor.DecisionAdvanced, ""
	switch {
	case !cursor.found:
		decision = scopecursor.DecisionMiss
	case !scopecursor.GuardMatch(cursor.state, fingerprint, collector.ScopeCursorDigestVersion):
		decision, reason = scopecursor.DecisionMiss, "guard_mismatch"
	case scopecursor.BackstopDue(cursor.state, now, cursorBackstopMaxAge):
		decision = scopecursor.DecisionBackstopForced
	case cursor.state.CursorValue == digest:
		scopecursor.LogDecisionContext(ctx, logger, scopecursor.DecisionUnchanged, "")
		return cursorUnchangedResult(result.Claim, now), nil
	}
	scopecursor.LogDecisionContext(ctx, logger, decision, reason)
	return result, &scopecursor.Update{CursorValue: digest, Metadata: metadata}
}

// cursorUnchangedResult is the unchanged shape a confirmed cursor reports:
// no facts, the claim's generation, and an explicit freshness hint naming
// the cursor so operators can tell it from the previousDigest path.
func cursorUnchangedResult(claim sdk.Claim, now time.Time) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultUnchanged,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: now.UTC(), FreshnessHint: "unchanged-scope-cursor"},
		Statuses:        []sdk.Status{{Class: sdk.StatusComplete, FactCount: 0}},
	}
}
