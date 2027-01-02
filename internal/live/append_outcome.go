// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"sort"
	"strings"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
)

// AppendOutcomeFacts appends every typed observation family in one
// Outcome to result, in the single order production relies on. Both
// cmd/collector/collectLivePlan and the pipeline parity test call this
// function, so deleting or reordering an appender here fails the test
// instead of silently dropping a fact family in production.
//
// It also reports the typed-evidence digest: a stable hash over exactly
// the typed facts appended here, never the transitional placeholder
// facts. Freshness and health key off this digest, so deleting or
// reordering an appender changes it and fails the digest test instead of
// silently shifting what freshness compares.
func AppendOutcomeFacts(result sdk.Result, outcome Outcome, sourceURI string, limits collector.ResourceUse) (sdk.Result, string, error) {
	return AppendOutcomeFactsContext(context.Background(), result, outcome, sourceURI, limits)
}

// AppendOutcomeFactsContext is AppendOutcomeFacts with the caller's
// context, so its payload-budget warning goes through the canonical
// logger the command attached instead of any process-default logger.
func AppendOutcomeFactsContext(ctx context.Context, result sdk.Result, outcome Outcome, sourceURI string, limits collector.ResourceUse) (sdk.Result, string, error) {
	var err error
	// Measure posture payloads once more with the claim instance the
	// appender stamps: a row the collection pass sized without it can land
	// a few bytes over the limit here. Dropping it now, before the record
	// headroom below is counted, keeps its warning committable, and a claim
	// that was otherwise complete turns partial so the warning emits.
	var droppedPayload int
	if result.State == sdk.ResultComplete || result.State == sdk.ResultPartial {
		droppedPayload = outcome.boundPosturePayloadRows(limits.MaxPayloadBytes, result.Claim.InstanceID)
	}
	// Captured before the flip: a claim that turns partial here has no
	// transitional partial warning in result.Facts, so it earns no room
	// for one (postureSignalFacts would grant a phantom fact).
	turnedPartial := droppedPayload > 0 && result.State == sdk.ResultComplete
	if droppedPayload > 0 {
		maxPayloadBytes := limits.MaxPayloadBytes
		if maxPayloadBytes <= 0 {
			maxPayloadBytes = collector.DefaultResourceUse().MaxPayloadBytes
		}
		loggerFromContext(ctx).WarnContext(ctx, "posture rows dropped for the payload budget",
			"dropped_rows", droppedPayload, "max_payload_bytes", maxPayloadBytes)
	}
	if turnedPartial {
		result.State = sdk.ResultPartial
		result.Statuses = append(result.Statuses, sdk.Status{
			Class: sdk.StatusWarning, Partial: true, FactCount: len(result.Facts),
		})
	}
	// The posture read adds facts the claim would not otherwise carry: its denial
	// and truncation warnings and, when nothing else is degraded, the partial
	// warning. They get room above the record budget, so a claim is terminal only
	// when its other facts pass the budget on their own. Posture rows are already
	// cut to fit (inspector2_record_budget.go).
	if limits.MaxRecordsPerClaim <= 0 {
		limits.MaxRecordsPerClaim = collector.DefaultResourceUse().MaxRecordsPerClaim
	}
	signalFacts := outcome.postureSignalFacts()
	// A non-TypedOnly caller may have emitted a transitional partial warning
	// solely for posture warnings; preserve room for it when present.
	if !turnedPartial && outcome.postureWarningLines > 0 && len(outcome.Warnings) == outcome.postureWarningLines {
		for _, fact := range result.Facts {
			if fact.Kind == collector.FactKindWarning {
				signalFacts++
				break
			}
		}
	}
	// The min keeps an effectively unlimited budget from overflowing.
	// Attempt headroom is granted later, right before the attempts
	// append, so non-attempt facts cannot borrow unused attempt slots
	// past the configured record budget.
	limits.MaxRecordsPerClaim += min(signalFacts, math.MaxInt-limits.MaxRecordsPerClaim)
	if result, err = collector.AppendLiveResources(result, outcome.Resources, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveRelationships(result, outcome.Relationships, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveImageReferences(result, outcome.ImageReferences, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveS3BucketPostures(result, outcome.S3Postures, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveS3ExternalPrincipalGrants(result, outcome.S3Grants, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveResourcePolicyPermissions(result, outcome.ResourcePolicyPermissions, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveIAMPermissions(result, outcome.IAMPermissions, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveIAMPosture(result, outcome.IAMPrincipals, outcome.IAMTrustPolicies, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveSecurityGroupRulePostures(result, outcome.SGPostures, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveEC2InstancePostures(result, outcome.EC2Postures, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveRDSPostures(result, outcome.RDSPostures, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveDNSRecords(result, outcome.DNSRecords, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveSecurityFindings(result, outcome.SecurityFindings, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveCloudTrailActivitySummaries(result, outcome.CloudTrailActivitySummaries, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveVulnerabilityPostures(result, outcome.VulnerabilityPostures, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveTrustedAdvisorChecks(result, outcome.TrustedAdvisorChecks, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveTrustedAdvisorResources(result, outcome.TrustedAdvisorResources, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveSSMHostApplications(result, outcome.SSMHostApplications, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveSSMHostPlatforms(result, outcome.SSMHostPlatforms, sourceURI, limits); err != nil {
		return result, "", err
	}
	if result, err = collector.AppendLiveWarnings(result, outcome.WarningObservations, sourceURI, limits); err != nil {
		return result, "", err
	}
	// Attempts append last and on complete results too: they are the
	// coverage proof for clean empty reads that emitted nothing else.
	// They count in the typed digest below like every other typed fact.
	// Attempt facts are mandatory coverage proof, bounded by the
	// service-region allowlist rather than by what AWS returned, so they
	// get room above the record budget here and never make a claim
	// terminal whose other facts fit alone.
	limits.MaxRecordsPerClaim += min(len(outcome.ServiceAttempts), math.MaxInt-limits.MaxRecordsPerClaim)
	if result, err = collector.AppendLiveServiceAttempts(result, outcome.ServiceAttempts, sourceURI, limits); err != nil {
		return result, "", err
	}
	return result, typedEvidenceDigest(result), nil
}

// typedEvidenceDigest hashes the stable keys of exactly the typed facts
// in result, in sorted order. Transitional placeholder kinds
// (snapshot/record/warning) never contribute: their keys churn with the
// placeholder report shape, which freshness must not track. Empty typed
// evidence yields the empty digest, which never matches a previous
// digest and therefore never short-circuits to unchanged.
func typedEvidenceDigest(result sdk.Result) string {
	ids := make([]string, 0, len(result.Facts))
	for _, fact := range result.Facts {
		switch fact.Kind {
		case collector.FactKindSnapshot, collector.FactKindRecord, collector.FactKindWarning:
			continue
		}
		if fact.StableKey == "" {
			continue
		}
		id := fact.Kind + "\x00" + fact.StableKey
		// An attempt's outcome is not its identity, so bind it here:
		// succeeded <-> degraded <-> failed must always bust the digest
		// even when no warning accompanies the transition.
		if fact.Kind == collector.AWSKindServiceAttempt {
			if decoded, err := factschema.DecodeAWSServiceAttempt(factschema.Envelope{
				FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
			}); err == nil {
				id += "\x00" + decoded.Outcome
			}
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return ""
	}
	sort.Strings(ids)
	sum := sha256.Sum256([]byte(strings.Join(ids, "\x01")))
	return hex.EncodeToString(sum[:])
}
