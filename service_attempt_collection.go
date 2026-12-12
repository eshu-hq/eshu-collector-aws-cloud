// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// AppendLiveServiceAttempts adds claim-bound, typed aws_service_attempt
// evidence: one fact per attempted service-region in this generation.
// Unlike AppendLiveWarnings it appends on ResultComplete as well as
// ResultPartial, because a clean empty collection (for example GuardDuty
// with zero detectors) is complete and still must prove it ran (#12522).
func AppendLiveServiceAttempts(result sdk.Result, attempts []ServiceAttemptObservation, sourceURI string, limits ResourceUse) (sdk.Result, error) {
	if result.State != sdk.ResultComplete && result.State != sdk.ResultPartial {
		return result, nil
	}
	if limits.MaxRecordsPerClaim <= 0 {
		limits.MaxRecordsPerClaim = DefaultResourceUse().MaxRecordsPerClaim
	}
	if limits.MaxPayloadBytes <= 0 {
		limits.MaxPayloadBytes = DefaultResourceUse().MaxPayloadBytes
	}
	if err := checkSourceURI(sourceURI); err != nil {
		return sdk.Result{}, err
	}
	seen := make(map[string]struct{}, len(result.Facts)+len(attempts))
	for _, fact := range result.Facts {
		seen[fact.Kind+"\x00"+fact.StableKey] = struct{}{}
	}
	for _, attempt := range attempts {
		attempt.Boundary.ScopeID = result.Claim.Scope.ID
		attempt.Boundary.GenerationID = result.Claim.GenerationID
		attempt.Boundary.CollectorInstanceID = result.Claim.InstanceID
		attempt.Boundary.ClaimToken = result.Claim.FencingToken
		attempt.Boundary.ObservedAt = result.Generation.ObservedAt
		attempt.SourceURI = sourceURI
		fact, err := NewServiceAttemptFact(attempt)
		if err != nil {
			return sdk.Result{}, err
		}
		identity := fact.Kind + "\x00" + fact.StableKey
		if _, exists := seen[identity]; exists {
			continue
		}
		seen[identity] = struct{}{}
		if len(result.Facts) >= limits.MaxRecordsPerClaim {
			return terminalResult(result.Claim, result.Generation.ObservedAt, "record-budget-exceeded"), nil
		}
		encoded, err := json.Marshal(fact.Payload)
		if err != nil {
			return sdk.Result{}, fmt.Errorf("encode aws service attempt payload: %w", err)
		}
		if len(encoded) > limits.MaxPayloadBytes {
			return terminalResult(result.Claim, result.Generation.ObservedAt, "payload-budget-exceeded"), nil
		}
		result.Facts = append(result.Facts, fact)
		for i := range result.Statuses {
			result.Statuses[i].FactCount = len(result.Facts)
		}
	}
	return result, nil
}

// NewServiceAttemptFact creates a bounded aws_service_attempt fact for one
// attempted service-region. Identity is the attempt itself (kind, account,
// region, service, generation), never its outcome, so one generation emits
// at most one attempt fact per service-region.
func NewServiceAttemptFact(attempt ServiceAttemptObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(attempt.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	switch attempt.Outcome {
	case awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeDegraded, awsv1.AttemptOutcomeFailed:
	default:
		return sdk.Fact{}, fmt.Errorf("aws service attempt requires a succeeded, degraded, or failed outcome")
	}
	if err := checkSourceURI(attempt.SourceURI); err != nil {
		return sdk.Fact{}, err
	}
	identity := map[string]string{
		"kind": AWSKindServiceAttempt, "account": attempt.Boundary.AccountID,
		"region": attempt.Boundary.Region, "service": attempt.Boundary.ServiceKind,
		"generation": attempt.Boundary.GenerationID,
	}
	encoded, err := json.Marshal(identity)
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode aws service attempt identity: %w", err)
	}
	sum := sha256.Sum256(encoded)
	key := hex.EncodeToString(sum[:])
	payload, err := factschema.EncodeAWSServiceAttempt(awsv1.ServiceAttempt{
		AccountID: attempt.Boundary.AccountID, Region: attempt.Boundary.Region,
		ServiceKind:         attempt.Boundary.ServiceKind,
		Outcome:             attempt.Outcome,
		CollectorInstanceID: resourceStringPointer(attempt.Boundary.CollectorInstanceID),
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode aws service attempt payload: %w", err)
	}
	if err := sdk.ValidateShareSafeKeys(payload); err != nil {
		return sdk.Fact{}, err
	}
	recordID := strings.TrimSpace(attempt.SourceRecordID)
	if recordID == "" {
		recordID = "attempt:" + attempt.Boundary.ServiceKind + ":" + attempt.Boundary.Region
	}
	return sdk.Fact{
		Kind: AWSKindServiceAttempt, SchemaVersion: "1.0.0", StableKey: key,
		SourceConfidence: sdk.SourceConfidenceReported, ObservedAt: attempt.Boundary.ObservedAt,
		SourceRef: sdk.SourceRef{
			SourceSystem: SourceSystem, ScopeID: attempt.Boundary.ScopeID,
			GenerationID: attempt.Boundary.GenerationID, FactKey: key, URI: attempt.SourceURI,
			RecordID: recordID,
		}, Payload: payload,
	}, nil
}
