// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// AppendLiveIAMPosture adds claim-bound aws_iam_principal and
// aws_iam_trust_policy facts under fact budgets. It mirrors
// AppendLiveIAMPermissions: claim binding, stable-key dedupe, and terminal
// (not unbounded) budget breaches. Re-running it over the same observations is
// idempotent: identical principals and statements map to one fact.
func AppendLiveIAMPosture(
	result sdk.Result,
	principals []IAMPrincipalObservation,
	trustPolicies []IAMTrustPolicyObservation,
	sourceURI string,
	limits ResourceUse,
) (sdk.Result, error) {
	if result.State != sdk.ResultComplete && result.State != sdk.ResultPartial {
		return result, nil
	}
	if limits.MaxRecordsPerClaim <= 0 {
		limits.MaxRecordsPerClaim = DefaultResourceUse().MaxRecordsPerClaim
	}
	if limits.MaxPayloadBytes <= 0 {
		limits.MaxPayloadBytes = DefaultResourceUse().MaxPayloadBytes
	}
	if strings.TrimSpace(result.Claim.FencingToken) == "" {
		return sdk.Result{}, fmt.Errorf("live AWS claim requires fencing token")
	}
	seen := make(map[string]struct{}, len(result.Facts)+len(principals)+len(trustPolicies))
	for _, fact := range result.Facts {
		seen[fact.Kind+"\x00"+fact.StableKey] = struct{}{}
	}
	bind := func(boundary Boundary) Boundary {
		boundary.ScopeID = result.Claim.Scope.ID
		boundary.GenerationID = result.Claim.GenerationID
		boundary.CollectorInstanceID = result.Claim.InstanceID
		boundary.ClaimToken = result.Claim.FencingToken
		boundary.ObservedAt = result.Generation.ObservedAt
		return boundary
	}
	// add appends one built fact unless it is a replay. It reports whether a
	// budget was breached so the caller can return the terminal result.
	add := func(fact sdk.Fact) (breach string, err error) {
		key := fact.Kind + "\x00" + fact.StableKey
		if _, exists := seen[key]; exists {
			return "", nil
		}
		seen[key] = struct{}{}
		if len(result.Facts) >= limits.MaxRecordsPerClaim {
			return "record-budget-exceeded", nil
		}
		encoded, err := json.Marshal(fact.Payload)
		if err != nil {
			return "", fmt.Errorf("encode live IAM posture payload: %w", err)
		}
		if len(encoded) > limits.MaxPayloadBytes {
			return "payload-budget-exceeded", nil
		}
		result.Facts = append(result.Facts, fact)
		return "", nil
	}
	for _, observation := range principals {
		observation.Boundary = bind(observation.Boundary)
		observation.SourceURI = sourceURI
		fact, err := NewIAMPrincipalFact(observation)
		if err != nil {
			return sdk.Result{}, err
		}
		breach, err := add(fact)
		if err != nil {
			return sdk.Result{}, err
		}
		if breach != "" {
			return terminalResult(result.Claim, result.Generation.ObservedAt, breach), nil
		}
	}
	for _, observation := range trustPolicies {
		observation.Boundary = bind(observation.Boundary)
		observation.SourceURI = sourceURI
		fact, err := NewIAMTrustPolicyFact(observation)
		if err != nil {
			return sdk.Result{}, err
		}
		breach, err := add(fact)
		if err != nil {
			return sdk.Result{}, err
		}
		if breach != "" {
			return terminalResult(result.Claim, result.Generation.ObservedAt, breach), nil
		}
	}
	for index := range result.Statuses {
		result.Statuses[index].FactCount = len(result.Facts)
	}
	return result, nil
}
