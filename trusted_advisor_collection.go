// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// AppendLiveTrustedAdvisorChecks adds claim-bound cloud_trusted_advisor_check
// facts under fact budgets, deduplicating by stable key and failing terminal
// if the claim record or payload budget is exceeded.
func AppendLiveTrustedAdvisorChecks(result sdk.Result, observations []TrustedAdvisorCheckObservation, sourceURI string, limits ResourceUse) (sdk.Result, error) {
	return appendLiveTrustedAdvisorFacts(result, len(observations), limits, func(i int, claim sdk.Claim) (sdk.Fact, error) {
		obs := observations[i]
		obs.Boundary.ScopeID = claim.Scope.ID
		obs.Boundary.GenerationID = claim.GenerationID
		obs.Boundary.CollectorInstanceID = claim.InstanceID
		obs.Boundary.ClaimToken = claim.FencingToken
		obs.Boundary.ObservedAt = result.Generation.ObservedAt
		obs.SourceURI = sourceURI
		return NewTrustedAdvisorCheckFact(obs)
	})
}

// AppendLiveTrustedAdvisorResources adds claim-bound
// cloud_trusted_advisor_resource facts under fact budgets, deduplicating by
// stable key and failing terminal if the claim record or payload budget is
// exceeded.
func AppendLiveTrustedAdvisorResources(result sdk.Result, observations []TrustedAdvisorResourceObservation, sourceURI string, limits ResourceUse) (sdk.Result, error) {
	return appendLiveTrustedAdvisorFacts(result, len(observations), limits, func(i int, claim sdk.Claim) (sdk.Fact, error) {
		obs := observations[i]
		obs.Boundary.ScopeID = claim.Scope.ID
		obs.Boundary.GenerationID = claim.GenerationID
		obs.Boundary.CollectorInstanceID = claim.InstanceID
		obs.Boundary.ClaimToken = claim.FencingToken
		obs.Boundary.ObservedAt = result.Generation.ObservedAt
		obs.SourceURI = sourceURI
		return NewTrustedAdvisorResourceFact(obs)
	})
}

func appendLiveTrustedAdvisorFacts(result sdk.Result, count int, limits ResourceUse, build func(int, sdk.Claim) (sdk.Fact, error)) (sdk.Result, error) {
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
	seen := make(map[string]struct{}, len(result.Facts)+count)
	for _, fact := range result.Facts {
		seen[fact.Kind+"\x00"+fact.StableKey] = struct{}{}
	}
	for i := range count {
		fact, err := build(i, result.Claim)
		if err != nil {
			return sdk.Result{}, err
		}
		key := fact.Kind + "\x00" + fact.StableKey
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		if len(result.Facts) >= limits.MaxRecordsPerClaim {
			return terminalResult(result.Claim, result.Generation.ObservedAt, "record-budget-exceeded"), nil
		}
		encoded, err := json.Marshal(fact.Payload)
		if err != nil {
			return sdk.Result{}, fmt.Errorf("encode live trusted advisor payload: %w", err)
		}
		if len(encoded) > limits.MaxPayloadBytes {
			return terminalResult(result.Claim, result.Generation.ObservedAt, "payload-budget-exceeded"), nil
		}
		result.Facts = append(result.Facts, fact)
	}
	for index := range result.Statuses {
		result.Statuses[index].FactCount = len(result.Facts)
	}
	return result, nil
}
