// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func serviceAttemptObservation() ServiceAttemptObservation {
	return ServiceAttemptObservation{
		Boundary: Boundary{
			AccountID: "123456789012", Region: "us-east-1", ServiceKind: "guardduty",
			ScopeID: "aws", GenerationID: "g1", CollectorInstanceID: "collector",
			ClaimToken: "token", ObservedAt: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
		},
		Outcome:   awsv1.AttemptOutcomeSucceeded,
		SourceURI: "aws://123456789012/us-east-1",
	}
}

func TestNewServiceAttemptFactRoundTrips(t *testing.T) {
	t.Parallel()

	fact, err := NewServiceAttemptFact(serviceAttemptObservation())
	if err != nil {
		t.Fatal(err)
	}
	if AWSKindServiceAttempt != "aws_service_attempt" || fact.Kind != AWSKindServiceAttempt {
		t.Fatalf("kind = %q, want aws_service_attempt", fact.Kind)
	}
	if fact.SourceRef.RecordID != "attempt:guardduty:us-east-1" {
		t.Fatalf("record id = %q, want attempt:guardduty:us-east-1", fact.SourceRef.RecordID)
	}
	if fact.SourceRef.FactKey != fact.StableKey || fact.StableKey == "" {
		t.Fatalf("fact = %+v, want stable key as fact key", fact)
	}
	decoded, err := factschema.DecodeAWSServiceAttempt(factschema.Envelope{
		FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if decoded.AccountID != "123456789012" || decoded.Region != "us-east-1" ||
		decoded.ServiceKind != "guardduty" || decoded.Outcome != awsv1.AttemptOutcomeSucceeded {
		t.Fatalf("decoded = %+v", decoded)
	}
	if decoded.CollectorInstanceID == nil || *decoded.CollectorInstanceID != "collector" {
		t.Fatalf("collector instance = %v, want collector", decoded.CollectorInstanceID)
	}
}

func TestNewServiceAttemptFactStableKeyDeterministic(t *testing.T) {
	t.Parallel()

	first, err := NewServiceAttemptFact(serviceAttemptObservation())
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewServiceAttemptFact(serviceAttemptObservation())
	if err != nil {
		t.Fatal(err)
	}
	if again.StableKey != first.StableKey {
		t.Fatalf("stable key not deterministic: %q vs %q", first.StableKey, again.StableKey)
	}
	otherGeneration := serviceAttemptObservation()
	otherGeneration.Boundary.GenerationID = "g2"
	other, err := NewServiceAttemptFact(otherGeneration)
	if err != nil {
		t.Fatal(err)
	}
	if other.StableKey != first.StableKey {
		t.Fatal("generation must not affect attempt identity (steady-state freshness)")
	}
	otherRegion := serviceAttemptObservation()
	otherRegion.Boundary.Region = "us-west-2"
	other, err = NewServiceAttemptFact(otherRegion)
	if err != nil {
		t.Fatal(err)
	}
	if other.StableKey == first.StableKey {
		t.Fatal("region does not affect attempt identity")
	}
	// Outcome is the result of the attempt, not its identity: the same
	// service-region attempt in one generation keeps one stable key.
	failed := serviceAttemptObservation()
	failed.Outcome = awsv1.AttemptOutcomeFailed
	other, err = NewServiceAttemptFact(failed)
	if err != nil {
		t.Fatal(err)
	}
	if other.StableKey != first.StableKey {
		t.Fatalf("outcome changed attempt identity: %q vs %q", first.StableKey, other.StableKey)
	}
}

func TestNewServiceAttemptFactRejectsInvalid(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*ServiceAttemptObservation){
		"unknown outcome": func(o *ServiceAttemptObservation) { o.Outcome = "unknown" },
		"blank outcome":   func(o *ServiceAttemptObservation) { o.Outcome = "" },
		"blank account":   func(o *ServiceAttemptObservation) { o.Boundary.AccountID = " " },
		"blank region":    func(o *ServiceAttemptObservation) { o.Boundary.Region = "" },
		"blank service":   func(o *ServiceAttemptObservation) { o.Boundary.ServiceKind = "" },
		"credential source": func(o *ServiceAttemptObservation) {
			o.SourceURI = "aws://123456789012/us-east-1?token=secret"
		},
	} {
		obs := serviceAttemptObservation()
		mutate(&obs)
		if _, err := NewServiceAttemptFact(obs); err == nil {
			t.Fatalf("%s: NewServiceAttemptFact succeeded, want error", name)
		}
	}
}

func serviceAttemptResult(state sdk.ResultState) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           state,
		Claim: sdk.Claim{
			Scope: sdk.Scope{ID: "aws"}, GenerationID: "g1",
			InstanceID: "collector", FencingToken: "token",
		},
		Generation: sdk.Generation{ID: "g1", ObservedAt: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)},
		Statuses:   []sdk.Status{{Class: sdk.StatusComplete}},
	}
}

// Attempts append on complete results too: a clean empty read is
// ResultComplete, and that is exactly the case #12522 exists to prove.
func TestAppendLiveServiceAttemptsAppendsOnCompleteAndPartial(t *testing.T) {
	t.Parallel()

	for _, state := range []sdk.ResultState{sdk.ResultComplete, sdk.ResultPartial} {
		result, err := AppendLiveServiceAttempts(
			serviceAttemptResult(state),
			[]ServiceAttemptObservation{serviceAttemptObservation(), serviceAttemptObservation()},
			"aws://123456789012/us-east-1", DefaultResourceUse())
		if err != nil {
			t.Fatal(err)
		}
		if result.State != state {
			t.Fatalf("state = %s, want %s unchanged", result.State, state)
		}
		if len(result.Facts) != 1 {
			t.Fatalf("state %s: facts = %d, want 1 deduplicated attempt", state, len(result.Facts))
		}
		if result.Facts[0].Kind != AWSKindServiceAttempt {
			t.Fatalf("fact kind = %q", result.Facts[0].Kind)
		}
		if result.Statuses[0].FactCount != 1 {
			t.Fatalf("fact count = %d, want 1", result.Statuses[0].FactCount)
		}
	}
	for _, state := range []sdk.ResultState{sdk.ResultTerminal, sdk.ResultRetryable, sdk.ResultUnchanged} {
		result, err := AppendLiveServiceAttempts(
			serviceAttemptResult(state),
			[]ServiceAttemptObservation{serviceAttemptObservation()},
			"aws://123456789012/us-east-1", DefaultResourceUse())
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Facts) != 0 {
			t.Fatalf("state %s: facts = %d, want none appended", state, len(result.Facts))
		}
	}
}

func TestAppendLiveServiceAttemptsBudgetBounds(t *testing.T) {
	t.Parallel()

	recordBound := DefaultResourceUse()
	recordBound.MaxRecordsPerClaim = 1
	full := serviceAttemptResult(sdk.ResultComplete)
	full.Facts = []sdk.Fact{{Kind: AWSKindResource, StableKey: "existing"}}
	result, err := AppendLiveServiceAttempts(
		full, []ServiceAttemptObservation{serviceAttemptObservation()},
		"aws://123456789012/us-east-1", recordBound)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != sdk.ResultTerminal {
		t.Fatalf("record budget: state = %s, want terminal", result.State)
	}

	payloadBound := DefaultResourceUse()
	payloadBound.MaxPayloadBytes = 8
	result, err = AppendLiveServiceAttempts(
		serviceAttemptResult(sdk.ResultComplete),
		[]ServiceAttemptObservation{serviceAttemptObservation()},
		"aws://123456789012/us-east-1", payloadBound)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != sdk.ResultTerminal {
		t.Fatalf("payload budget: state = %s, want terminal", result.State)
	}
}

// Duplicate pairs fail closed: failed > degraded > succeeded.
func TestAppendLiveServiceAttemptsPrecedenceFailClosed(t *testing.T) {
	t.Parallel()

	withOutcome := func(outcome string) ServiceAttemptObservation {
		obs := serviceAttemptObservation()
		obs.Outcome = outcome
		return obs
	}
	for _, tc := range []struct {
		first, second, want string
	}{
		{awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeFailed, awsv1.AttemptOutcomeFailed},
		{awsv1.AttemptOutcomeFailed, awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeFailed},
		{awsv1.AttemptOutcomeDegraded, awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeDegraded},
		{awsv1.AttemptOutcomeSucceeded, awsv1.AttemptOutcomeDegraded, awsv1.AttemptOutcomeDegraded},
	} {
		result, err := AppendLiveServiceAttempts(
			serviceAttemptResult(sdk.ResultComplete),
			[]ServiceAttemptObservation{withOutcome(tc.first), withOutcome(tc.second)},
			"aws://123456789012/us-east-1", DefaultResourceUse())
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Facts) != 1 {
			t.Fatalf("%s then %s: facts = %d, want 1", tc.first, tc.second, len(result.Facts))
		}
		decoded, err := factschema.DecodeAWSServiceAttempt(factschema.Envelope{
			FactKind: result.Facts[0].Kind, SchemaVersion: result.Facts[0].SchemaVersion, Payload: result.Facts[0].Payload,
		})
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Outcome != tc.want {
			t.Fatalf("%s then %s = %q, want %q", tc.first, tc.second, decoded.Outcome, tc.want)
		}
	}
}
