// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"testing"

	"github.com/eshu-hq/eshu-sdk/factschema"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

func decodeObservationFact(t *testing.T, obs SecurityFindingObservation) securityfindingv1.CloudSecurityFinding {
	t.Helper()
	fact, err := NewSecurityFindingFact(obs)
	if err != nil {
		t.Fatalf("NewSecurityFindingFact() error = %v", err)
	}
	decoded, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
		FactKind: fact.Kind, SchemaVersion: fact.SchemaVersion, Payload: fact.Payload,
	})
	if err != nil {
		t.Fatalf("DecodeCloudSecurityFinding() error = %v", err)
	}
	return decoded
}

func TestNewSecurityFindingFactCarriesSessionIdentityAndSampleFlag(t *testing.T) {
	t.Parallel()

	sample := true
	obs := sampleSecurityFindingObservation(t)
	obs.ActorSummary = &securityfindingv1.ActorSummary{
		PrincipalARN:    strPtr("arn:aws:iam::123456789012:role/app-role"),
		PrincipalType:   strPtr("AssumedRole"),
		PrincipalID:     strPtr(" AROAEXAMPLE:alice@example.com "),
		RoleSessionName: strPtr("alice@example.com"),
		UserName:        strPtr("app-role"),
	}
	obs.IsSample = &sample

	decoded := decodeObservationFact(t, obs)
	actor := decoded.ActorSummary
	if actor == nil {
		t.Fatal("ActorSummary = nil, want session identity")
	}
	if actor.PrincipalID == nil || *actor.PrincipalID != "AROAEXAMPLE:alice@example.com" {
		t.Fatalf("PrincipalID = %v, want trimmed AROAEXAMPLE:alice@example.com", actor.PrincipalID)
	}
	if actor.RoleSessionName == nil || *actor.RoleSessionName != "alice@example.com" {
		t.Fatalf("RoleSessionName = %v, want alice@example.com", actor.RoleSessionName)
	}
	if actor.UserName == nil || *actor.UserName != "app-role" {
		t.Fatalf("UserName = %v, want app-role", actor.UserName)
	}
	if decoded.IsSample == nil || !*decoded.IsSample {
		t.Fatalf("IsSample = %v, want true", decoded.IsSample)
	}
}

func TestNewSecurityFindingFactKeepsIsSampleNilWhenUnreportedAndKeepsExplicitFalse(t *testing.T) {
	t.Parallel()

	obs := sampleSecurityFindingObservation(t)
	if got := decodeObservationFact(t, obs).IsSample; got != nil {
		t.Fatalf("IsSample = %v, want nil when the source did not report it", *got)
	}

	notSample := false
	obs.IsSample = &notSample
	got := decodeObservationFact(t, obs).IsSample
	if got == nil || *got {
		t.Fatalf("IsSample = %v, want explicit false", got)
	}
}

func TestNewSecurityFindingFactActorWithOnlySessionIdentityIsKept(t *testing.T) {
	t.Parallel()

	obs := sampleSecurityFindingObservation(t)
	obs.ActorSummary = &securityfindingv1.ActorSummary{RoleSessionName: strPtr("alice@example.com")}
	actor := decodeObservationFact(t, obs).ActorSummary
	if actor == nil || actor.RoleSessionName == nil || *actor.RoleSessionName != "alice@example.com" {
		t.Fatalf("ActorSummary = %+v, want RoleSessionName kept", actor)
	}
}
