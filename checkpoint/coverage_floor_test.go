// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package checkpoint

import (
	"strings"
	"testing"
)

// validScope returns a scope that passes every Validate gate.
func validScope() Scope {
	return Scope{
		CollectorInstanceID: "aws-cloud-primary",
		AccountID:           "123456789012",
		Region:              "us-east-1",
		ServiceKind:         "ec2",
		GenerationID:        "generation-1",
		FencingToken:        3,
	}
}

// TestScopeValidateRejectsEachMissingField proves every required scope
// field is gated on its own: blanking any single field fails closed with
// a naming error while the intact scope passes.
func TestScopeValidateRejectsEachMissingField(t *testing.T) {
	t.Parallel()

	if err := validScope().Validate(); err != nil {
		t.Fatalf("Validate(valid) error = %v", err)
	}
	cases := []struct {
		name  string
		blank func(*Scope)
		want  string
	}{
		{"collector_instance_id", func(s *Scope) { s.CollectorInstanceID = "  " }, "collector_instance_id"},
		{"account_id", func(s *Scope) { s.AccountID = "" }, "account_id"},
		{"region", func(s *Scope) { s.Region = "" }, "region"},
		{"service_kind", func(s *Scope) { s.ServiceKind = "" }, "service_kind"},
		{"generation_id", func(s *Scope) { s.GenerationID = "" }, "generation_id"},
		{"fencing_token", func(s *Scope) { s.FencingToken = 0 }, "fencing_token"},
	}
	for _, tc := range cases {
		scope := validScope()
		tc.blank(&scope)
		err := scope.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want it to name %q", tc.name, err, tc.want)
		}
	}
	negative := validScope()
	negative.FencingToken = -2
	if err := negative.Validate(); err == nil {
		t.Error("negative fencing token passed validation")
	}
}

// TestKeyValidateRequiresScopeAndOperation proves the key gate composes
// the scope gate: an invalid scope fails the key, and a valid scope with
// a blank operation fails on the operation.
func TestKeyValidateRequiresScopeAndOperation(t *testing.T) {
	t.Parallel()

	if err := (Key{Scope: validScope(), Operation: "list"}).Validate(); err != nil {
		t.Fatalf("Validate(valid key) error = %v", err)
	}
	badScope := Key{Scope: Scope{}, Operation: "list"}
	if err := badScope.Validate(); err == nil {
		t.Error("Validate(key with empty scope) = nil, want scope error")
	}
	blankOp := Key{Scope: validScope(), Operation: "   "}
	if err := blankOp.Validate(); err == nil || !strings.Contains(err.Error(), "operation") {
		t.Errorf("Validate(blank operation) = %v, want operation error", err)
	}
}

// TestCheckpointValidateRejectsNegativePage proves the persisted-marker
// gate composes the key gate and rejects a negative advisory page number
// instead of persisting a marker that resumes before page zero.
func TestCheckpointValidateRejectsNegativePage(t *testing.T) {
	t.Parallel()

	valid := Checkpoint{Key: Key{Scope: validScope(), Operation: "list"}, PageNumber: 4, PageToken: "token"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate(valid checkpoint) error = %v", err)
	}
	zeroPage := valid
	zeroPage.PageNumber = 0
	if err := zeroPage.Validate(); err != nil {
		t.Fatalf("Validate(page zero) error = %v, want nil", err)
	}
	negative := valid
	negative.PageNumber = -1
	if err := negative.Validate(); err == nil || !strings.Contains(err.Error(), "page_number") {
		t.Errorf("Validate(negative page) = %v, want page_number error", err)
	}
	badKey := valid
	badKey.Key.Operation = ""
	if err := badKey.Validate(); err == nil {
		t.Error("Validate(checkpoint with blank operation) = nil, want key error")
	}
}
