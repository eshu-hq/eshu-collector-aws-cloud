// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package relguard

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// TestErrJoinCoversEmptyAndJoined proves the join helper returns nil for
// no errors (so a clean validation stays clean) and joins several guard
// errors into one error carrying every message.
func TestErrJoinCoversEmptyAndJoined(t *testing.T) {
	t.Parallel()

	if err := errJoin(nil); err != nil {
		t.Fatalf("errJoin(nil) = %v, want nil", err)
	}
	first := errors.New("first defect")
	second := errors.New("second defect")
	joined := errJoin([]error{first, second})
	if joined == nil {
		t.Fatal("errJoin(two errors) = nil, want joined error")
	}
	if !errors.Is(joined, first) || !errors.Is(joined, second) {
		t.Fatalf("joined error %v does not wrap both inputs", joined)
	}
}

// TestValidateEmittedRejectsMissingTrees proves the one-call guard fails
// closed when either walked tree is absent instead of reporting zero
// resolved literals as a pass.
func TestValidateEmittedRejectsMissingTrees(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "does-not-exist")
	if _, _, err := ValidateEmitted(missing, t.TempDir()); err == nil {
		t.Error("ValidateEmitted(missing awscloud dir) = nil, want error")
	}
	if _, _, err := ValidateEmitted(t.TempDir(), missing); err == nil {
		t.Error("ValidateEmitted(missing services dir) = nil, want error")
	}
}

// TestKnownTargetTypesRejectsMissingDir proves the known-type derivation
// fails closed on an absent source tree instead of yielding an empty
// allowlist that every literal would miss.
func TestKnownTargetTypesRejectsMissingDir(t *testing.T) {
	t.Parallel()

	if _, err := KnownTargetTypes(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Error("KnownTargetTypes(missing dir) = nil, want error")
	}
}

// TestValidateFlagsUnknownLiteral proves an emitted literal outside the
// known set yields exactly one error naming the literal.
func TestValidateFlagsUnknownLiteral(t *testing.T) {
	t.Parallel()

	known := map[string]struct{}{"aws_s3_bucket": {}}
	errs := Validate([]EmittedTargetType{{Value: "aws_s3_bucket"}}, known)
	if len(errs) != 0 {
		t.Fatalf("Validate(known) = %v, want none", errs)
	}
	errs = Validate([]EmittedTargetType{{Value: "aws_made_up_type"}}, known)
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "aws_made_up_type") {
		t.Fatalf("Validate(unknown) = %v, want one error naming the literal", errs)
	}
}
