// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package workspaces

import (
	"testing"
)

// This file pins the ported behavior of package workspaces against the in-tree
// counterpart. Every vector below is frozen: the const pins repeat the exact
// in-tree literals, and the helper tables encode the verified canonical
// semantics (see the generator notes in the port report).

func TestPortParity_ArnOrEmpty(t *testing.T) {
	t.Parallel()
	if got, want := arnOrEmpty("  arn:aws:s3:::b "), "arn:aws:s3:::b"; got != want {
		t.Fatalf("arnOrEmpty() = %q, want %q", got, want)
	}
	if got := arnOrEmpty("bucket"); got != "" {
		t.Fatalf("arnOrEmpty(non-ARN) = %q, want empty", got)
	}
	if got := arnOrEmpty(""); got != "" {
		t.Fatalf("arnOrEmpty(empty) = %q, want empty", got)
	}
}
