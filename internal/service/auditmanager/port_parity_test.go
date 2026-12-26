// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package auditmanager

import (
	"testing"
)

// This file pins the ported behavior of package auditmanager against the in-tree
// counterpart. Every vector below is frozen: the const pins repeat the exact
// in-tree literals, and the helper tables encode the verified canonical
// semantics (see the generator notes in the port report).

func TestPortParity_AccountRootARN(t *testing.T) {
	t.Parallel()
	if got, want := accountRootARN("aws", "123456789012"), "arn:aws:iam::123456789012:root"; got != want {
		t.Fatalf("accountRootARN() = %q, want %q", got, want)
	}
	if got := accountRootARN("aws", "  "); got != "" {
		t.Fatalf("accountRootARN(blank) = %q, want empty", got)
	}
}
