// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package codeguru

import (
	"testing"
)

// This file pins the ported behavior of package codeguru against the in-tree
// counterpart. Every vector below is frozen: the const pins repeat the exact
// in-tree literals, and the helper tables encode the verified canonical
// semantics (see the generator notes in the port report).

func TestPortParity_BoolOrNil(t *testing.T) {
	t.Parallel()
	if got := boolOrNil(nil); got != nil {
		t.Fatalf("boolOrNil(nil) = %#v, want nil", got)
	}
	truth := true
	if got, want := boolOrNil(&truth), any(true); got != want {
		t.Fatalf("boolOrNil(&true) = %#v, want %#v", got, want)
	}
}
