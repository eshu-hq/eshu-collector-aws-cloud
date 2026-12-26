// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package quicksight

import (
	"reflect"
	"testing"
)

// This file pins the ported behavior of package quicksight against the in-tree
// counterpart. Every vector below is frozen: the const pins repeat the exact
// in-tree literals, and the helper tables encode the verified canonical
// semantics (see the generator notes in the port report).

func TestPortParity_DedupeStrings(t *testing.T) {
	t.Parallel()
	if got := dedupeStrings(nil); got != nil {
		t.Fatalf("dedupeStrings(nil) = %#v, want nil", got)
	}
	got := dedupeStrings([]string{"a", "", "a", "b "})
	want := []string{"a", "b"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("dedupeStrings() = %#v, want %#v", got, want)
	}
}
