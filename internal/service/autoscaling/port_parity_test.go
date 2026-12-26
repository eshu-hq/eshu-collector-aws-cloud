// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package autoscaling

import (
	"testing"
)

// This file pins the ported behavior of package autoscaling against the in-tree
// counterpart. Every vector below is frozen: the const pins repeat the exact
// in-tree literals, and the helper tables encode the verified canonical
// semantics (see the generator notes in the port report).

func TestPortParity_Int32PtrOrNil(t *testing.T) {
	t.Parallel()
	if got := int32PtrOrNil(nil); got != nil {
		t.Fatalf("int32PtrOrNil(nil) = %#v, want nil", got)
	}
	five := int32(5)
	if got, want := int32PtrOrNil(&five), any(int32(5)); got != want {
		t.Fatalf("int32PtrOrNil(&5) = %#v, want %#v", got, want)
	}
}
