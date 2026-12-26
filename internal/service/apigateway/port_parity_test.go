// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package apigateway

import (
	"reflect"
	"testing"
)

// This file pins the ported behavior of package apigateway against the in-tree
// counterpart. Every vector below is frozen: the const pins repeat the exact
// in-tree literals, and the helper tables encode the verified canonical
// semantics (see the generator notes in the port report).

func TestPortParity_Const_APIKindREST(t *testing.T) {
	t.Parallel()
	if got, want := APIKindREST, "rest"; got != want {
		t.Fatalf("APIKindREST = %#v, want %#v", got, want)
	}
}

func TestPortParity_Const_APIKindV2(t *testing.T) {
	t.Parallel()
	if got, want := APIKindV2, "v2"; got != want {
		t.Fatalf("APIKindV2 = %#v, want %#v", got, want)
	}
}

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

func TestPortParity_CloneStrings(t *testing.T) {
	t.Parallel()
	if got := cloneStrings(nil); got != nil {
		t.Fatalf("cloneStrings(nil) = %#v, want nil", got)
	}
	if got := cloneStrings([]string{"  ", ""}); got != nil {
		t.Fatalf("cloneStrings(blanks) = %#v, want nil", got)
	}
	got := cloneStrings([]string{" x ", "", "x", "y "})
	want := []string{"x", "y"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cloneStrings() = %#v, want %#v (trimmed, de-duplicated)", got, want)
	}
}
