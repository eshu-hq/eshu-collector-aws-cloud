// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package apprunner

import (
	"reflect"
	"testing"
)

// This file pins the ported behavior of package apprunner against the in-tree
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

func TestPortParity_DedupeStrings(t *testing.T) {
	t.Parallel()
	if got := dedupeStrings(nil); got != nil {
		t.Fatalf("dedupeStrings(nil) = %#v, want nil", got)
	}
	got := dedupeStrings([]string{"  ", ""})
	if got == nil || len(got) != 0 {
		t.Fatalf("dedupeStrings(blanks) = %#v, want empty non-nil slice", got)
	}
	want := []string{"a", "b"}
	if got := dedupeStrings([]string{"a", "", "a", "b "}); !reflect.DeepEqual(got, want) {
		t.Fatalf("dedupeStrings() = %#v, want %#v", got, want)
	}
}
