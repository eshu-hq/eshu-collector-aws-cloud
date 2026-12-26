// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package kinesis

import (
	"testing"
)

// This file pins the ported behavior of package kinesis against the in-tree
// counterpart. Every vector below is frozen: the const pins repeat the exact
// in-tree literals, and the helper tables encode the verified canonical
// semantics (see the generator notes in the port report).

func TestPortParity_Const_FirehoseDestinationKindHTTPEndpoint(t *testing.T) {
	t.Parallel()
	if got, want := FirehoseDestinationKindHTTPEndpoint, "http_endpoint"; got != want {
		t.Fatalf("FirehoseDestinationKindHTTPEndpoint = %#v, want %#v", got, want)
	}
}
