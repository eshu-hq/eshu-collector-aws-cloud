// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"math"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// cursorDigestResources builds a small typed resource stream through the
// production envelope so payload shapes match what the live path emits.
func cursorDigestResources(t *testing.T, generation string, fencing int64, observedAt time.Time, tag string, attr string) []sdk.Fact {
	t.Helper()
	boundary := Boundary{
		AccountID: "123456789012", Region: "us-east-1", ServiceKind: "s3",
		ScopeID: "aws:123456789012", GenerationID: generation,
		CollectorInstanceID: "aws-cloud-primary", FencingToken: fencing, ObservedAt: observedAt,
	}
	var facts []sdk.Fact
	for _, id := range []string{"bucket-a", "bucket-b"} {
		fact, err := NewResourceFact(ResourceObservation{
			Boundary:     boundary,
			ARN:          "arn:aws:s3:::" + id,
			ResourceType: "aws_s3_bucket",
			Name:         id,
			Tags:         map[string]string{"team": tag},
			Attributes:   map[string]any{"versioning": attr},
			SourceURI:    "aws://123456789012/us-east-1",
		})
		if err != nil {
			t.Fatalf("NewResourceFact(%s) error = %v", id, err)
		}
		facts = append(facts, fact)
	}
	return facts
}

func mustCursorDigest(t *testing.T, facts []sdk.Fact) string {
	t.Helper()
	digest, err := ScopeCursorDigest(facts)
	if err != nil {
		t.Fatalf("ScopeCursorDigest() error = %v", err)
	}
	return digest
}

// The digest ignores per-claim observation metadata and emission order:
// the same evidence under a new generation, fencing token, and observed_at
// must confirm the stored cursor.
func TestScopeCursorDigestIgnoresObservationMetadataAndOrder(t *testing.T) {
	t.Parallel()

	first := cursorDigestResources(t, "gen-1", 1, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), "core", "Enabled")
	second := cursorDigestResources(t, "gen-2", 99, time.Date(2026, 12, 2, 3, 4, 5, 0, time.UTC), "core", "Enabled")
	second[0], second[1] = second[1], second[0]
	a, b := mustCursorDigest(t, first), mustCursorDigest(t, second)
	if a != b {
		t.Fatalf("digest moved with generation/fencing/observed_at/order: %q vs %q", a, b)
	}
	if !strings.HasPrefix(a, ScopeCursorDigestVersion+":") {
		t.Fatalf("digest %q lacks the %q domain prefix", a, ScopeCursorDigestVersion)
	}
}

// Every wire field outside observation metadata moves the digest, so a
// change on the same ARN (same stable key) can never confirm a stale cursor.
func TestScopeCursorDigestMovesOnSameKeyContentChange(t *testing.T) {
	t.Parallel()

	observed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	base := mustCursorDigest(t, cursorDigestResources(t, "gen-1", 1, observed, "core", "Enabled"))
	mutations := map[string]func([]sdk.Fact) []sdk.Fact{
		"tag": func([]sdk.Fact) []sdk.Fact {
			return cursorDigestResources(t, "gen-1", 1, observed, "platform", "Enabled")
		},
		"attribute": func([]sdk.Fact) []sdk.Fact {
			return cursorDigestResources(t, "gen-1", 1, observed, "core", "Suspended")
		},
		"schema version": func(f []sdk.Fact) []sdk.Fact { f[0].SchemaVersion = "1.1.0"; return f },
		"redactions": func(f []sdk.Fact) []sdk.Fact {
			f[0].Redactions = []sdk.Redaction{{Field: "secret", Reason: "credential-redacted"}}
			return f
		},
		"source uri":        func(f []sdk.Fact) []sdk.Fact { f[0].SourceRef.URI += "#moved"; return f },
		"record id":         func(f []sdk.Fact) []sdk.Fact { f[0].SourceRef.RecordID = "other"; return f },
		"source confidence": func(f []sdk.Fact) []sdk.Fact { f[0].SourceConfidence = sdk.SourceConfidenceObserved; return f },
		"tombstone":         func(f []sdk.Fact) []sdk.Fact { f[0].Tombstone = true; return f },
		"deletion":          func(f []sdk.Fact) []sdk.Fact { return f[:1] },
	}
	for name, mutate := range mutations {
		got := mustCursorDigest(t, mutate(cursorDigestResources(t, "gen-1", 1, observed, "core", "Enabled")))
		if got == base {
			t.Errorf("%s change left the cursor digest at %q", name, base)
		}
	}
}

// An unencodable fact is an error, never a silently skipped fact: a skip
// would let a claim confirm a cursor over evidence it never hashed.
func TestScopeCursorDigestFailsOnUnencodableFact(t *testing.T) {
	t.Parallel()

	facts := []sdk.Fact{{Kind: AWSKindResource, StableKey: "k", Payload: map[string]any{"bad": math.NaN()}}}
	if digest, err := ScopeCursorDigest(facts); err == nil {
		t.Fatalf("ScopeCursorDigest(NaN payload) = %q, want error", digest)
	}
}

// An empty stream is a real generation (it retires everything), so it gets
// a real digest that differs from the sentinel and from any non-empty stream.
func TestScopeCursorDigestEmptyStreamAndSentinel(t *testing.T) {
	t.Parallel()

	empty := mustCursorDigest(t, nil)
	full := mustCursorDigest(t, cursorDigestResources(t, "g", 1, time.Now().UTC(), "core", "Enabled"))
	for _, digest := range []string{empty, full} {
		if digest == ScopeCursorUnconfirmed || digest == "" {
			t.Fatalf("real digest %q collides with the sentinel or is blank", digest)
		}
	}
	if empty == full {
		t.Fatal("empty and non-empty streams share a digest")
	}
	if strings.HasPrefix(ScopeCursorUnconfirmed, ScopeCursorDigestVersion+":") {
		t.Fatalf("sentinel %q carries the real-digest prefix", ScopeCursorUnconfirmed)
	}
}

func TestScopeCursorClean(t *testing.T) {
	t.Parallel()

	attempt := func(t *testing.T, outcome string) sdk.Fact {
		t.Helper()
		observation := serviceAttemptObservation()
		observation.Outcome = outcome
		result, err := AppendLiveServiceAttempts(serviceAttemptResult(sdk.ResultComplete),
			[]ServiceAttemptObservation{observation}, "aws://123456789012/us-east-1", DefaultResourceUse())
		if err != nil || len(result.Facts) != 1 {
			t.Fatalf("AppendLiveServiceAttempts(%s) = %d facts, %v", outcome, len(result.Facts), err)
		}
		return result.Facts[0]
	}
	complete := []sdk.Status{{Class: sdk.StatusComplete, FactCount: 1}}
	resource := sdk.Fact{Kind: AWSKindResource, StableKey: "r"}
	cases := []struct {
		name     string
		state    sdk.ResultState
		statuses []sdk.Status
		facts    []sdk.Fact
		want     bool
	}{
		{"clean complete", sdk.ResultComplete, complete, []sdk.Fact{resource, attempt(t, "succeeded")}, true},
		{"clean empty", sdk.ResultComplete, complete, nil, true},
		{"partial", sdk.ResultPartial, complete, []sdk.Fact{resource}, false},
		{"unchanged", sdk.ResultUnchanged, complete, nil, false},
		{"terminal", sdk.ResultTerminal, complete, nil, false},
		{"warning status", sdk.ResultComplete, []sdk.Status{{Class: sdk.StatusWarning}}, nil, false},
		{"failure status", sdk.ResultComplete, []sdk.Status{{Class: sdk.StatusFailure}}, nil, false},
		{"partial flag", sdk.ResultComplete, []sdk.Status{{Class: sdk.StatusComplete, Partial: true}}, nil, false},
		{"warning count", sdk.ResultComplete, []sdk.Status{{Class: sdk.StatusComplete, WarningCount: 1}}, nil, false},
		{"aws_warning fact", sdk.ResultComplete, complete, []sdk.Fact{{Kind: AWSKindWarning, StableKey: "w"}}, false},
		{"cloud.warning fact", sdk.ResultComplete, complete, []sdk.Fact{{Kind: CloudKindWarning, StableKey: "cw"}}, false},
		{"placeholder warning fact", sdk.ResultComplete, complete, []sdk.Fact{{Kind: FactKindWarning, StableKey: "w"}}, false},
		{"degraded attempt", sdk.ResultComplete, complete, []sdk.Fact{attempt(t, "degraded")}, false},
		{"failed attempt", sdk.ResultComplete, complete, []sdk.Fact{attempt(t, "failed")}, false},
		{"undecodable attempt", sdk.ResultComplete, complete, []sdk.Fact{{Kind: AWSKindServiceAttempt, StableKey: "a"}}, false},
	}
	for _, tc := range cases {
		if got := ScopeCursorClean(tc.state, tc.statuses, tc.facts); got != tc.want {
			t.Errorf("%s: ScopeCursorClean() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
