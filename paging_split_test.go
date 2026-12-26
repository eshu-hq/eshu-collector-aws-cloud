// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/paging"
)

// TestPageBoundForStdoutDerivesBound proves the per-page bound is the host
// stdout limit minus fixed envelope headroom, and non-positive or headroom-
// only limits fail closed instead of silently shrinking the page to nothing.
func TestPageBoundForStdoutDerivesBound(t *testing.T) {
	t.Parallel()

	bound, err := PageBoundForStdout(4 * 1024 * 1024)
	if err != nil {
		t.Fatalf("PageBoundForStdout(4MiB) error = %v", err)
	}
	if want := int64(4*1024*1024 - 64*1024); bound != want {
		t.Fatalf("bound = %d, want %d", bound, want)
	}
	if DefaultMaxPageBytes != bound {
		t.Fatalf("DefaultMaxPageBytes = %d, want stdout-derived %d", DefaultMaxPageBytes, bound)
	}
	for _, limit := range []int64{0, -1, 64 * 1024, 1} {
		if _, err := PageBoundForStdout(limit); err == nil {
			t.Fatalf("PageBoundForStdout(%d) error = nil, want failure", limit)
		}
	}
}

// TestSplitFactsRespectsByteBudget proves pages preserve order without loss
// or duplication while every page stays within the byte bound.
func TestSplitFactsRespectsByteBudget(t *testing.T) {
	t.Parallel()

	observedAt := time.Now().UTC()
	facts := []sdk.Fact{
		sizedFact("a", 300, observedAt),
		sizedFact("b", 300, observedAt),
		sizedFact("c", 300, observedAt),
		sizedFact("d", 300, observedAt),
	}
	oneWire, err := FactWireBytes(facts[0])
	if err != nil {
		t.Fatalf("FactWireBytes error = %v", err)
	}
	pages, err := SplitFacts(facts, int64(oneWire*2))
	if err != nil {
		t.Fatalf("SplitFacts error = %v", err)
	}
	if len(pages) < 2 {
		t.Fatalf("len(pages) = %d, want at least 2", len(pages))
	}
	var reassembled []sdk.Fact
	for _, page := range pages {
		if len(page) == 0 {
			t.Fatal("SplitFacts emitted an empty page")
		}
		var total int
		for _, fact := range page {
			size, err := FactWireBytes(fact)
			if err != nil {
				t.Fatalf("FactWireBytes error = %v", err)
			}
			total += size
		}
		if int64(total) > int64(oneWire*2) {
			t.Fatalf("page wire bytes = %d, exceeds bound %d", total, oneWire*2)
		}
		reassembled = append(reassembled, page...)
	}
	if len(reassembled) != len(facts) {
		t.Fatalf("reassembled %d facts, want %d", len(reassembled), len(facts))
	}
	for i := range facts {
		if reassembled[i].StableKey != facts[i].StableKey {
			t.Fatalf("fact %d = %q, want order-preserved %q", i, reassembled[i].StableKey, facts[i].StableKey)
		}
	}
}

// TestSplitFactsRejectsOversizeFact proves a single fact larger than the
// whole bound fails closed naming its kind, stable key, and size: callers
// fix the producer, never silently drop the fact.
func TestSplitFactsRejectsOversizeFact(t *testing.T) {
	t.Parallel()

	fact := sizedFact("huge", 2000, time.Now().UTC())
	size, err := FactWireBytes(fact)
	if err != nil {
		t.Fatalf("FactWireBytes error = %v", err)
	}
	_, err = SplitFacts([]sdk.Fact{fact}, int64(size-1))
	if err == nil {
		t.Fatal("SplitFacts(oversize) error = nil, want failure")
	}
	for _, want := range []string{fact.Kind, fact.StableKey} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("oversize error %q misses %q", err.Error(), want)
		}
	}
}

// TestSplitFactsRejectsEmptyAndNonPositive proves empty input and a
// non-positive bound fail closed instead of emitting an empty stream.
func TestSplitFactsRejectsEmptyAndNonPositive(t *testing.T) {
	t.Parallel()

	if _, err := SplitFacts(nil, 1024); err == nil {
		t.Fatal("SplitFacts(nil) error = nil, want failure")
	}
	fact := sizedFact("a", 10, time.Now().UTC())
	if _, err := SplitFacts([]sdk.Fact{fact}, 0); err == nil {
		t.Fatal("SplitFacts(zero bound) error = nil, want failure")
	}
}

// TestPageCursorRoundTrip proves the opaque continuation token survives a
// host round trip with its resume position, pinned generation, content
// digest, and collect-once walk pins intact. The token is minted by the SDK
// cursor codec; the walk pins travel in Ext.
func TestPageCursorRoundTrip(t *testing.T) {
	t.Parallel()

	observedAt := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	facts := []sdk.Fact{sizedFact("a", 10, observedAt), sizedFact("b", 10, observedAt)}
	digest, err := PageDigest(facts)
	if err != nil {
		t.Fatalf("PageDigest error = %v", err)
	}
	encoded, err := encodeSnapshotCursor(paging.Cursor{
		Version:         paging.CursorVersion,
		NextPage:        1,
		TotalFacts:      len(facts),
		GenerationID:    "generation-1",
		ObservedAtNanos: observedAt.UnixNano(),
		Digest:          digest,
	}, snapshotCursorExt{
		Snapshot:   "snap-digest",
		PageBound:  1024,
		InstanceID: "aws-cloud-primary",
	})
	if err != nil {
		t.Fatalf("encodeSnapshotCursor error = %v", err)
	}
	if strings.ContainsAny(encoded, "+/=") {
		t.Fatalf("cursor %q is not URL-safe for JSON transport", encoded)
	}
	decoded, ext, err := decodeSnapshotCursor(encoded)
	if err != nil {
		t.Fatalf("decodeSnapshotCursor error = %v", err)
	}
	if decoded.NextPage != 1 || decoded.TotalFacts != 2 || decoded.GenerationID != "generation-1" ||
		decoded.ObservedAtNanos != observedAt.UnixNano() || decoded.Digest != digest {
		t.Fatalf("decoded cursor = %+v, want fields preserved", decoded)
	}
	if ext.Snapshot != "snap-digest" || ext.PageBound != 1024 || ext.InstanceID != "aws-cloud-primary" {
		t.Fatalf("decoded ext = %+v, want the pinned walk snapshot", ext)
	}
}

// TestPageCursorRejectsGarbage proves malformed, truncated, and wrong-version
// cursors fail closed instead of resuming at an attacker-chosen offset.
func TestPageCursorRejectsGarbage(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{"", "!!!", "bm90LWpzb24="} {
		if _, err := paging.DecodeCursor(raw); err == nil {
			t.Fatalf("DecodeCursor(%q) error = nil, want failure", raw)
		}
		if _, _, err := decodeSnapshotCursor(raw); err == nil {
			t.Fatalf("decodeSnapshotCursor(%q) error = nil, want failure", raw)
		}
	}
	if _, err := paging.EncodeCursor(paging.Cursor{Version: paging.CursorVersion + 1, NextPage: 1}); err == nil {
		t.Fatal("EncodeCursor(wrong version) error = nil, want failure")
	}
}

// TestPaginatePartialPagesValidateStandalone verifies that every v1alpha3
// page validates as a standalone result: a multi-page partial claim whose
// non-final pages carry no status fails closed on page zero with
// invalid_result (terminal, zero facts admitted). Every emitted page must
// therefore pass the pinned SDK validator on its own.
func TestPaginatePartialPagesValidateStandalone(t *testing.T) {
	t.Parallel()

	observedAt := testObservedAt()
	claim := testClaim()
	facts := []sdk.Fact{
		sizedFact("a", 300, observedAt),
		sizedFact("b", 300, observedAt),
		sizedFact("c", 300, observedAt),
	}
	result := sdk.Result{
		ProtocolVersion: ProtocolVersionV1Alpha3,
		State:           sdk.ResultPartial,
		Claim:           claim,
		Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt},
		Facts:           facts,
		Statuses:        []sdk.Status{{Class: sdk.StatusWarning, Partial: true, WarningCount: 1, FactCount: len(facts)}},
	}
	oneWire, err := FactWireBytes(facts[0])
	if err != nil {
		t.Fatalf("FactWireBytes error = %v", err)
	}
	// Bound fits a strict prefix: first page carries facts but, pre-fix,
	// no statuses.
	out, page, err := PaginateResult(result, ProtocolVersionV1Alpha3, nil, int64(oneWire+oneWire/2))
	if err != nil {
		t.Fatalf("PaginateResult error = %v", err)
	}
	if page == nil || !page.More {
		t.Fatalf("page = %+v, want a multi-page first page", page)
	}
	contract := sdk.Contract{ProtocolVersion: ProtocolVersionV1Alpha3, Facts: []sdk.FactDeclaration{
		{Kind: FactKindRecord, SchemaVersions: []string{"1.0.0"}, SourceConfidence: []sdk.SourceConfidence{sdk.SourceConfidenceObserved}},
	}}
	validator := sdk.NewValidator(contract)
	if _, err := validator.ValidateResult(out); err != nil {
		t.Fatalf("first page must validate standalone: %v", err)
	}
}
