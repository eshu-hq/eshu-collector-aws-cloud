// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/paging"
)

// TestCommitWalkServesSinglePageWithUnknownInstance proves a small walk
// with a blank claim instance still commits and serves one final page,
// attributing the snapshot to the unknown-instance fallback instead of
// an empty directory prefix.
func TestCommitWalkServesSinglePageWithUnknownInstance(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	observed := time.Now().UTC().Truncate(time.Second)
	result := pagedResult([]sdk.Fact{sizedFact("a", 10, observed)}, observed)
	result.Claim.InstanceID = ""
	out, page, err := store.CommitWalk(result, 1<<20)
	if err != nil {
		t.Fatalf("CommitWalk() error = %v", err)
	}
	if page == nil || page.More || page.Cursor != "" || page.TotalFacts != 1 {
		t.Fatalf("page = %+v, want single final page of one fact", page)
	}
	if len(out.Facts) != 1 {
		t.Fatalf("facts = %d, want 1", len(out.Facts))
	}
	entries, err := os.ReadDir(store.Dir())
	if err != nil {
		t.Fatalf("os.ReadDir() error = %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("snapshots = %v, want exactly the committed walk", entries)
	}
}

// TestResumeWalkRejectsMissingCursor proves a resume without a token
// fails closed instead of serving page zero from ambient state.
func TestResumeWalkRejectsMissingCursor(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	if _, _, err := store.ResumeWalk(nil, 0); err == nil {
		t.Error("ResumeWalk(nil) = nil, want retry-from-zero error")
	}
	if _, _, err := store.ResumeWalk(&PageContinuation{}, 0); err == nil {
		t.Error("ResumeWalk(blank cursor) = nil, want retry-from-zero error")
	}
}

// TestResumeWalkRejectsLegacyCursor proves a cursor minted before the
// snapshot binding (no walk pins in the extension) fails closed instead
// of resolving against an unrelated snapshot.
func TestResumeWalkRejectsLegacyCursor(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	legacy, err := paging.EncodeCursor(paging.Cursor{
		Version: paging.CursorVersion, NextPage: 1, TotalFacts: 2,
		GenerationID: "generation-1", Digest: "digest",
	})
	if err != nil {
		t.Fatalf("EncodeCursor() error = %v", err)
	}
	if _, _, err := store.ResumeWalk(&PageContinuation{Cursor: legacy}, 0); err == nil {
		t.Error("ResumeWalk(legacy cursor) = nil, want binding error")
	}
}

// TestSweepReapsExpiredWalkSnapshots proves the sweeper unlinks only
// expired walk files: live snapshots, plain files, and directories with
// walk-shaped names all survive, while an expired walk is reaped.
func TestSweepReapsExpiredWalkSnapshots(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	observed := time.Now().UTC().Truncate(time.Second)
	if _, _, err := store.CommitWalk(pagedResult(walkFixture(observed), observed), walkBound(t, walkFixture(observed))); err != nil {
		t.Fatalf("CommitWalk() error = %v", err)
	}
	stale := filepath.Join(store.Dir(), "walk-stale-generation-deadbeef.json")
	if err := os.WriteFile(stale, []byte("{}"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(stale) error = %v", err)
	}
	past := time.Now().Add(-2 * DefaultSnapshotTTL)
	if err := os.Chtimes(stale, past, past); err != nil {
		t.Fatalf("os.Chtimes() error = %v", err)
	}
	if err := os.MkdirAll(filepath.Join(store.Dir(), "walk-not-a-file.json"), 0o755); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir(), "notes.txt"), []byte("not a walk"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(notes) error = %v", err)
	}
	reaped, err := store.Sweep()
	if err != nil {
		t.Fatalf("Sweep() error = %v", err)
	}
	if reaped != 1 {
		t.Fatalf("Sweep() reaped %d, want exactly the stale walk", reaped)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale walk survives: %v", err)
	}
}

// TestSnapshotContentDigestSkipsUnencodableFacts proves a fact that cannot
// marshal is skipped instead of poisoning the stream digest.
func TestSnapshotContentDigestSkipsUnencodableFacts(t *testing.T) {
	t.Parallel()

	poisoned := sizedFact("a", 10, time.Now().UTC())
	poisoned.Payload = map[string]any{"fn": func() {}}
	if got, want := SnapshotContentDigest([]sdk.Fact{poisoned}), SnapshotContentDigest(nil); got != want {
		t.Fatal("unencodable fact changes the stream digest")
	}
}

// recursorCursor rewrites one minted resume token, applying mutate to the
// decoded cursor document before re-encoding it with the SDK codec.
func recursorCursor(t *testing.T, cursor string, mutate func(wire map[string]any)) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		t.Fatalf("base64 decode error = %v", err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("cursor JSON error = %v", err)
	}
	mutate(wire)
	rebuilt, err := json.Marshal(wire)
	if err != nil {
		t.Fatalf("cursor re-encode error = %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(rebuilt)
}

// TestResumeWalkRejectsGarbageCursor proves a transport-garbage token
// fails closed at decode instead of resolving against any snapshot.
func TestResumeWalkRejectsGarbageCursor(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	if _, _, err := store.ResumeWalk(&PageContinuation{Cursor: "!!!not-a-cursor!!!"}, 0); err == nil {
		t.Error("ResumeWalk(garbage cursor) = nil, want decode error")
	}
}

// TestResumeWalkRejectsUnpageableBound proves a cursor whose stored bound
// no longer pages the snapshot fails closed instead of serving a torn
// page.
func TestResumeWalkRejectsUnpageableBound(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	observed := time.Now().UTC().Truncate(time.Second)
	facts := walkFixture(observed)
	_, page, err := store.CommitWalk(pagedResult(facts, observed), walkBound(t, facts))
	if err != nil {
		t.Fatalf("CommitWalk() error = %v", err)
	}
	if page == nil || page.Cursor == "" {
		t.Fatalf("page = %+v, want a multi-page walk with a cursor", page)
	}
	tiny := recursorCursor(t, page.Cursor, func(wire map[string]any) {
		ext, ok := wire["ext"].(map[string]any)
		if !ok {
			t.Fatal("cursor has no snapshot extension")
		}
		ext["bound"] = 1
	})
	if _, _, err := store.ResumeWalk(&PageContinuation{Cursor: tiny}, 0); err == nil {
		t.Error("ResumeWalk(tiny bound) = nil, want page error")
	}
}

// TestResumeWalkServesMiddleAndFinalPages proves a four-page walk serves
// every page from the store alone: middle pages mint the next cursor and
// the final page closes the walk with no cursor.
func TestResumeWalkServesMiddleAndFinalPages(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	observed := time.Now().UTC().Truncate(time.Second)
	facts := []sdk.Fact{
		sizedFact("a", 300, observed), sizedFact("b", 300, observed),
		sizedFact("c", 300, observed), sizedFact("d", 300, observed),
	}
	firstSize, err := FactWireBytes(facts[0])
	if err != nil {
		t.Fatalf("FactWireBytes() error = %v", err)
	}
	out, page, err := store.CommitWalk(pagedResult(facts, observed), int64(firstSize+50))
	if err != nil {
		t.Fatalf("CommitWalk() error = %v", err)
	}
	if page == nil || page.Cursor == "" {
		t.Fatalf("page = %+v, want a multi-page walk with a cursor", page)
	}
	var served [][]sdk.Fact
	cursor := page.Cursor
	for i := 0; i < 10 && cursor != ""; i++ {
		out, next, err := store.ResumeWalk(&PageContinuation{Cursor: cursor}, 0)
		if err != nil {
			t.Fatalf("ResumeWalk() error = %v", err)
		}
		served = append(served, out.Facts)
		if next == nil {
			t.Fatal("ResumeWalk page = nil")
		}
		cursor = next.Cursor
	}
	if cursor != "" {
		t.Fatal("walk did not close within the page budget")
	}
	total := len(out.Facts)
	for _, servedPage := range served {
		total += len(servedPage)
	}
	if total != len(facts) {
		t.Fatalf("served %d facts, want %d", total, len(facts))
	}
	if len(served) < 3 {
		t.Fatalf("pages = %d, want at least 3 to cover middle-page serving", len(served))
	}
}

// TestPersistReportsEncodeFailure proves an unencodable walk document
// surfaces the encode error and leaves no committed snapshot behind.
func TestPersistReportsEncodeFailure(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	poisoned := sizedFact("a", 10, time.Now().UTC())
	poisoned.Payload = map[string]any{"fn": func() {}}
	doc := snapshotDoc{Version: snapshotFileVersion, Facts: []sdk.Fact{poisoned}}
	if err := store.persist("instance", "generation", "digest", doc); err == nil {
		t.Error("persist(unencodable) = nil, want encode error")
	}
	entries, err := os.ReadDir(store.Dir())
	if err != nil {
		t.Fatalf("os.ReadDir() error = %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries = %v, want no committed snapshot", entries)
	}
}

// TestResumeWalkRejectsUnreadableSnapshot proves a snapshot that vanishes
// into an unreadable directory entry between commit and resume fails
// closed instead of serving a torn generation.
func TestResumeWalkRejectsUnreadableSnapshot(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	observed := time.Now().UTC().Truncate(time.Second)
	facts := walkFixture(observed)
	_, page, err := store.CommitWalk(pagedResult(facts, observed), walkBound(t, facts))
	if err != nil {
		t.Fatalf("CommitWalk() error = %v", err)
	}
	if page == nil || page.Cursor == "" {
		t.Fatalf("page = %+v, want a multi-page walk with a cursor", page)
	}
	entries, err := os.ReadDir(store.Dir())
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %v, err = %v, want exactly the committed walk", entries, err)
	}
	snapshotPath := filepath.Join(store.Dir(), entries[0].Name())
	if err := os.Remove(snapshotPath); err != nil {
		t.Fatalf("os.Remove() error = %v", err)
	}
	if err := os.MkdirAll(snapshotPath, 0o755); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	if _, _, err := store.ResumeWalk(&PageContinuation{Cursor: page.Cursor}, 0); err == nil {
		t.Error("ResumeWalk(unreadable snapshot) = nil, want gone error")
	}
}

// TestPersistReportsCommitConflict proves a commit that loses the final
// rename (something already owns the digest address) fails closed instead
// of reporting a servable walk.
func TestPersistReportsCommitConflict(t *testing.T) {
	t.Parallel()

	store := newWalkStore(t)
	observed := time.Now().UTC().Truncate(time.Second)
	doc := snapshotDoc{Version: snapshotFileVersion, Facts: []sdk.Fact{sizedFact("a", 10, observed)}}
	blocker := filepath.Join(store.Dir(), snapshotFileName("instance", "generation", "digest"))
	if err := os.MkdirAll(blocker, 0o755); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	if err := store.persist("instance", "generation", "digest", doc); err == nil {
		t.Error("persist(blocked address) = nil, want commit error")
	}
}
