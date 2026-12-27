// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func cursorWalkUpdate(t *testing.T, value string, observedAt time.Time) *scopecursor.Update {
	t.Helper()
	return &scopecursor.Update{
		CursorValue: value,
		Metadata:    scopecursor.NewMetadata("fp", ScopeCursorDigestVersion, observedAt, nil),
	}
}

// commitCursorWalk commits a multi-page clean walk carrying the real digest
// update and returns the store, the page-zero page, and the update.
func commitCursorWalk(t *testing.T) (*SnapshotStore, *ResultPage, *scopecursor.Update) {
	t.Helper()
	observed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	facts := walkFixture(observed)
	bound := walkBound(t, facts)
	digest, err := ScopeCursorDigest(facts)
	if err != nil {
		t.Fatal(err)
	}
	update := cursorWalkUpdate(t, digest, observed)
	store := newWalkStore(t)
	_, page, err := store.CommitWalkCursor(pagedResult(facts, observed), bound, update)
	if err != nil {
		t.Fatalf("CommitWalkCursor error = %v", err)
	}
	if page == nil || !page.More {
		t.Fatalf("page zero = %+v, want a multi-page head", page)
	}
	return store, page, update
}

// Page zero of a multi-page walk never carries the cursor; only the final
// resumed page emits exactly the update persisted at page zero.
func TestSnapshotCursorEmitsOnlyOnFinalResumedPage(t *testing.T) {
	t.Parallel()

	store, page, want := commitCursorWalk(t)
	cursor := page.Cursor
	for i := 0; i < 10; i++ {
		_, next, got, err := store.ResumeWalkCursor(&PageContinuation{Cursor: cursor}, 0)
		if err != nil {
			t.Fatalf("ResumeWalkCursor error = %v", err)
		}
		if next.More {
			if got != nil {
				t.Fatalf("intermediate page %d carries cursor %+v", next.PageIndex, got)
			}
			cursor = next.Cursor
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("final page cursor = %+v, want persisted %+v", got, want)
		}
		return
	}
	t.Fatal("walk did not finish")
}

// rewriteSnapshotDoc edits the single committed snapshot file in place,
// keeping its modification time fresh.
func rewriteSnapshotDoc(t *testing.T, store *SnapshotStore, edit func(*snapshotDoc)) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(store.Dir(), "walk-*.json"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("snapshot files = %v (%v), want one", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var doc snapshotDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	edit(&doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(matches[0], out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A persisted cursor that does not match the snapshot's own facts, an
// invalid persisted update, or a pre-cursor v2 document fails the resume
// closed with the retry-from-zero shape, never emitting an unverified cursor.
func TestSnapshotCursorResumeRejectsTamperAndOldVersions(t *testing.T) {
	t.Parallel()

	cases := map[string]func(*snapshotDoc){
		"tampered value": func(doc *snapshotDoc) { doc.Cursor.CursorValue = ScopeCursorDigestVersion + ":00" },
		"sentinel on clean doc": func(doc *snapshotDoc) {
			doc.Cursor.CursorValue = ScopeCursorUnconfirmed
		},
		"real digest on degraded doc": func(doc *snapshotDoc) {
			doc.State = string(sdk.ResultPartial)
		},
		"invalid update": func(doc *snapshotDoc) { doc.Cursor.Hold = true },
		"v2 document":    func(doc *snapshotDoc) { doc.Version = 2; doc.Cursor = nil },
	}
	for name, edit := range cases {
		store, page, _ := commitCursorWalk(t)
		rewriteSnapshotDoc(t, store, edit)
		_, _, got, err := store.ResumeWalkCursor(&PageContinuation{Cursor: page.Cursor}, 0)
		if err == nil || !strings.Contains(err.Error(), "retry the claim from page zero") {
			t.Errorf("%s: ResumeWalkCursor error = %v (cursor %+v), want retry-from-zero", name, err, got)
		}
	}
}

// A degraded walk persists and emits the sentinel advance, never a hold.
func TestSnapshotCursorDegradedWalkEmitsSentinel(t *testing.T) {
	t.Parallel()

	observed := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	facts := walkFixture(observed)
	result := pagedResult(facts, observed)
	result.State = sdk.ResultPartial
	want := cursorWalkUpdate(t, ScopeCursorUnconfirmed, observed)
	store := newWalkStore(t)
	_, page, err := store.CommitWalkCursor(result, walkBound(t, facts), want)
	if err != nil || page == nil || !page.More {
		t.Fatalf("CommitWalkCursor = %+v, %v; want multi-page head", page, err)
	}
	cursor := page.Cursor
	for i := 0; i < 10; i++ {
		_, next, got, err := store.ResumeWalkCursor(&PageContinuation{Cursor: cursor}, 0)
		if err != nil {
			t.Fatalf("ResumeWalkCursor error = %v", err)
		}
		if !next.More {
			if !reflect.DeepEqual(got, want) || got.Hold {
				t.Fatalf("final degraded cursor = %+v, want sentinel advance %+v", got, want)
			}
			return
		}
		cursor = next.Cursor
	}
	t.Fatal("walk did not finish")
}

// An invalid update never reaches disk: CommitWalkCursor fails closed.
func TestSnapshotCursorCommitRejectsInvalidUpdate(t *testing.T) {
	t.Parallel()

	observed := time.Now().UTC()
	facts := walkFixture(observed)
	store := newWalkStore(t)
	bad := &scopecursor.Update{Hold: true, CursorValue: "x"}
	if _, _, err := store.CommitWalkCursor(pagedResult(facts, observed), walkBound(t, facts), bad); err == nil {
		t.Fatal("CommitWalkCursor(invalid update) error = nil, want failure")
	}
}
