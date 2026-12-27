// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// CommitWalkCursor is CommitWalk for a claim that carries a host scope
// cursor update (eshu-hq/eshu#13386). collector-sdk/v1alpha3 forbids a
// cursor on any page but the last, and a resumed final page runs no
// collection, so the update computed at page zero is persisted in the
// snapshot and the resume that serves the final page emits it. The update
// is validated before anything reaches disk. A single-page walk returns
// the final page directly; the caller emits the update it already holds.
func (s *SnapshotStore) CommitWalkCursor(result sdk.Result, pageBound int64, cursorUpdate *scopecursor.Update) (sdk.Result, *ResultPage, error) {
	if err := scopecursor.ValidateUpdate(cursorUpdate); err != nil {
		return sdk.Result{}, nil, err
	}
	return s.commitWalk(result, pageBound, cursorUpdate)
}

// ResumeWalkCursor is ResumeWalk that also returns the persisted host scope
// cursor update, only on the final page (nil on every intermediate page).
// The snapshot's content digest binds its facts but not the cursor field,
// so the update is cross-checked before it is trusted: it must pass the
// wire bounds, and its cursor_value must equal ScopeCursorDigest of the
// snapshot's facts when the snapshot is a clean complete collection, or
// ScopeCursorUnconfirmed when it is not. Any mismatch fails the walk with
// the retry-from-zero shape instead of emitting an unverified cursor.
func (s *SnapshotStore) ResumeWalkCursor(continuation *PageContinuation, ambientBound int64) (sdk.Result, *ResultPage, *scopecursor.Update, error) {
	_ = ambientBound
	result, page, doc, err := s.resumeWalk(continuation)
	if err != nil {
		return sdk.Result{}, nil, nil, err
	}
	if doc.Cursor == nil {
		return result, page, nil, nil
	}
	if err := scopecursor.ValidateUpdate(doc.Cursor); err != nil || doc.Cursor.Hold {
		return sdk.Result{}, nil, nil, retryZero("snapshot cursor update is invalid")
	}
	want := ScopeCursorUnconfirmed
	if ScopeCursorClean(sdk.ResultState(doc.State), doc.Statuses, doc.Facts) {
		digest, err := ScopeCursorDigest(doc.Facts)
		if err != nil {
			return sdk.Result{}, nil, nil, retryZero("snapshot facts no longer digest")
		}
		want = digest
	}
	if doc.Cursor.CursorValue != want {
		return sdk.Result{}, nil, nil, retryZero("snapshot cursor does not bind its facts")
	}
	if page != nil && page.More {
		return result, page, nil, nil
	}
	return result, page, doc.Cursor, nil
}
