// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"fmt"

	"github.com/eshu-hq/eshu-sdk/collector/paging"
)

// snapshotCursorExt binds an aws-cloud resume cursor to one collect-once
// walk snapshot: the content digest of the committed fact stream (Snapshot),
// the per-page byte bound page zero split with (PageBound, the stored
// boundary a resume serves), and the snapshot file locator (InstanceID).
// All three ride inside paging.Cursor.Ext, so the host-opaque token needs
// no wire shape beyond the SDK cursor and the SDK codec still owns token
// minting and validation. Cursors minted before collect-once carry no Ext;
// the snapshot resume path fails those closed instead of resuming at an
// unbound offset.
type snapshotCursorExt struct {
	Snapshot   string `json:"snap,omitempty"`
	PageBound  int64  `json:"bound,omitempty"`
	InstanceID string `json:"inst,omitempty"`
}

// encodeSnapshotCursor mints one opaque resume token: the SDK cursor codec
// owns the base64url token, while the walk pins travel in Ext.
func encodeSnapshotCursor(cursor paging.Cursor, ext snapshotCursorExt) (string, error) {
	raw, err := json.Marshal(ext)
	if err != nil {
		return "", fmt.Errorf("encode snapshot cursor ext: %w", err)
	}
	cursor.Ext = raw
	return paging.EncodeCursor(cursor)
}

// decodeSnapshotCursor validates one resume token with the SDK cursor codec
// and unpacks the walk pins. Anything else fails closed instead of resuming
// at an untrusted offset.
func decodeSnapshotCursor(encoded string) (paging.Cursor, snapshotCursorExt, error) {
	cursor, err := paging.DecodeCursor(encoded)
	if err != nil {
		return paging.Cursor{}, snapshotCursorExt{}, err
	}
	var ext snapshotCursorExt
	if len(cursor.Ext) != 0 {
		if err := json.Unmarshal(cursor.Ext, &ext); err != nil {
			return paging.Cursor{}, snapshotCursorExt{}, fmt.Errorf("decode snapshot cursor ext: %w", err)
		}
	}
	return cursor, ext, nil
}
