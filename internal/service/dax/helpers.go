// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package dax

import "strings"

// relationshipRecordID encodes the relationship type into the durable
// SourceRecordID alongside the source and target identity, matching the shape
// used by the MemoryDB and ElastiCache scanners. Including the relationship type
// keeps each relationship envelope's source ref distinct when a source has
// multiple edges to the same target.
func relationshipRecordID(sourceID, relationshipType, targetID string) string {
	return strings.TrimSpace(sourceID) + "->" + strings.TrimSpace(relationshipType) + ":" + strings.TrimSpace(targetID)
}
