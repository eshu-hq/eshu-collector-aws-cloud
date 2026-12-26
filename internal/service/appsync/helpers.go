// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package appsync

import (
	"maps"
	"time"
)

// cloneStringMap returns a shallow copy of the tag map, or nil when empty.
func cloneStringMap(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	return maps.Clone(values)
}

// timeOrNil returns the RFC3339 timestamp string for non-zero times, or nil so
// emitted attributes omit unset timestamps.
func timeOrNil(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value.UTC().Format(time.RFC3339)
}
