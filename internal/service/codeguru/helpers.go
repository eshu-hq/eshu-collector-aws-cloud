// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package codeguru

// boolOrNil returns value when set, or nil so the attribute payload omits an
// unreported profiling-enabled posture instead of asserting a false default.
func boolOrNil(value *bool) any {
	if value == nil {
		return nil
	}
	return *value
}
