// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package elb

import (
	"slices"
)

// cloneStrings returns a defensive copy of input, or nil when input is empty, so
// attribute maps do not alias scanner-owned slices.
func cloneStrings(input []string) []string {
	if len(input) == 0 {
		return nil
	}
	return slices.Clone(input)
}
