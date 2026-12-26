// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package eks

import (
	"slices"
)

func cloneStrings(input []string) []string {
	if len(input) == 0 {
		return nil
	}
	return slices.Clone(input)
}
