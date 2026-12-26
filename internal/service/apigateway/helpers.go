// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package apigateway

import (
	"strings"
)

func cloneStrings(input []string) []string {
	if len(input) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(input))
	output := make([]string, 0, len(input))
	for _, value := range input {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		output = append(output, trimmed)
	}
	if len(output) == 0 {
		return nil
	}
	return output
}

func boolOrNil(input *bool) any {
	if input == nil {
		return nil
	}
	return *input
}
