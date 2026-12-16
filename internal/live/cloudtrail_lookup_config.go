// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// EnvAWSCloudTrailLookupEnabled is the global process opt-in env var.
const EnvAWSCloudTrailLookupEnabled = "ESHU_AWS_CLOUDTRAIL_LOOKUP_ENABLED"

// ParseLookupEnvEnabled parses the env var from getenv. Unset/blank is false;
// any non-boolean spelling fails closed naming the variable.
func ParseLookupEnvEnabled(getenv func(string) string) (bool, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := strings.TrimSpace(getenv(EnvAWSCloudTrailLookupEnabled))
	if raw == "" {
		return false, nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean: %w", EnvAWSCloudTrailLookupEnabled, err)
	}
	return parsed, nil
}

// IsLookupEnabled enforces dual opt-in: both must be true.
func IsLookupEnabled(cfg CloudTrailLookupConfig, envEnabled bool) bool {
	return cfg.Enabled && envEnabled
}

func parseCloudTrailLookupConfig(config map[string]any) (CloudTrailLookupConfig, error) {
	if config == nil {
		return CloudTrailLookupConfig{}, nil
	}
	// Candidate holders: top-level object, source object, singleton scope.
	var holders []map[string]any
	holders = append(holders, config)
	if src, err := findingBlock(config, "source", "source"); err != nil {
		return CloudTrailLookupConfig{}, err
	} else if src != nil {
		holders = append(holders, src)
	}
	if scope := scopeSingleton(config); scope != nil {
		holders = append(holders, scope)
	}
	var found *bool
	for _, holder := range holders {
		raw, ok := holder["cloudtrail_lookup"]
		if !ok {
			continue
		}
		if raw == nil {
			return CloudTrailLookupConfig{}, fmt.Errorf("config cloudtrail_lookup must not be null; omit the key or give an object")
		}
		block, ok := raw.(map[string]any)
		if !ok {
			return CloudTrailLookupConfig{}, fmt.Errorf("config cloudtrail_lookup must be an object")
		}
		enabledRaw, ok := block["enabled"]
		if !ok {
			continue
		}
		if enabledRaw == nil {
			return CloudTrailLookupConfig{}, fmt.Errorf("config cloudtrail_lookup.enabled must not be null; omit the key or give a boolean")
		}
		enabled, ok := enabledRaw.(bool)
		if !ok {
			return CloudTrailLookupConfig{}, fmt.Errorf("config cloudtrail_lookup.enabled must be a boolean")
		}
		if found != nil {
			return CloudTrailLookupConfig{}, fmt.Errorf("config cloudtrail_lookup.enabled set in more than one place; keep exactly one")
		}
		found = &enabled
	}
	if found == nil {
		return CloudTrailLookupConfig{}, nil
	}
	return CloudTrailLookupConfig{Enabled: *found}, nil
}
