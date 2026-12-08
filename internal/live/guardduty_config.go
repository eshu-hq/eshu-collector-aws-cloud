// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"math"
)

const defaultGuardDutyMaxFindings = 200

// GuardDutyFindingsConfig bounds live GuardDuty active-finding collection.
// Zero values select safe defaults: active (unarchived) findings capped at
// defaultGuardDutyMaxFindings with no minimum severity or lookback filter.
type GuardDutyFindingsConfig struct {
	MaxFindings  int
	MinSeverity  *float64
	LookbackDays int
}

func defaultGuardDutyFindingsConfig() GuardDutyFindingsConfig {
	return GuardDutyFindingsConfig{
		MaxFindings: defaultGuardDutyMaxFindings,
	}
}

func parseGuardDutyFindingsConfig(config map[string]any) (GuardDutyFindingsConfig, error) {
	parsed := defaultGuardDutyFindingsConfig()
	if config == nil {
		return parsed, nil
	}

	var gdMap map[string]any
	if raw, ok := config["guardduty"]; ok && raw != nil {
		m, ok := raw.(map[string]any)
		if !ok {
			return GuardDutyFindingsConfig{}, fmt.Errorf("config guardduty must be an object")
		}
		gdMap = m
	}

	var findingsMap map[string]any
	if gdMap != nil {
		if raw, ok := gdMap["findings"]; ok && raw != nil {
			m, ok := raw.(map[string]any)
			if !ok {
				return GuardDutyFindingsConfig{}, fmt.Errorf("config guardduty.findings must be an object")
			}
			findingsMap = m
		}
	}

	var sourceMap map[string]any
	if raw, ok := config["source"]; ok && raw != nil {
		if m, ok := raw.(map[string]any); ok {
			sourceMap = m
		}
	}

	maxFindings, maxSet, err := resolveGuardDutyInt(
		[]guardDutyIntLookup{
			{findingsMap, "max_findings", "guardduty.findings.max_findings"},
			{findingsMap, "maxFindings", "guardduty.findings.maxFindings"},
			{gdMap, "max_findings", "guardduty.max_findings"},
			{gdMap, "maxFindings", "guardduty.maxFindings"},
			{sourceMap, "guardduty_max_findings", "source.guardduty_max_findings"},
			{config, "guardduty_max_findings", "guardduty_max_findings"},
		},
	)
	if err != nil {
		return GuardDutyFindingsConfig{}, err
	}
	if maxSet {
		parsed.MaxFindings = maxFindings
	}

	lookbackDays, lookbackSet, err := resolveGuardDutyInt(
		[]guardDutyIntLookup{
			{findingsMap, "lookback_days", "guardduty.findings.lookback_days"},
			{findingsMap, "lookbackDays", "guardduty.findings.lookbackDays"},
			{gdMap, "lookback_days", "guardduty.lookback_days"},
			{gdMap, "lookbackDays", "guardduty.lookbackDays"},
			{sourceMap, "guardduty_lookback_days", "source.guardduty_lookback_days"},
			{config, "guardduty_lookback_days", "guardduty_lookback_days"},
		},
	)
	if err != nil {
		return GuardDutyFindingsConfig{}, err
	}
	if lookbackSet {
		parsed.LookbackDays = lookbackDays
	}

	minSev, sevSet, err := resolveGuardDutySeverity(
		[]guardDutyIntLookup{
			{findingsMap, "min_severity", "guardduty.findings.min_severity"},
			{findingsMap, "minSeverity", "guardduty.findings.minSeverity"},
			{gdMap, "min_severity", "guardduty.min_severity"},
			{gdMap, "minSeverity", "guardduty.minSeverity"},
			{sourceMap, "guardduty_min_severity", "source.guardduty_min_severity"},
			{config, "guardduty_min_severity", "guardduty_min_severity"},
		},
	)
	if err != nil {
		return GuardDutyFindingsConfig{}, err
	}
	if sevSet {
		parsed.MinSeverity = &minSev
	}

	return parsed, nil
}

type guardDutyIntLookup struct {
	m     map[string]any
	key   string
	label string
}

func resolveGuardDutyInt(lookups []guardDutyIntLookup) (int, bool, error) {
	for _, entry := range lookups {
		if entry.m == nil {
			continue
		}
		raw, ok := entry.m[entry.key]
		if !ok || raw == nil {
			continue
		}
		n, ok := asJSONFloat(raw)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) || n != float64(int(n)) || n <= 0 {
			return 0, false, fmt.Errorf("config %s must be a positive integer", entry.label)
		}
		return int(n), true, nil
	}
	return 0, false, nil
}

func resolveGuardDutySeverity(lookups []guardDutyIntLookup) (float64, bool, error) {
	for _, entry := range lookups {
		if entry.m == nil {
			continue
		}
		raw, ok := entry.m[entry.key]
		if !ok || raw == nil {
			continue
		}
		n, ok := asJSONFloat(raw)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 10 {
			return 0, false, fmt.Errorf("config %s must be a number between 0 and 10", entry.label)
		}
		return n, true, nil
	}
	return 0, false, nil
}

func asJSONFloat(raw any) (float64, bool) {
	switch v := raw.(type) {
	case float64:
		return v, true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	default:
		return 0, false
	}
}
