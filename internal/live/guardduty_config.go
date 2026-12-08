// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"math"
)

const (
	defaultGuardDutyMaxFindings = 200
	maxGuardDutyLookbackDays    = 3650
)

// GuardDutyFindingsConfig bounds live GuardDuty active-finding collection
// across all regions and detectors within a single claim. MaxFindings defaults
// to defaultGuardDutyMaxFindings when unset; max_findings: 0 sets
// FindingsDisabled to skip finding collection while preserving detector
// emission. MinSeverity uses GuardDuty's native 0..10 scale (emitted
// cloud_security_finding.severity_score is normalized to [0, 100]).
// LookbackDays is bounded to 1..3650 when set.
type GuardDutyFindingsConfig struct {
	MaxFindings      int
	FindingsDisabled bool
	MinSeverity      *float64
	LookbackDays     int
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

	gdMap, findingsMap, sourceMap, err := parseServiceFindingsMaps(config, "guardduty")
	if err != nil {
		return GuardDutyFindingsConfig{}, err
	}

	maxFindings, maxSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "max_findings", "guardduty.findings.max_findings"},
			{findingsMap, "maxFindings", "guardduty.findings.maxFindings"},
			{gdMap, "max_findings", "guardduty.max_findings"},
			{gdMap, "maxFindings", "guardduty.maxFindings"},
			{sourceMap, "guardduty_max_findings", "source.guardduty_max_findings"},
			{config, "guardduty_max_findings", "guardduty_max_findings"},
		},
		0,
		math.MaxInt,
		"a non-negative integer",
	)
	if err != nil {
		return GuardDutyFindingsConfig{}, err
	}
	if maxSet {
		parsed.MaxFindings = maxFindings
		parsed.FindingsDisabled = maxFindings == 0
	}

	lookbackDays, lookbackSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "lookback_days", "guardduty.findings.lookback_days"},
			{findingsMap, "lookbackDays", "guardduty.findings.lookbackDays"},
			{gdMap, "lookback_days", "guardduty.lookback_days"},
			{gdMap, "lookbackDays", "guardduty.lookbackDays"},
			{sourceMap, "guardduty_lookback_days", "source.guardduty_lookback_days"},
			{config, "guardduty_lookback_days", "guardduty_lookback_days"},
		},
		1,
		maxGuardDutyLookbackDays,
		fmt.Sprintf("an integer between 1 and %d", maxGuardDutyLookbackDays),
	)
	if err != nil {
		return GuardDutyFindingsConfig{}, err
	}
	if lookbackSet {
		parsed.LookbackDays = lookbackDays
	}

	minSev, sevSet, err := resolveGuardDutySeverity(
		[]findingIntLookup{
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

func parseServiceFindingsMaps(config map[string]any, service string) (svcMap, findingsMap, sourceMap map[string]any, err error) {
	if raw, ok := config[service]; ok && raw != nil {
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, nil, nil, fmt.Errorf("config %s must be an object", service)
		}
		svcMap = m
	}
	if svcMap != nil {
		if raw, ok := svcMap["findings"]; ok && raw != nil {
			m, ok := raw.(map[string]any)
			if !ok {
				return nil, nil, nil, fmt.Errorf("config %s.findings must be an object", service)
			}
			findingsMap = m
		}
	}
	if raw, ok := config["source"]; ok && raw != nil {
		if m, ok := raw.(map[string]any); ok {
			sourceMap = m
		}
	}
	return svcMap, findingsMap, sourceMap, nil
}

type findingIntLookup struct {
	m     map[string]any
	key   string
	label string
}

func resolveFindingIntBound(lookups []findingIntLookup, minVal, maxVal int, constraint string) (int, bool, error) {
	for _, entry := range lookups {
		if entry.m == nil {
			continue
		}
		raw, ok := entry.m[entry.key]
		if !ok || raw == nil {
			continue
		}
		n, ok := asJSONFloat(raw)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n ||
			n < float64(minVal) || n > float64(maxVal) || float64(int(n)) != n {
			return 0, false, fmt.Errorf("config %s must be %s", entry.label, constraint)
		}
		v := int(n)
		if v < minVal || v > maxVal {
			return 0, false, fmt.Errorf("config %s must be %s", entry.label, constraint)
		}
		return v, true, nil
	}
	return 0, false, nil
}

func resolveGuardDutySeverity(lookups []findingIntLookup) (float64, bool, error) {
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

func resolveFindingBool(lookups []findingIntLookup) (*bool, error) {
	for _, entry := range lookups {
		if entry.m == nil {
			continue
		}
		raw, ok := entry.m[entry.key]
		if !ok || raw == nil {
			continue
		}
		b, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("config %s must be a boolean", entry.label)
		}
		return &b, nil
	}
	return nil, nil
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
