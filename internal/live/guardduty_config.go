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
// LookbackDays is bounded to 1..3650 when set. IncludeSampleFindings
// (include_sample_findings, default false) keeps findings GuardDuty generated
// through CreateSampleFindings; when false they are excluded server-side so
// they never spend the MaxFindings cap, and are dropped client-side if one is
// returned anyway.
type GuardDutyFindingsConfig struct {
	MaxFindings           int
	FindingsDisabled      bool
	MinSeverity           *float64
	LookbackDays          int
	IncludeSampleFindings bool
	// DelegatedAdmin is the shared default-off delegated-administrator
	// opt-in (see delegated_admin_config.go), mirrored from Config by
	// ParseConfig and the loader configuration.
	DelegatedAdmin DelegatedAdminFindingsConfig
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

	keys, err := newFindingKeys(config, "guardduty")
	if err != nil {
		return GuardDutyFindingsConfig{}, err
	}

	maxFindings, maxSet, err := resolveFindingIntBound(keys.lookup("max_findings", "maxFindings"),
		0,
		math.MaxInt,
		"a non-negative integer",
	)
	if err != nil {
		return GuardDutyFindingsConfig{}, keys.first(err)
	}
	if maxSet {
		parsed.MaxFindings = maxFindings
		parsed.FindingsDisabled = maxFindings == 0
	}

	lookbackDays, lookbackSet, err := resolveFindingIntBound(keys.lookup("lookback_days", "lookbackDays"),
		1,
		maxGuardDutyLookbackDays,
		fmt.Sprintf("an integer between 1 and %d", maxGuardDutyLookbackDays),
	)
	if err != nil {
		return GuardDutyFindingsConfig{}, keys.first(err)
	}
	if lookbackSet {
		parsed.LookbackDays = lookbackDays
	}

	minSev, sevSet, err := resolveGuardDutySeverity(keys.lookup("min_severity", "minSeverity"))
	if err != nil {
		return GuardDutyFindingsConfig{}, keys.first(err)
	}
	if sevSet {
		parsed.MinSeverity = &minSev
	}

	includeSamples, err := resolveFindingBool(keys.lookup("include_sample_findings", "includeSampleFindings"))
	if err != nil {
		return GuardDutyFindingsConfig{}, keys.first(err)
	}
	if includeSamples != nil {
		parsed.IncludeSampleFindings = *includeSamples
	}

	if keys.err != nil {
		return GuardDutyFindingsConfig{}, keys.err
	}
	return parsed, nil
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
