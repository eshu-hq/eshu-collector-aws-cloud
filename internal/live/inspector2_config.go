// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"math"
	"strings"

	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const (
	defaultInspector2MaxFindings = 500
	defaultInspector2MinSeverity = securityfindingv1.SeverityLabelHigh
	maxInspector2LookbackDays    = 3650
)

// Inspector2FindingsConfig bounds live Amazon Inspector v2 active-finding
// collection across all regions within a single claim. MaxFindings defaults
// to defaultInspector2MaxFindings (500) when unset; max_findings: 0 sets
// FindingsDisabled to skip ListFindings while preserving aws_inspector2_account
// emission and ListFindingAggregations fleet totals. MinSeverity defaults to
// "HIGH" (accepting CRITICAL and HIGH) so 2M+ finding fleets never run unbounded.
type Inspector2FindingsConfig struct {
	MaxFindings      int
	FindingsDisabled bool
	MinSeverity      string
	LookbackDays     int
	FixAvailable     *bool
}

func defaultInspector2FindingsConfig() Inspector2FindingsConfig {
	return Inspector2FindingsConfig{
		MaxFindings: defaultInspector2MaxFindings,
		MinSeverity: defaultInspector2MinSeverity,
	}
}

func (c Inspector2FindingsConfig) effectiveMinSeverity() string {
	if trimmed := strings.ToUpper(strings.TrimSpace(c.MinSeverity)); trimmed != "" {
		return trimmed
	}
	return defaultInspector2MinSeverity
}

func parseInspector2FindingsConfig(config map[string]any) (Inspector2FindingsConfig, error) {
	parsed := defaultInspector2FindingsConfig()
	if config == nil {
		return parsed, nil
	}

	inspMap, findingsMap, sourceMap, err := parseServiceFindingsMaps(config, "inspector2")
	if err != nil {
		return Inspector2FindingsConfig{}, err
	}

	maxFindings, maxSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "max_findings", "inspector2.findings.max_findings"},
			{findingsMap, "maxFindings", "inspector2.findings.maxFindings"},
			{inspMap, "max_findings", "inspector2.max_findings"},
			{inspMap, "maxFindings", "inspector2.maxFindings"},
			{sourceMap, "inspector2_max_findings", "source.inspector2_max_findings"},
			{config, "inspector2_max_findings", "inspector2_max_findings"},
		},
		0,
		math.MaxInt,
		"a non-negative integer",
	)
	if err != nil {
		return Inspector2FindingsConfig{}, err
	}
	if maxSet {
		parsed.MaxFindings = maxFindings
		parsed.FindingsDisabled = maxFindings == 0
	}

	lookbackDays, lookbackSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "lookback_days", "inspector2.findings.lookback_days"},
			{findingsMap, "lookbackDays", "inspector2.findings.lookbackDays"},
			{inspMap, "lookback_days", "inspector2.lookback_days"},
			{inspMap, "lookbackDays", "inspector2.lookbackDays"},
			{sourceMap, "inspector2_lookback_days", "source.inspector2_lookback_days"},
			{config, "inspector2_lookback_days", "inspector2_lookback_days"},
		},
		1,
		maxInspector2LookbackDays,
		fmt.Sprintf("an integer between 1 and %d", maxInspector2LookbackDays),
	)
	if err != nil {
		return Inspector2FindingsConfig{}, err
	}
	if lookbackSet {
		parsed.LookbackDays = lookbackDays
	}

	minSev, sevSet, err := resolveSecurityHubMinSeverity(
		[]findingIntLookup{
			{findingsMap, "min_severity", "inspector2.findings.min_severity"},
			{findingsMap, "minSeverity", "inspector2.findings.minSeverity"},
			{inspMap, "min_severity", "inspector2.min_severity"},
			{inspMap, "minSeverity", "inspector2.minSeverity"},
			{sourceMap, "inspector2_min_severity", "source.inspector2_min_severity"},
			{config, "inspector2_min_severity", "inspector2_min_severity"},
		},
	)
	if err != nil {
		return Inspector2FindingsConfig{}, err
	}
	if sevSet {
		parsed.MinSeverity = minSev
	}

	fixAvail, err := resolveFindingBool(
		[]findingIntLookup{
			{findingsMap, "fix_available", "inspector2.findings.fix_available"},
			{findingsMap, "fixAvailable", "inspector2.findings.fixAvailable"},
			{inspMap, "fix_available", "inspector2.fix_available"},
			{inspMap, "fixAvailable", "inspector2.fixAvailable"},
			{sourceMap, "inspector2_fix_available", "source.inspector2_fix_available"},
			{config, "inspector2_fix_available", "inspector2_fix_available"},
		},
	)
	if err != nil {
		return Inspector2FindingsConfig{}, err
	}
	parsed.FixAvailable = fixAvail

	return parsed, nil
}
