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
	defaultInspector2MaxFindings      = 500
	defaultInspector2MinSeverity      = securityfindingv1.SeverityLabelHigh
	defaultInspector2MaxFindingPages  = 1000
	defaultInspector2MaxCoveragePages = 1000
	maxInspector2LookbackDays         = 3650
)

// Inspector2FindingsConfig bounds live Amazon Inspector v2 active-finding
// emission across all regions within a single claim while allowing full
// paginated ListCoverage and ListFindings streaming into per-resource
// cloud_resource_vulnerability_posture rollups. MaxFindings defaults to
// defaultInspector2MaxFindings (500) when unset; max_findings: 0 sets
// FindingsDisabled to suppress raw cloud_security_finding emission while
// preserving aws_inspector2_account, ListFindingAggregations fleet totals,
// and per-resource cloud_resource_vulnerability_posture rollups.
type Inspector2FindingsConfig struct {
	MaxFindings      int
	FindingsDisabled bool
	MinSeverity      string
	LookbackDays     int
	FixAvailable     *bool
	MaxFindingPages  int
	MaxCoveragePages int
}

func defaultInspector2FindingsConfig() Inspector2FindingsConfig {
	return Inspector2FindingsConfig{
		MaxFindings:      defaultInspector2MaxFindings,
		MinSeverity:      defaultInspector2MinSeverity,
		MaxFindingPages:  defaultInspector2MaxFindingPages,
		MaxCoveragePages: defaultInspector2MaxCoveragePages,
	}
}

func (c Inspector2FindingsConfig) effectiveMinSeverity() string {
	if trimmed := strings.ToUpper(strings.TrimSpace(c.MinSeverity)); trimmed != "" {
		return trimmed
	}
	return defaultInspector2MinSeverity
}

func (c Inspector2FindingsConfig) effectiveMaxFindingPages() int {
	if c.MaxFindingPages > 0 {
		return c.MaxFindingPages
	}
	return defaultInspector2MaxFindingPages
}

func (c Inspector2FindingsConfig) effectiveMaxCoveragePages() int {
	if c.MaxCoveragePages > 0 {
		return c.MaxCoveragePages
	}
	return defaultInspector2MaxCoveragePages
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

	maxFindingPages, findingPagesSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "max_finding_pages", "inspector2.findings.max_finding_pages"},
			{findingsMap, "maxFindingPages", "inspector2.findings.maxFindingPages"},
			{inspMap, "max_finding_pages", "inspector2.max_finding_pages"},
			{inspMap, "maxFindingPages", "inspector2.maxFindingPages"},
			{sourceMap, "inspector2_max_finding_pages", "source.inspector2_max_finding_pages"},
			{config, "inspector2_max_finding_pages", "inspector2_max_finding_pages"},
		},
		1,
		math.MaxInt,
		"a positive integer",
	)
	if err != nil {
		return Inspector2FindingsConfig{}, err
	}
	if findingPagesSet {
		parsed.MaxFindingPages = maxFindingPages
	}

	maxCoveragePages, coveragePagesSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "max_coverage_pages", "inspector2.findings.max_coverage_pages"},
			{findingsMap, "maxCoveragePages", "inspector2.findings.maxCoveragePages"},
			{inspMap, "max_coverage_pages", "inspector2.max_coverage_pages"},
			{inspMap, "maxCoveragePages", "inspector2.maxCoveragePages"},
			{sourceMap, "inspector2_max_coverage_pages", "source.inspector2_max_coverage_pages"},
			{config, "inspector2_max_coverage_pages", "inspector2_max_coverage_pages"},
		},
		1,
		math.MaxInt,
		"a positive integer",
	)
	if err != nil {
		return Inspector2FindingsConfig{}, err
	}
	if coveragePagesSet {
		parsed.MaxCoveragePages = maxCoveragePages
	}

	return parsed, nil
}
