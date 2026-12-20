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
	// ResourceTypes, when non-empty, restricts raw cloud_security_finding
	// emission to findings with at least one resource of a listed Inspector
	// ResourceType, by adding a resourceType criterion to each emission stream
	// (one per type and severity label). It never narrows the posture read or
	// the ListFindingAggregations account totals.
	ResourceTypes []string
	// ExploitAvailable, when set, restricts raw cloud_security_finding
	// emission to findings whose exploitAvailable attribute is YES (true) or
	// NO (false); findings without the attribute are excluded. It is applied
	// locally only, never in a ListFindings request, so MaxFindingPages bounds
	// how far each emission stream is read for it. It never narrows posture or
	// account totals.
	ExploitAvailable *bool
	MaxFindingPages  int
	MaxCoveragePages int
	// DelegatedAdmin is the shared default-off delegated-administrator
	// opt-in (see delegated_admin_config.go). It widens finding emission
	// only; the posture fold stays claim-account scoped.
	DelegatedAdmin DelegatedAdminFindingsConfig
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

	keys, err := newFindingKeys(config, "inspector2")
	if err != nil {
		return Inspector2FindingsConfig{}, err
	}

	maxFindings, maxSet, err := resolveFindingIntBound(keys.lookup("max_findings", "maxFindings"),
		0,
		math.MaxInt,
		"a non-negative integer",
	)
	if err != nil {
		return Inspector2FindingsConfig{}, keys.first(err)
	}
	if maxSet {
		parsed.MaxFindings = maxFindings
		parsed.FindingsDisabled = maxFindings == 0
	}

	lookbackDays, lookbackSet, err := resolveFindingIntBound(keys.lookup("lookback_days", "lookbackDays"),
		1,
		maxInspector2LookbackDays,
		fmt.Sprintf("an integer between 1 and %d", maxInspector2LookbackDays),
	)
	if err != nil {
		return Inspector2FindingsConfig{}, keys.first(err)
	}
	if lookbackSet {
		parsed.LookbackDays = lookbackDays
	}

	minSev, sevSet, err := resolveSecurityHubMinSeverity(keys.lookup("min_severity", "minSeverity"))
	if err != nil {
		return Inspector2FindingsConfig{}, keys.first(err)
	}
	if sevSet {
		parsed.MinSeverity = minSev
	}

	fixAvail, err := resolveFindingBool(keys.lookup("fix_available", "fixAvailable"))
	if err != nil {
		return Inspector2FindingsConfig{}, keys.first(err)
	}
	parsed.FixAvailable = fixAvail

	resourceTypes, err := resolveInspector2ResourceTypes(keys.lookup("resource_types", "resourceTypes"))
	if err != nil {
		return Inspector2FindingsConfig{}, keys.first(err)
	}
	parsed.ResourceTypes = resourceTypes

	exploitAvail, err := resolveFindingBool(keys.lookup("exploit_available", "exploitAvailable"))
	if err != nil {
		return Inspector2FindingsConfig{}, keys.first(err)
	}
	parsed.ExploitAvailable = exploitAvail

	maxFindingPages, findingPagesSet, err := resolveFindingIntBound(keys.lookup("max_finding_pages", "maxFindingPages"),
		1,
		math.MaxInt,
		"a positive integer",
	)
	if err != nil {
		return Inspector2FindingsConfig{}, keys.first(err)
	}
	if findingPagesSet {
		parsed.MaxFindingPages = maxFindingPages
	}

	maxCoveragePages, coveragePagesSet, err := resolveFindingIntBound(keys.lookup("max_coverage_pages", "maxCoveragePages"),
		1,
		math.MaxInt,
		"a positive integer",
	)
	if err != nil {
		return Inspector2FindingsConfig{}, keys.first(err)
	}
	if coveragePagesSet {
		parsed.MaxCoveragePages = maxCoveragePages
	}

	if keys.err != nil {
		return Inspector2FindingsConfig{}, keys.err
	}
	return parsed, nil
}
