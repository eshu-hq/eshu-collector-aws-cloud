// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"math"
	"strings"
)

const (
	defaultTrustedAdvisorMaxChecks            = 500
	defaultTrustedAdvisorMaxResources         = 2000
	defaultTrustedAdvisorMaxResourcesPerCheck = 200
)

var validTrustedAdvisorPillars = map[string]struct{}{
	"security":               {},
	"fault_tolerance":        {},
	"operational_excellence": {},
	"performance":            {},
	"service_limits":         {},
	"cost_optimizing":        {},
}

// TrustedAdvisorConfig bounds live AWS Trusted Advisor v2 collection within a
// single claim. Trusted Advisor is an account-global service evaluated once in
// its control-plane region (defaulting to us-east-1 for commercial AWS).
// Setting max_resources_per_check or max_resources to 0 skips
// ListRecommendationResources while preserving cloud_trusted_advisor_check
// summaries.
type TrustedAdvisorConfig struct {
	MaxChecks            int
	MaxResources         int
	MaxResourcesPerCheck int
	ResourcesDisabled    bool
	IncludeOKResources   bool
	Pillars              []string
	ControlPlaneRegion   string
}

func defaultTrustedAdvisorConfig() TrustedAdvisorConfig {
	return TrustedAdvisorConfig{
		MaxChecks:            defaultTrustedAdvisorMaxChecks,
		MaxResources:         defaultTrustedAdvisorMaxResources,
		MaxResourcesPerCheck: defaultTrustedAdvisorMaxResourcesPerCheck,
		IncludeOKResources:   true,
	}
}

func parseTrustedAdvisorConfig(config map[string]any) (TrustedAdvisorConfig, error) {
	parsed := defaultTrustedAdvisorConfig()
	if config == nil {
		return parsed, nil
	}

	var taMap, sourceMap map[string]any
	if raw, ok := config["trustedadvisor"]; ok && raw != nil {
		m, ok := raw.(map[string]any)
		if !ok {
			return TrustedAdvisorConfig{}, fmt.Errorf("config trustedadvisor must be an object")
		}
		taMap = m
	}
	if raw, ok := config["source"]; ok && raw != nil {
		if m, ok := raw.(map[string]any); ok {
			sourceMap = m
		}
	}

	maxChecks, set, err := resolveFindingIntBound(
		[]findingIntLookup{
			{taMap, "max_checks", "trustedadvisor.max_checks"},
			{taMap, "maxChecks", "trustedadvisor.maxChecks"},
			{sourceMap, "trustedadvisor_max_checks", "source.trustedadvisor_max_checks"},
			{config, "trustedadvisor_max_checks", "trustedadvisor_max_checks"},
		},
		1,
		math.MaxInt,
		"a positive integer",
	)
	if err != nil {
		return TrustedAdvisorConfig{}, err
	}
	if set {
		parsed.MaxChecks = maxChecks
	}

	maxRes, set, err := resolveFindingIntBound(
		[]findingIntLookup{
			{taMap, "max_resources", "trustedadvisor.max_resources"},
			{taMap, "maxResources", "trustedadvisor.maxResources"},
			{sourceMap, "trustedadvisor_max_resources", "source.trustedadvisor_max_resources"},
			{config, "trustedadvisor_max_resources", "trustedadvisor_max_resources"},
		},
		0,
		math.MaxInt,
		"a non-negative integer",
	)
	if err != nil {
		return TrustedAdvisorConfig{}, err
	}
	if set {
		parsed.MaxResources = maxRes
		if maxRes == 0 {
			parsed.ResourcesDisabled = true
		}
	}

	maxPerCheck, set, err := resolveFindingIntBound(
		[]findingIntLookup{
			{taMap, "max_resources_per_check", "trustedadvisor.max_resources_per_check"},
			{taMap, "maxResourcesPerCheck", "trustedadvisor.maxResourcesPerCheck"},
			{sourceMap, "trustedadvisor_max_resources_per_check", "source.trustedadvisor_max_resources_per_check"},
			{config, "trustedadvisor_max_resources_per_check", "trustedadvisor_max_resources_per_check"},
		},
		0,
		math.MaxInt,
		"a non-negative integer",
	)
	if err != nil {
		return TrustedAdvisorConfig{}, err
	}
	if set {
		parsed.MaxResourcesPerCheck = maxPerCheck
		if maxPerCheck == 0 {
			parsed.ResourcesDisabled = true
		}
	}

	includeOK, err := resolveFindingBool(
		[]findingIntLookup{
			{taMap, "include_ok_resources", "trustedadvisor.include_ok_resources"},
			{taMap, "includeOKResources", "trustedadvisor.includeOKResources"},
			{sourceMap, "trustedadvisor_include_ok_resources", "source.trustedadvisor_include_ok_resources"},
			{config, "trustedadvisor_include_ok_resources", "trustedadvisor_include_ok_resources"},
		},
	)
	if err != nil {
		return TrustedAdvisorConfig{}, err
	}
	if includeOK != nil {
		parsed.IncludeOKResources = *includeOK
	}

	pillars, err := resolveTrustedAdvisorPillars(taMap)
	if err != nil {
		return TrustedAdvisorConfig{}, err
	}
	parsed.Pillars = pillars

	ctrlRegion, err := resolveTrustedAdvisorControlPlaneRegion(taMap)
	if err != nil {
		return TrustedAdvisorConfig{}, err
	}
	parsed.ControlPlaneRegion = ctrlRegion

	return parsed, nil
}

func resolveTrustedAdvisorPillars(taMap map[string]any) ([]string, error) {
	if taMap == nil {
		return nil, nil
	}
	raw, ok := taMap["pillars"]
	if !ok || raw == nil {
		return nil, nil
	}
	var rawEntries []string
	switch list := raw.(type) {
	case []string:
		if len(list) == 0 {
			return nil, fmt.Errorf("config trustedadvisor.pillars must be a non-empty list of strings")
		}
		rawEntries = list
	case []any:
		if len(list) == 0 {
			return nil, fmt.Errorf("config trustedadvisor.pillars must be a non-empty list of strings")
		}
		rawEntries = make([]string, 0, len(list))
		for _, entry := range list {
			s, ok := entry.(string)
			if !ok {
				return nil, fmt.Errorf("config trustedadvisor.pillars entries must be strings")
			}
			rawEntries = append(rawEntries, s)
		}
	default:
		return nil, fmt.Errorf("config trustedadvisor.pillars must be a non-empty list of strings")
	}
	seen := make(map[string]struct{}, len(rawEntries))
	out := make([]string, 0, len(rawEntries))
	for _, s := range rawEntries {
		norm := strings.ToLower(strings.TrimSpace(s))
		if _, valid := validTrustedAdvisorPillars[norm]; !valid {
			return nil, fmt.Errorf("config trustedadvisor.pillars entry %q is not a supported pillar", s)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func resolveTrustedAdvisorControlPlaneRegion(taMap map[string]any) (string, error) {
	if taMap == nil {
		return "", nil
	}
	for _, key := range []string{"control_plane_region", "controlPlaneRegion"} {
		raw, ok := taMap[key]
		if !ok || raw == nil {
			continue
		}
		s, ok := raw.(string)
		if !ok {
			return "", fmt.Errorf("config trustedadvisor.%s must be a valid AWS region", key)
		}
		norm := strings.ToLower(strings.TrimSpace(s))
		if !regionPattern.MatchString(norm) {
			return "", fmt.Errorf("config trustedadvisor.%s must be a valid AWS region", key)
		}
		return norm, nil
	}
	return "", nil
}
