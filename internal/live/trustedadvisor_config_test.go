// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import "testing"

func TestParseTrustedAdvisorConfigDefaultsAndOverrides(t *testing.T) {
	t.Parallel()

	cfg := hostConfig()
	parsed, err := ParseConfig(cfg)
	if err != nil {
		t.Fatalf("ParseConfig(defaults) error = %v", err)
	}
	if parsed.TrustedAdvisor.MaxChecks != defaultTrustedAdvisorMaxChecks {
		t.Fatalf("MaxChecks = %d, want %d", parsed.TrustedAdvisor.MaxChecks, defaultTrustedAdvisorMaxChecks)
	}
	if parsed.TrustedAdvisor.MaxResources != defaultTrustedAdvisorMaxResources {
		t.Fatalf("MaxResources = %d, want %d", parsed.TrustedAdvisor.MaxResources, defaultTrustedAdvisorMaxResources)
	}
	if parsed.TrustedAdvisor.MaxResourcesPerCheck != defaultTrustedAdvisorMaxResourcesPerCheck {
		t.Fatalf("MaxResourcesPerCheck = %d, want %d", parsed.TrustedAdvisor.MaxResourcesPerCheck, defaultTrustedAdvisorMaxResourcesPerCheck)
	}
	if !parsed.TrustedAdvisor.IncludeOKResources {
		t.Fatal("IncludeOKResources default = false, want true")
	}

	custom := hostConfig()
	custom["trustedadvisor"] = map[string]any{
		"max_checks":              120.0,
		"max_resources":           600.0,
		"max_resources_per_check": 50.0,
		"include_ok_resources":    false,
		"control_plane_region":    "us-east-1",
		"pillars":                 []any{"Security", "fault_tolerance", "operational_excellence"},
	}
	parsedCustom, err := ParseConfig(custom)
	if err != nil {
		t.Fatalf("ParseConfig(custom) error = %v", err)
	}
	ta := parsedCustom.TrustedAdvisor
	if ta.MaxChecks != 120 || ta.MaxResources != 600 || ta.MaxResourcesPerCheck != 50 || ta.IncludeOKResources {
		t.Fatalf("custom TrustedAdvisor config = %+v", ta)
	}
	if ta.ControlPlaneRegion != "us-east-1" {
		t.Fatalf("ControlPlaneRegion = %q, want us-east-1", ta.ControlPlaneRegion)
	}
	if len(ta.Pillars) != 3 || ta.Pillars[0] != "security" || ta.Pillars[1] != "fault_tolerance" || ta.Pillars[2] != "operational_excellence" {
		t.Fatalf("Pillars = %v", ta.Pillars)
	}

	zeroRes := hostConfig()
	zeroRes["trustedadvisor"] = map[string]any{"max_resources_per_check": 0.0}
	parsedZero, err := ParseConfig(zeroRes)
	if err != nil {
		t.Fatalf("ParseConfig(zero resources) error = %v", err)
	}
	if !parsedZero.TrustedAdvisor.ResourcesDisabled || parsedZero.TrustedAdvisor.MaxResourcesPerCheck != 0 {
		t.Fatalf("expected ResourcesDisabled=true, got %+v", parsedZero.TrustedAdvisor)
	}

	// []string pillars and uppercase control_plane_region normalize cleanly.
	stringSliceCfg := hostConfig()
	stringSliceCfg["trustedadvisor"] = map[string]any{
		"control_plane_region": " US-EAST-1 ",
		"pillars":              []string{"Security", "fault_tolerance", "security"},
	}
	parsedStrSlice, err := ParseConfig(stringSliceCfg)
	if err != nil {
		t.Fatalf("ParseConfig([]string pillars + uppercase region) error = %v", err)
	}
	if parsedStrSlice.TrustedAdvisor.ControlPlaneRegion != "us-east-1" {
		t.Fatalf("ControlPlaneRegion = %q, want us-east-1", parsedStrSlice.TrustedAdvisor.ControlPlaneRegion)
	}
	if len(parsedStrSlice.TrustedAdvisor.Pillars) != 2 || parsedStrSlice.TrustedAdvisor.Pillars[0] != "security" || parsedStrSlice.TrustedAdvisor.Pillars[1] != "fault_tolerance" {
		t.Fatalf("Pillars = %v, want [security fault_tolerance]", parsedStrSlice.TrustedAdvisor.Pillars)
	}

	rejects := map[string]any{
		"non-object":             "invalid",
		"negative max_checks":    map[string]any{"max_checks": -1.0},
		"zero max_checks":        map[string]any{"max_checks": 0.0},
		"negative max_resources": map[string]any{"max_resources": -5.0},
		"bad include_ok":         map[string]any{"include_ok_resources": "yes"},
		"bad pillar":             map[string]any{"pillars": []any{"unknown_pillar"}},
		"empty string pillars":   map[string]any{"pillars": []string{}},
		"non-list pillars":       map[string]any{"pillars": "security"},
		"bad control region":     map[string]any{"control_plane_region": "not_a_region"},
	}
	for name, val := range rejects {
		val := val
		t.Run("reject/"+name, func(t *testing.T) {
			t.Parallel()
			bad := hostConfig()
			bad["trustedadvisor"] = val
			if _, err := ParseConfig(bad); err == nil {
				t.Fatalf("ParseConfig(%s) succeeded, want error", name)
			}
		})
	}
}
