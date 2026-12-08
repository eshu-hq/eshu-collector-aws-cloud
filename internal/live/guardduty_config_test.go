// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"strings"
	"testing"
)

func TestParseConfigGuardDutyFindingsDefaultsAndOverrides(t *testing.T) {
	t.Parallel()

	defaults, err := ParseConfig(hostConfig())
	if err != nil {
		t.Fatalf("ParseConfig(defaults) error = %v", err)
	}
	if defaults.GuardDutyFindings.MaxFindings != defaultGuardDutyMaxFindings {
		t.Fatalf("default MaxFindings = %d, want %d", defaults.GuardDutyFindings.MaxFindings, defaultGuardDutyMaxFindings)
	}
	if defaults.GuardDutyFindings.MinSeverity != nil || defaults.GuardDutyFindings.LookbackDays != 0 {
		t.Fatalf("unexpected non-zero default filters: %+v", defaults.GuardDutyFindings)
	}

	flat := hostConfig()
	flat["guardduty_max_findings"] = 75.0
	parsedFlat, err := ParseConfig(flat)
	if err != nil {
		t.Fatalf("ParseConfig(flat max) error = %v", err)
	}
	if parsedFlat.GuardDutyFindings.MaxFindings != 75 {
		t.Fatalf("flat MaxFindings = %d, want 75", parsedFlat.GuardDutyFindings.MaxFindings)
	}

	nested := hostConfig()
	nested["guardduty"] = map[string]any{
		"findings": map[string]any{
			"max_findings":  120.0,
			"min_severity":  4.5,
			"lookback_days": 14.0,
		},
	}
	parsedNested, err := ParseConfig(nested)
	if err != nil {
		t.Fatalf("ParseConfig(nested) error = %v", err)
	}
	if parsedNested.GuardDutyFindings.MaxFindings != 120 {
		t.Fatalf("nested MaxFindings = %d, want 120", parsedNested.GuardDutyFindings.MaxFindings)
	}
	if parsedNested.GuardDutyFindings.MinSeverity == nil || *parsedNested.GuardDutyFindings.MinSeverity != 4.5 {
		t.Fatalf("nested MinSeverity = %v, want 4.5", parsedNested.GuardDutyFindings.MinSeverity)
	}
	if parsedNested.GuardDutyFindings.LookbackDays != 14 {
		t.Fatalf("nested LookbackDays = %d, want 14", parsedNested.GuardDutyFindings.LookbackDays)
	}
}

func TestParseConfigRejectsMalformedGuardDutyFindingsConfig(t *testing.T) {
	t.Parallel()

	cases := map[string]func(map[string]any){
		"non-object guardduty": func(c map[string]any) {
			c["guardduty"] = "enabled"
		},
		"non-object guardduty.findings": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": []any{"bad"}}
		},
		"zero guardduty_max_findings": func(c map[string]any) {
			c["guardduty_max_findings"] = 0.0
		},
		"negative max_findings": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"max_findings": -5.0}}
		},
		"string max_findings": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"max_findings": "200"}}
		},
		"negative min_severity": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"min_severity": -0.5}}
		},
		"over-10 min_severity": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"min_severity": 10.5}}
		},
		"string min_severity": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"min_severity": "HIGH"}}
		},
		"zero lookback_days": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"lookback_days": 0.0}}
		},
		"fractional lookback_days": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"lookback_days": 1.5}}
		},
	}

	for name, mutate := range cases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			mutate(cfg)
			_, err := ParseConfig(cfg)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "guardduty") {
				t.Fatalf("ParseConfig(%s) error = %v, want guardduty failure", name, err)
			}
		})
	}
}
