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
	if defaults.GuardDutyFindings.MaxFindings != defaultGuardDutyMaxFindings || defaults.GuardDutyFindings.FindingsDisabled {
		t.Fatalf("default MaxFindings = %d disabled=%v, want %d false", defaults.GuardDutyFindings.MaxFindings, defaults.GuardDutyFindings.FindingsDisabled, defaultGuardDutyMaxFindings)
	}
	if defaults.GuardDutyFindings.MinSeverity != nil || defaults.GuardDutyFindings.LookbackDays != 0 {
		t.Fatalf("unexpected non-zero default filters: %+v", defaults.GuardDutyFindings)
	}

	disabledFlat := hostConfig()
	disabledFlat["guardduty_max_findings"] = 0.0
	parsedDisabledFlat, err := ParseConfig(disabledFlat)
	if err != nil {
		t.Fatalf("ParseConfig(disabled flat) error = %v", err)
	}
	if !parsedDisabledFlat.GuardDutyFindings.FindingsDisabled || parsedDisabledFlat.GuardDutyFindings.MaxFindings != 0 {
		t.Fatalf("disabled flat = %+v, want FindingsDisabled=true MaxFindings=0", parsedDisabledFlat.GuardDutyFindings)
	}

	disabledNested := hostConfig()
	disabledNested["guardduty"] = map[string]any{
		"findings": map[string]any{"max_findings": 0.0},
	}
	parsedDisabledNested, err := ParseConfig(disabledNested)
	if err != nil {
		t.Fatalf("ParseConfig(disabled nested) error = %v", err)
	}
	if !parsedDisabledNested.GuardDutyFindings.FindingsDisabled || parsedDisabledNested.GuardDutyFindings.MaxFindings != 0 {
		t.Fatalf("disabled nested = %+v, want FindingsDisabled=true MaxFindings=0", parsedDisabledNested.GuardDutyFindings)
	}

	flat := hostConfig()
	flat["guardduty_max_findings"] = 75.0
	parsedFlat, err := ParseConfig(flat)
	if err != nil {
		t.Fatalf("ParseConfig(flat max) error = %v", err)
	}
	if parsedFlat.GuardDutyFindings.MaxFindings != 75 || parsedFlat.GuardDutyFindings.FindingsDisabled {
		t.Fatalf("flat MaxFindings = %+v, want 75 enabled", parsedFlat.GuardDutyFindings)
	}

	nested := hostConfig()
	nested["guardduty"] = map[string]any{
		"findings": map[string]any{
			"max_findings":  120.0,
			"min_severity":  4.5,
			"lookback_days": 3650.0,
		},
	}
	parsedNested, err := ParseConfig(nested)
	if err != nil {
		t.Fatalf("ParseConfig(nested) error = %v", err)
	}
	if parsedNested.GuardDutyFindings.MaxFindings != 120 || parsedNested.GuardDutyFindings.FindingsDisabled {
		t.Fatalf("nested MaxFindings = %+v, want 120 enabled", parsedNested.GuardDutyFindings)
	}
	if parsedNested.GuardDutyFindings.MinSeverity == nil || *parsedNested.GuardDutyFindings.MinSeverity != 4.5 {
		t.Fatalf("nested MinSeverity = %v, want 4.5", parsedNested.GuardDutyFindings.MinSeverity)
	}
	if parsedNested.GuardDutyFindings.LookbackDays != 3650 {
		t.Fatalf("nested LookbackDays = %d, want 3650", parsedNested.GuardDutyFindings.LookbackDays)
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
		"negative guardduty_max_findings": func(c map[string]any) {
			c["guardduty_max_findings"] = -1.0
		},
		"negative max_findings": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"max_findings": -5.0}}
		},
		"fractional max_findings": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"max_findings": 2.5}}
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
		"negative lookback_days": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"lookback_days": -7.0}}
		},
		"over-3650 lookback_days": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"lookback_days": 3651.0}}
		},
		"overflow lookback_days": func(c map[string]any) {
			c["guardduty"] = map[string]any{"findings": map[string]any{"lookback_days": 200000.0}}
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
