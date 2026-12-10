// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"strings"
	"testing"
)

func TestParseConfigInspector2FindingsDefaultsAndOverrides(t *testing.T) {
	t.Parallel()

	defaults, err := ParseConfig(hostConfig())
	if err != nil {
		t.Fatalf("ParseConfig(defaults) error = %v", err)
	}
	gotDef := defaults.Inspector2Findings
	if gotDef.MaxFindings != defaultInspector2MaxFindings ||
		gotDef.MinSeverity != "HIGH" ||
		gotDef.FindingsDisabled ||
		gotDef.LookbackDays != 0 ||
		gotDef.FixAvailable != nil {
		t.Fatalf("default Inspector2Findings = %+v, want max=%d minSeverity=HIGH disabled=false",
			gotDef, defaultInspector2MaxFindings)
	}

	disabledFlat := hostConfig()
	disabledFlat["inspector2_max_findings"] = 0.0
	parsedDisabledFlat, err := ParseConfig(disabledFlat)
	if err != nil {
		t.Fatalf("ParseConfig(disabled flat) error = %v", err)
	}
	if !parsedDisabledFlat.Inspector2Findings.FindingsDisabled || parsedDisabledFlat.Inspector2Findings.MaxFindings != 0 {
		t.Fatalf("disabled flat = %+v, want FindingsDisabled=true MaxFindings=0", parsedDisabledFlat.Inspector2Findings)
	}

	disabledNested := hostConfig()
	disabledNested["inspector2"] = map[string]any{
		"findings": map[string]any{"max_findings": 0.0},
	}
	parsedDisabledNested, err := ParseConfig(disabledNested)
	if err != nil {
		t.Fatalf("ParseConfig(disabled nested) error = %v", err)
	}
	if !parsedDisabledNested.Inspector2Findings.FindingsDisabled || parsedDisabledNested.Inspector2Findings.MaxFindings != 0 {
		t.Fatalf("disabled nested = %+v, want FindingsDisabled=true MaxFindings=0", parsedDisabledNested.Inspector2Findings)
	}

	nested := hostConfig()
	nested["inspector2"] = map[string]any{
		"findings": map[string]any{
			"max_findings":       250.0,
			"min_severity":       " medium ",
			"lookback_days":      3650.0,
			"fix_available":      true,
			"max_finding_pages":  50.0,
			"max_coverage_pages": 25.0,
		},
	}
	parsedNested, err := ParseConfig(nested)
	if err != nil {
		t.Fatalf("ParseConfig(nested) error = %v", err)
	}
	gotNested := parsedNested.Inspector2Findings
	if gotNested.MaxFindings != 250 || gotNested.FindingsDisabled {
		t.Fatalf("nested MaxFindings = %+v, want 250 enabled", gotNested)
	}
	if gotNested.MaxFindingPages != 50 || gotNested.MaxCoveragePages != 25 {
		t.Fatalf("nested page bounds = %d/%d, want 50/25", gotNested.MaxFindingPages, gotNested.MaxCoveragePages)
	}
	if gotNested.MinSeverity != "MEDIUM" {
		t.Fatalf("nested MinSeverity = %q, want MEDIUM", gotNested.MinSeverity)
	}
	if gotNested.LookbackDays != 3650 {
		t.Fatalf("nested LookbackDays = %d, want 3650", gotNested.LookbackDays)
	}
	if gotNested.FixAvailable == nil || !*gotNested.FixAvailable {
		t.Fatalf("nested FixAvailable = %v, want true", gotNested.FixAvailable)
	}

	camel := hostConfig()
	camel["inspector2"] = map[string]any{
		"findings": map[string]any{
			"maxFindings":  100.0,
			"minSeverity":  "critical",
			"lookbackDays": 14.0,
			"fixAvailable": false,
		},
	}
	parsedCamel, err := ParseConfig(camel)
	if err != nil {
		t.Fatalf("ParseConfig(camel) error = %v", err)
	}
	if parsedCamel.Inspector2Findings.MaxFindings != 100 ||
		parsedCamel.Inspector2Findings.MinSeverity != "CRITICAL" ||
		parsedCamel.Inspector2Findings.LookbackDays != 14 ||
		parsedCamel.Inspector2Findings.FixAvailable == nil ||
		*parsedCamel.Inspector2Findings.FixAvailable {
		t.Fatalf("camel parsed = %+v", parsedCamel.Inspector2Findings)
	}

	nilParsed, err := parseInspector2FindingsConfig(nil)
	if err != nil || nilParsed.MaxFindings != defaultInspector2MaxFindings || nilParsed.MinSeverity != "HIGH" {
		t.Fatalf("parseInspector2FindingsConfig(nil) = (%+v, %v)", nilParsed, err)
	}

	sourceCfg := hostConfig()
	sourceCfg["source"] = map[string]any{
		"inspector2_max_findings":  75.0,
		"inspector2_min_severity":  "low",
		"inspector2_lookback_days": 30.0,
		"inspector2_fix_available": true,
	}
	parsedSource, err := ParseConfig(sourceCfg)
	if err != nil {
		t.Fatalf("ParseConfig(source) error = %v", err)
	}
	if parsedSource.Inspector2Findings.MaxFindings != 75 ||
		parsedSource.Inspector2Findings.MinSeverity != "LOW" ||
		parsedSource.Inspector2Findings.LookbackDays != 30 ||
		parsedSource.Inspector2Findings.FixAvailable == nil ||
		!*parsedSource.Inspector2Findings.FixAvailable {
		t.Fatalf("source parsed = %+v", parsedSource.Inspector2Findings)
	}
}

func TestParseConfigRejectsMalformedInspector2FindingsConfig(t *testing.T) {
	t.Parallel()

	cases := map[string]func(map[string]any){
		"non-object inspector2": func(c map[string]any) {
			c["inspector2"] = "enabled"
		},
		"non-object inspector2.findings": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": []any{"bad"}}
		},
		"negative inspector2_max_findings": func(c map[string]any) {
			c["inspector2_max_findings"] = -1.0
		},
		"negative max_findings": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"max_findings": -5.0}}
		},
		"fractional max_findings": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"max_findings": 2.5}}
		},
		"string max_findings": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"max_findings": "500"}}
		},
		"numeric min_severity": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"min_severity": 70.0}}
		},
		"unknown min_severity": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"min_severity": "EXTREME"}}
		},
		"blank min_severity": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"min_severity": "   "}}
		},
		"zero lookback_days": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"lookback_days": 0.0}}
		},
		"negative lookback_days": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"lookback_days": -7.0}}
		},
		"over-3650 lookback_days": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"lookback_days": 3651.0}}
		},
		"fractional lookback_days": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"lookback_days": 1.5}}
		},
		"string fix_available": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"fix_available": "true"}}
		},
		"zero max_finding_pages": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"max_finding_pages": 0.0}}
		},
		"negative max_coverage_pages": func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"max_coverage_pages": -1.0}}
		},
	}

	for name, mutate := range cases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			mutate(cfg)
			_, err := ParseConfig(cfg)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "inspector2") {
				t.Fatalf("ParseConfig(%s) error = %v, want inspector2 failure", name, err)
			}
		})
	}
}
