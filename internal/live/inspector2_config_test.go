// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"reflect"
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

func TestParseConfigInspector2ResourceTypesAndExploitAvailable(t *testing.T) {
	t.Parallel()

	defaults, err := ParseConfig(hostConfig())
	if err != nil {
		t.Fatalf("ParseConfig(defaults) error = %v", err)
	}
	if defaults.Inspector2Findings.ResourceTypes != nil || defaults.Inspector2Findings.ExploitAvailable != nil {
		t.Fatalf("defaults = %+v, want no resource_types or exploit_available filter", defaults.Inspector2Findings)
	}

	wantTypes := []string{"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"}
	forms := map[string]func(c map[string]any, types any, exploit bool){
		"nested findings snake": func(c map[string]any, types any, exploit bool) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"resource_types": types, "exploit_available": exploit}}
		},
		"nested findings camel": func(c map[string]any, types any, exploit bool) {
			c["inspector2"] = map[string]any{"findings": map[string]any{"resourceTypes": types, "exploitAvailable": exploit}}
		},
		"inspector2 direct snake": func(c map[string]any, types any, exploit bool) {
			c["inspector2"] = map[string]any{"resource_types": types, "exploit_available": exploit}
		},
		"inspector2 direct camel": func(c map[string]any, types any, exploit bool) {
			c["inspector2"] = map[string]any{"resourceTypes": types, "exploitAvailable": exploit}
		},
		"source flat": func(c map[string]any, types any, exploit bool) {
			c["source"] = map[string]any{"inspector2_resource_types": types, "inspector2_exploit_available": exploit}
		},
		"top-level flat": func(c map[string]any, types any, exploit bool) {
			c["inspector2_resource_types"] = types
			c["inspector2_exploit_available"] = exploit
		},
	}
	for name, apply := range forms {
		apply := apply
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, raw := range []any{
				[]any{" AWS_EC2_INSTANCE ", "AWS_LAMBDA_FUNCTION", "AWS_EC2_INSTANCE"},
				[]string{"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"},
			} {
				cfg := hostConfig()
				apply(cfg, raw, true)
				parsed, err := ParseConfig(cfg)
				if err != nil {
					t.Fatalf("ParseConfig() error = %v", err)
				}
				got := parsed.Inspector2Findings
				if !reflect.DeepEqual(got.ResourceTypes, wantTypes) {
					t.Fatalf("ResourceTypes = %v, want %v (trimmed, deduplicated, order preserved)", got.ResourceTypes, wantTypes)
				}
				if got.ExploitAvailable == nil || !*got.ExploitAvailable {
					t.Fatalf("ExploitAvailable = %v, want true", got.ExploitAvailable)
				}
			}
		})
	}

	every := hostConfig()
	every["inspector2"] = map[string]any{"findings": map[string]any{
		"resource_types":    []any{"AWS_EC2_INSTANCE", "AWS_ECR_CONTAINER_IMAGE", "AWS_ECR_REPOSITORY", "AWS_LAMBDA_FUNCTION"},
		"exploit_available": false,
	}}
	parsed, err := ParseConfig(every)
	if err != nil {
		t.Fatalf("ParseConfig(every type) error = %v", err)
	}
	if len(parsed.Inspector2Findings.ResourceTypes) != 4 ||
		parsed.Inspector2Findings.ExploitAvailable == nil || *parsed.Inspector2Findings.ExploitAvailable {
		t.Fatalf("every type parsed = %+v", parsed.Inspector2Findings)
	}
}

func TestParseConfigRejectsMalformedInspector2ResourceTypesAndExploitAvailable(t *testing.T) {
	t.Parallel()

	findings := func(key string, value any) func(map[string]any) {
		return func(c map[string]any) {
			c["inspector2"] = map[string]any{"findings": map[string]any{key: value}}
		}
	}
	cases := map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"unknown resource type":        {findings("resource_types", []any{"AWS_EC2_INSTANCE", "AWS_RDS_INSTANCE"}), "AWS_RDS_INSTANCE"},
		"lowercase resource type":      {findings("resource_types", []any{"aws_ec2_instance"}), "aws_ec2_instance"},
		"empty list":                   {findings("resource_types", []any{}), "resource_types"},
		"empty string list":            {findings("resource_types", []string{}), "resource_types"},
		"blank entry":                  {findings("resource_types", []any{"AWS_EC2_INSTANCE", "  "}), "resource_types"},
		"non-string entry":             {findings("resource_types", []any{7.0}), "resource_types"},
		"non-list string":              {findings("resource_types", "AWS_EC2_INSTANCE"), "resource_types"},
		"non-list object":              {findings("resource_types", map[string]any{"a": "b"}), "resource_types"},
		"flat unknown resource type":   {func(c map[string]any) { c["inspector2_resource_types"] = []any{"BOGUS"} }, "BOGUS"},
		"source unknown resource type": {func(c map[string]any) { c["source"] = map[string]any{"inspector2_resource_types": []any{"BOGUS"}} }, "BOGUS"},
		"string exploit_available":     {findings("exploit_available", "true"), "exploit_available"},
		"numeric exploit_available":    {findings("exploit_available", 1.0), "exploit_available"},
		"flat string exploit_available": {func(c map[string]any) {
			c["inspector2_exploit_available"] = "yes"
		}, "exploit_available"},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			tc.mutate(cfg)
			_, err := ParseConfig(cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(strings.ToLower(err.Error()), "inspector2") {
				t.Fatalf("ParseConfig(%s) error = %v, want inspector2 error naming %q", name, err, tc.want)
			}
		})
	}

	_, err := ParseConfig(func() map[string]any {
		c := hostConfig()
		findings("resource_types", []any{"NOPE"})(c)
		return c
	}())
	for _, valid := range []string{"AWS_EC2_INSTANCE", "AWS_ECR_CONTAINER_IMAGE", "AWS_ECR_REPOSITORY", "AWS_LAMBDA_FUNCTION"} {
		if err == nil || !strings.Contains(err.Error(), valid) {
			t.Fatalf("error = %v, want it to list valid name %s", err, valid)
		}
	}
}

// TestParseConfigRejectsExplicitNullInspector2ResourceTypesAndExploitAvailable
// proves an explicit null for either new key, in every alias form, fails
// closed instead of being read as unset: unset means "no filter", so a null
// that silently widened emission would hide a broken override.
func TestParseConfigRejectsExplicitNullInspector2ResourceTypesAndExploitAvailable(t *testing.T) {
	t.Parallel()

	type form struct {
		name   string
		mutate func(c map[string]any, key string, flatKey string)
	}
	forms := []form{
		{"findings", func(c map[string]any, key, _ string) {
			c["inspector2"] = map[string]any{"findings": map[string]any{key: nil}}
		}},
		{"inspector2", func(c map[string]any, key, _ string) {
			c["inspector2"] = map[string]any{key: nil}
		}},
		{"source", func(c map[string]any, _, flatKey string) {
			c["source"] = map[string]any{flatKey: nil}
		}},
		{"flat", func(c map[string]any, _, flatKey string) {
			c[flatKey] = nil
		}},
	}
	keys := []struct{ snake, camel, flat string }{
		{"resource_types", "resourceTypes", "inspector2_resource_types"},
		{"exploit_available", "exploitAvailable", "inspector2_exploit_available"},
	}
	for _, k := range keys {
		for _, f := range forms {
			for _, spelling := range []string{k.snake, k.camel} {
				if (f.name == "source" || f.name == "flat") && spelling == k.camel {
					continue
				}
				k, f, spelling := k, f, spelling
				t.Run(f.name+"/"+spelling, func(t *testing.T) {
					t.Parallel()
					cfg := hostConfig()
					f.mutate(cfg, spelling, k.flat)
					_, err := ParseConfig(cfg)
					if err == nil || !strings.Contains(err.Error(), spelling) && !strings.Contains(err.Error(), k.flat) || !strings.Contains(err.Error(), "null") {
						t.Fatalf("ParseConfig(null %s) error = %v, want an inspector2 error naming the key and null", spelling, err)
					}
				})
			}
		}
	}
}
