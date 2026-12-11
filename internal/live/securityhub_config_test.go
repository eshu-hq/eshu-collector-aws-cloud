// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseConfigSecurityHubFindingsDefaultsAndOverrides(t *testing.T) {
	t.Parallel()

	defaults, err := ParseConfig(hostConfig())
	if err != nil {
		t.Fatalf("ParseConfig(defaults) error = %v", err)
	}
	gotDef := defaults.SecurityHubFindings
	if gotDef.MaxFindings != defaultSecurityHubMaxFindings ||
		gotDef.MaxFindingsPerProduct != defaultSecurityHubMaxFindingsPerProduct ||
		gotDef.FindingsDisabled {
		t.Fatalf("default SecurityHubFindings = %+v, want max=%d perProduct=%d disabled=false",
			gotDef, defaultSecurityHubMaxFindings, defaultSecurityHubMaxFindingsPerProduct)
	}
	if gotDef.MinSeverity != "" || gotDef.LookbackDays != 0 {
		t.Fatalf("unexpected default filters: %+v", gotDef)
	}
	wantDefaultProducts := []string{"GuardDuty", "Security Hub", "Health", "Inspector", "Config"}
	if !reflect.DeepEqual(gotDef.Products, wantDefaultProducts) {
		t.Fatalf("default Products = %v, want %v", gotDef.Products, wantDefaultProducts)
	}

	disabledFlat := hostConfig()
	disabledFlat["securityhub_max_findings"] = 0.0
	parsedDisabledFlat, err := ParseConfig(disabledFlat)
	if err != nil {
		t.Fatalf("ParseConfig(disabled flat) error = %v", err)
	}
	if !parsedDisabledFlat.SecurityHubFindings.FindingsDisabled || parsedDisabledFlat.SecurityHubFindings.MaxFindings != 0 {
		t.Fatalf("disabled flat = %+v, want FindingsDisabled=true MaxFindings=0", parsedDisabledFlat.SecurityHubFindings)
	}

	disabledNested := hostConfig()
	disabledNested["securityhub"] = map[string]any{
		"findings": map[string]any{"max_findings": 0.0},
	}
	parsedDisabledNested, err := ParseConfig(disabledNested)
	if err != nil {
		t.Fatalf("ParseConfig(disabled nested) error = %v", err)
	}
	if !parsedDisabledNested.SecurityHubFindings.FindingsDisabled || parsedDisabledNested.SecurityHubFindings.MaxFindings != 0 {
		t.Fatalf("disabled nested = %+v, want FindingsDisabled=true MaxFindings=0", parsedDisabledNested.SecurityHubFindings)
	}

	nested := hostConfig()
	nested["securityhub"] = map[string]any{
		"findings": map[string]any{
			"max_findings":             120.0,
			"max_findings_per_product": 25.0,
			"min_severity":             " high ",
			"lookback_days":            3650.0,
			"products":                 []any{" Health ", "GuardDuty", "Health", "Inspector"},
		},
	}
	parsedNested, err := ParseConfig(nested)
	if err != nil {
		t.Fatalf("ParseConfig(nested) error = %v", err)
	}
	gotNested := parsedNested.SecurityHubFindings
	if gotNested.MaxFindings != 120 || gotNested.MaxFindingsPerProduct != 25 || gotNested.FindingsDisabled {
		t.Fatalf("nested counts = %+v, want max=120 perProduct=25 disabled=false", gotNested)
	}
	if gotNested.MinSeverity != "HIGH" {
		t.Fatalf("nested MinSeverity = %q, want HIGH", gotNested.MinSeverity)
	}
	if gotNested.LookbackDays != 3650 {
		t.Fatalf("nested LookbackDays = %d, want 3650", gotNested.LookbackDays)
	}
	wantCustomProducts := []string{"Health", "GuardDuty", "Inspector"}
	if !reflect.DeepEqual(gotNested.Products, wantCustomProducts) {
		t.Fatalf("nested Products = %v, want %v", gotNested.Products, wantCustomProducts)
	}

	camel := hostConfig()
	camel["securityhub"] = map[string]any{
		"findings": map[string]any{
			"maxFindings":           60.0,
			"maxFindingsPerProduct": 15.0,
			"minSeverity":           "critical",
			"lookbackDays":          7.0,
		},
	}
	parsedCamel, err := ParseConfig(camel)
	if err != nil {
		t.Fatalf("ParseConfig(camel) error = %v", err)
	}
	if parsedCamel.SecurityHubFindings.MaxFindings != 60 ||
		parsedCamel.SecurityHubFindings.MaxFindingsPerProduct != 15 ||
		parsedCamel.SecurityHubFindings.MinSeverity != "CRITICAL" ||
		parsedCamel.SecurityHubFindings.LookbackDays != 7 {
		t.Fatalf("camel parsed = %+v", parsedCamel.SecurityHubFindings)
	}

	// Nil config, source-level overrides, direct securityhub keys, and []string products.
	nilParsed, err := parseSecurityHubFindingsConfig(nil)
	if err != nil || nilParsed.MaxFindings != defaultSecurityHubMaxFindings {
		t.Fatalf("parseSecurityHubFindingsConfig(nil) = (%+v, %v)", nilParsed, err)
	}
	sourceCfg := hostConfig()
	sourceCfg["source"] = map[string]any{
		"securityhub_max_findings":             80.0,
		"securityhub_max_findings_per_product": 20.0,
		"securityhub_min_severity":             "medium",
		"securityhub_lookback_days":            14.0,
		"securityhub_products":                 []string{" GuardDuty ", "Config", "GuardDuty"},
	}
	parsedSource, err := ParseConfig(sourceCfg)
	if err != nil {
		t.Fatalf("ParseConfig(source) error = %v", err)
	}
	if parsedSource.SecurityHubFindings.MaxFindings != 80 ||
		parsedSource.SecurityHubFindings.MaxFindingsPerProduct != 20 ||
		parsedSource.SecurityHubFindings.MinSeverity != "MEDIUM" ||
		parsedSource.SecurityHubFindings.LookbackDays != 14 ||
		!reflect.DeepEqual(parsedSource.SecurityHubFindings.Products, []string{"GuardDuty", "Config"}) {
		t.Fatalf("source parsed = %+v", parsedSource.SecurityHubFindings)
	}
}

func TestParseConfigRejectsMalformedSecurityHubFindingsConfig(t *testing.T) {
	t.Parallel()

	cases := map[string]func(map[string]any){
		"non-object securityhub": func(c map[string]any) {
			c["securityhub"] = "enabled"
		},
		"non-object securityhub.findings": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": []any{"bad"}}
		},
		"negative securityhub_max_findings": func(c map[string]any) {
			c["securityhub_max_findings"] = -1.0
		},
		"negative max_findings": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"max_findings": -5.0}}
		},
		"fractional max_findings": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"max_findings": 2.5}}
		},
		"string max_findings": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"max_findings": "200"}}
		},
		"zero max_findings_per_product": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"max_findings_per_product": 0.0}}
		},
		"negative max_findings_per_product": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"max_findings_per_product": -3.0}}
		},
		"fractional max_findings_per_product": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"max_findings_per_product": 1.5}}
		},
		"numeric min_severity": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"min_severity": 70.0}}
		},
		"unknown min_severity": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"min_severity": "EXTREME"}}
		},
		"blank min_severity": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"min_severity": "   "}}
		},
		"zero lookback_days": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"lookback_days": 0.0}}
		},
		"negative lookback_days": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"lookback_days": -7.0}}
		},
		"over-3650 lookback_days": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"lookback_days": 3651.0}}
		},
		"fractional lookback_days": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"lookback_days": 1.5}}
		},
		"empty products": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"products": []any{}}}
		},
		"non-list products": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"products": "GuardDuty"}}
		},
		"blank entry in products": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"products": []any{"GuardDuty", "  "}}}
		},
		"non-string entry in products": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"products": []any{123.0}}}
		},
		"empty []string products": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"products": []string{}}}
		},
		"blank entry in []string products": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"products": []string{"GuardDuty", " "}}}
		},
		"string max_findings_per_product": func(c map[string]any) {
			c["securityhub"] = map[string]any{"findings": map[string]any{"max_findings_per_product": "50"}}
		},
	}

	for name, mutate := range cases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			mutate(cfg)
			_, err := ParseConfig(cfg)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "securityhub") {
				t.Fatalf("ParseConfig(%s) error = %v, want securityhub failure", name, err)
			}
		})
	}
}

func TestParseConfigSecurityHubProductsAcceptsExplicitSubsets(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		raw  any
		want []string
	}{
		"overlap-free subset keeps listed order": {
			raw:  []any{"Security Hub", "Health", "Config"},
			want: []string{"Security Hub", "Health", "Config"},
		},
		"single product": {
			raw:  []any{"Config"},
			want: []string{"Config"},
		},
		"surrounding whitespace is trimmed": {
			raw:  []any{" Health ", "\tConfig\n"},
			want: []string{"Health", "Config"},
		},
		"duplicates collapse preserving first position": {
			raw:  []any{"Config", "Health", "Config", " Health "},
			want: []string{"Config", "Health"},
		},
		"[]string form": {
			raw:  []string{"Health", "Security Hub"},
			want: []string{"Health", "Security Hub"},
		},
		"all five reordered used verbatim": {
			raw:  []any{"Config", "Inspector", "Health", "Security Hub", "GuardDuty"},
			want: []string{"Config", "Inspector", "Health", "Security Hub", "GuardDuty"},
		},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			cfg["securityhub"] = map[string]any{"findings": map[string]any{"products": tc.raw}}
			parsed, err := ParseConfig(cfg)
			if err != nil {
				t.Fatalf("ParseConfig() error = %v", err)
			}
			if !reflect.DeepEqual(parsed.SecurityHubFindings.Products, tc.want) {
				t.Fatalf("Products = %v, want %v", parsed.SecurityHubFindings.Products, tc.want)
			}
			if !reflect.DeepEqual(parsed.SecurityHubFindings.effectiveProducts(), tc.want) {
				t.Fatalf("effectiveProducts() = %v, want %v", parsed.SecurityHubFindings.effectiveProducts(), tc.want)
			}
		})
	}
}

func TestParseConfigSecurityHubProductsRejectsUnknownNames(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		raw     any
		bad     string
		mutator func(map[string]any, any)
	}{
		"unknown product": {raw: []any{"Health", "Macie"}, bad: "Macie"},
		"case mismatch":   {raw: []any{"guardduty"}, bad: "guardduty"},
		"near miss":       {raw: []any{"SecurityHub"}, bad: "SecurityHub"},
		"[]string form":   {raw: []string{"Detective"}, bad: "Detective"},
		"flat source key": {
			raw: []any{"Macie"}, bad: "Macie",
			mutator: func(c map[string]any, raw any) { c["source"] = map[string]any{"securityhub_products": raw} },
		},
		"flat top-level key": {
			raw: []any{"Macie"}, bad: "Macie",
			mutator: func(c map[string]any, raw any) { c["securityhub_products"] = raw },
		},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			if tc.mutator != nil {
				tc.mutator(cfg, tc.raw)
			} else {
				cfg["securityhub"] = map[string]any{"findings": map[string]any{"products": tc.raw}}
			}
			_, err := ParseConfig(cfg)
			if err == nil {
				t.Fatal("ParseConfig() error = nil, want unknown-product rejection")
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.bad) || !strings.Contains(strings.ToLower(msg), "securityhub") {
				t.Fatalf("error = %q, want securityhub error naming %q", msg, tc.bad)
			}
			for _, valid := range []string{"GuardDuty", "Security Hub", "Health", "Inspector", "Config"} {
				if !strings.Contains(msg, valid) {
					t.Fatalf("error = %q, want it to list valid product %q", msg, valid)
				}
			}
		})
	}
}

func TestParseConfigSecurityHubProductsUnsetKeepsFiveDefaults(t *testing.T) {
	t.Parallel()

	parsed, err := ParseConfig(hostConfig())
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	want := []string{"GuardDuty", "Security Hub", "Health", "Inspector", "Config"}
	if !reflect.DeepEqual(parsed.SecurityHubFindings.Products, want) {
		t.Fatalf("Products = %v, want %v", parsed.SecurityHubFindings.Products, want)
	}
}

// TestParseConfigSecurityHubProductsNullMeansUnset pins the documented null
// handling: an explicit null products key is unset, so the flat keys are
// tried next and the five defaults apply when none is set.
func TestParseConfigSecurityHubProductsNullMeansUnset(t *testing.T) {
	t.Parallel()

	cfg := hostConfig()
	cfg["securityhub"] = map[string]any{"findings": map[string]any{"products": nil}}
	parsed, err := ParseConfig(cfg)
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	want := []string{"GuardDuty", "Security Hub", "Health", "Inspector", "Config"}
	if !reflect.DeepEqual(parsed.SecurityHubFindings.Products, want) {
		t.Fatalf("Products = %v, want defaults %v", parsed.SecurityHubFindings.Products, want)
	}

	cfg["securityhub_products"] = []any{"Health"}
	parsed, err = ParseConfig(cfg)
	if err != nil {
		t.Fatalf("ParseConfig() with flat key error = %v", err)
	}
	if want := []string{"Health"}; !reflect.DeepEqual(parsed.SecurityHubFindings.Products, want) {
		t.Fatalf("Products = %v, want the flat key %v", parsed.SecurityHubFindings.Products, want)
	}
}

// TestSecurityHubKnownProductSetIsExplicit pins the accepted product names and
// the defaults as two separate, exact lists, so widening the defaults can never
// silently widen what an operator may configure, and the reverse.
func TestSecurityHubKnownProductSetIsExplicit(t *testing.T) {
	t.Parallel()

	wantKnown := []string{"GuardDuty", "Security Hub", "Health", "Inspector", "Config"}
	if !reflect.DeepEqual(securityHubKnownProducts, wantKnown) {
		t.Fatalf("securityHubKnownProducts = %v, want %v", securityHubKnownProducts, wantKnown)
	}
	wantDefaults := []string{"GuardDuty", "Security Hub", "Health", "Inspector", "Config"}
	if !reflect.DeepEqual(defaultSecurityHubProducts, wantDefaults) {
		t.Fatalf("defaultSecurityHubProducts = %v, want %v", defaultSecurityHubProducts, wantDefaults)
	}
	for _, name := range defaultSecurityHubProducts {
		if !securityHubProductKnown(name) {
			t.Fatalf("default product %q is not in the known set", name)
		}
	}
	if len(securityHubKnownProducts) > 0 && &securityHubKnownProducts[0] == &defaultSecurityHubProducts[0] {
		t.Fatal("known set aliases the defaults slice; they must be independent")
	}
}
