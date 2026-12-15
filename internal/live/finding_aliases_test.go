// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"reflect"
	"strings"
	"testing"
)

// findingKeyCase is one logical finding key with a value that differs from its
// default, so a parsed config shows whether the key was honored.
type findingKeyCase struct {
	service, snake, camel string
	value                 any
}

var findingKeyCases = []findingKeyCase{
	{"inspector2", "max_findings", "maxFindings", 7.0},
	{"inspector2", "lookback_days", "lookbackDays", 14.0},
	{"inspector2", "min_severity", "minSeverity", "LOW"},
	{"inspector2", "fix_available", "fixAvailable", true},
	{"inspector2", "resource_types", "resourceTypes", []any{"AWS_EC2_INSTANCE"}},
	{"inspector2", "exploit_available", "exploitAvailable", true},
	{"inspector2", "max_finding_pages", "maxFindingPages", 3.0},
	{"inspector2", "max_coverage_pages", "maxCoveragePages", 3.0},
	{"securityhub", "max_findings", "maxFindings", 7.0},
	{"securityhub", "max_findings_per_product", "maxFindingsPerProduct", 3.0},
	{"securityhub", "lookback_days", "lookbackDays", 14.0},
	{"securityhub", "min_severity", "minSeverity", "LOW"},
	{"securityhub", "products", "", []any{"Health"}},
	{"guardduty", "max_findings", "maxFindings", 7.0},
	{"guardduty", "lookback_days", "lookbackDays", 14.0},
	{"guardduty", "min_severity", "minSeverity", 4.0},
	{"guardduty", "include_sample_findings", "includeSampleFindings", true},
}

// findingAlias is one spelling of a finding key: the object path holding it
// and the key name inside that object.
type findingAlias struct {
	path []string
	key  string
}

func (a findingAlias) label() string {
	return strings.Join(append(append([]string(nil), a.path...), a.key), ".")
}

func (a findingAlias) set(config map[string]any, value any) {
	node := config
	for _, part := range a.path {
		child, ok := node[part].(map[string]any)
		if !ok {
			child = map[string]any{}
			node[part] = child
		}
		node = child
	}
	node[a.key] = value
}

func (k findingKeyCase) aliases() []findingAlias {
	nested := []string{k.service, "findings"}
	direct := []string{k.service}
	var out []findingAlias
	for _, path := range [][]string{nested, direct} {
		out = append(out, findingAlias{path, k.snake})
		if k.camel != "" {
			out = append(out, findingAlias{path, k.camel})
		}
	}
	flat := k.service + "_" + k.snake
	return append(out, findingAlias{[]string{"source"}, flat}, findingAlias{nil, flat})
}

func parsedFindings(t *testing.T, config map[string]any) []any {
	t.Helper()
	parsed, err := ParseConfig(config)
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	return []any{parsed.GuardDutyFindings, parsed.SecurityHubFindings, parsed.Inspector2Findings}
}

func TestParseConfigAcceptsEverySingleFindingAlias(t *testing.T) {
	t.Parallel()

	for _, key := range findingKeyCases {
		var want []any
		for _, alias := range key.aliases() {
			t.Run(alias.label(), func(t *testing.T) {
				cfg := hostConfig()
				alias.set(cfg, key.value)
				got := parsedFindings(t, cfg)
				if reflect.DeepEqual(got, parsedFindings(t, hostConfig())) {
					t.Fatalf("%s left every finding config at its default", alias.label())
				}
				if want == nil {
					want = got
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("%s parsed = %+v, want %+v", alias.label(), got, want)
				}
			})
		}
	}
}

func TestParseConfigRejectsEveryFindingAliasPair(t *testing.T) {
	t.Parallel()

	for _, key := range findingKeyCases {
		aliases := key.aliases()
		for i, first := range aliases {
			for _, second := range aliases[i+1:] {
				t.Run(first.label()+"+"+second.label(), func(t *testing.T) {
					t.Parallel()
					// Same value on both: ambiguity is rejected on presence.
					cfg := hostConfig()
					first.set(cfg, key.value)
					second.set(cfg, key.value)
					_, err := ParseConfig(cfg)
					want := "config " + first.label() + " and " + second.label() + " set the same key"
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("ParseConfig() error = %v, want %q", err, want)
					}
				})
			}
		}
	}
}

func TestParseConfigRejectsExplicitNullFindingKeys(t *testing.T) {
	t.Parallel()

	for _, key := range findingKeyCases {
		aliases := key.aliases()
		for i, alias := range aliases {
			t.Run(alias.label(), func(t *testing.T) {
				t.Parallel()
				want := "config " + alias.label() + " must not be null"
				other := aliases[(i+1)%len(aliases)]

				alone := hostConfig()
				alias.set(alone, nil)
				beside := hostConfig()
				alias.set(beside, nil)
				other.set(beside, key.value)

				for name, cfg := range map[string]map[string]any{"alone": alone, "beside a value": beside} {
					_, err := ParseConfig(cfg)
					if err == nil || !strings.Contains(err.Error(), want) {
						t.Fatalf("ParseConfig(null %s) error = %v, want %q", name, err, want)
					}
				}
			})
		}
	}
}

func TestParseConfigRejectsExplicitNullFindingBlocks(t *testing.T) {
	t.Parallel()

	for _, service := range []string{"guardduty", "securityhub", "inspector2"} {
		for _, block := range []findingAlias{{nil, service}, {[]string{service}, "findings"}} {
			t.Run(block.label(), func(t *testing.T) {
				t.Parallel()
				cfg := hostConfig()
				block.set(cfg, nil)
				_, err := ParseConfig(cfg)
				want := "config " + block.label() + " must not be null"
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("ParseConfig() error = %v, want %q", err, want)
				}
			})
		}
	}
}

func TestParseConfigNamesEveryConflictingFindingAlias(t *testing.T) {
	t.Parallel()

	cfg := hostConfig()
	cfg["guardduty"] = map[string]any{"max_findings": 1.0, "findings": map[string]any{"maxFindings": 2.0}}
	cfg["guardduty_max_findings"] = 3.0
	_, err := ParseConfig(cfg)
	want := "config guardduty.findings.maxFindings and guardduty.max_findings and guardduty_max_findings set the same key; keep exactly one"
	if err == nil || err.Error() != want {
		t.Fatalf("ParseConfig() error = %v, want %q", err, want)
	}
}

func TestParseConfigAcceptsDifferentFindingKeysInDifferentAliasForms(t *testing.T) {
	t.Parallel()

	cfg := hostConfig()
	cfg["inspector2"] = map[string]any{"maxFindings": 7.0, "findings": map[string]any{"lookback_days": 14.0}}
	cfg["source"] = map[string]any{"inspector2_fix_available": true}
	cfg["inspector2_exploit_available"] = false
	parsed, err := ParseConfig(cfg)
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	got := parsed.Inspector2Findings
	if got.MaxFindings != 7 || got.LookbackDays != 14 || got.FixAvailable == nil || !*got.FixAvailable ||
		got.ExploitAvailable == nil || *got.ExploitAvailable {
		t.Fatalf("Inspector2Findings = %+v", got)
	}
}

func TestParseConfigRejectsExplicitNullSourceBlock(t *testing.T) {
	t.Parallel()

	alone := hostConfig()
	alone["source"] = nil
	beside := hostConfig()
	beside["source"] = nil
	beside["guardduty_max_findings"] = 7.0

	for name, cfg := range map[string]map[string]any{"alone": alone, "beside a flat key": beside} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := ParseConfig(cfg)
			want := "config source must not be null"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("ParseConfig() error = %v, want %q", err, want)
			}
		})
	}
}

// Every service reads max_findings first, so a conflict on it must be reported
// even when any later key of the same service holds an unparsable value.
func TestParseConfigReportsFirstFindingViolation(t *testing.T) {
	t.Parallel()

	for _, later := range findingKeyCases {
		if later.snake == "max_findings" {
			continue
		}
		t.Run(later.service+"."+later.snake, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			cfg[later.service] = map[string]any{"max_findings": 1.0, "maxFindings": 2.0, later.snake: "abc"}
			_, err := ParseConfig(cfg)
			want := "config " + later.service + ".max_findings and " + later.service + ".maxFindings set the same key"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("ParseConfig() error = %v, want %q", err, want)
			}
		})
	}
}
