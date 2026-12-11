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
	defaultSecurityHubMaxFindings           = 200
	defaultSecurityHubMaxFindingsPerProduct = 50
	maxSecurityHubLookbackDays              = 3650
)

// securityHubKnownProducts is the exact set of Security Hub ProductName values
// securityhub.findings.products accepts. It is deliberately separate from
// defaultSecurityHubProducts: changing the defaults must not widen what an
// operator may configure.
var securityHubKnownProducts = []string{
	"GuardDuty",
	"Security Hub",
	"Health",
	"Inspector",
	"Config",
}

// defaultSecurityHubProducts is the product allowlist used when
// securityhub.findings.products is unset. It must stay a subset of
// securityHubKnownProducts.
var defaultSecurityHubProducts = []string{
	"GuardDuty",
	"Security Hub",
	"Health",
	"Inspector",
	"Config",
}

// SecurityHubFindingsConfig bounds live Security Hub active-finding collection
// across all regions and products within a single claim. MaxFindings defaults
// to defaultSecurityHubMaxFindings when unset; max_findings: 0 sets
// FindingsDisabled to skip finding collection while preserving aws_securityhub_hub
// emission. MaxFindingsPerProduct enforces per-product fairness so high-volume
// products (such as Inspector or Config) cannot starve GuardDuty or Health.
type SecurityHubFindingsConfig struct {
	MaxFindings           int
	MaxFindingsPerProduct int
	FindingsDisabled      bool
	MinSeverity           string
	LookbackDays          int
	Products              []string
}

func defaultSecurityHubFindingsConfig() SecurityHubFindingsConfig {
	return SecurityHubFindingsConfig{
		MaxFindings:           defaultSecurityHubMaxFindings,
		MaxFindingsPerProduct: defaultSecurityHubMaxFindingsPerProduct,
		Products:              append([]string(nil), defaultSecurityHubProducts...),
	}
}

func (c SecurityHubFindingsConfig) effectiveMaxPerProduct() int {
	if c.MaxFindingsPerProduct > 0 {
		return c.MaxFindingsPerProduct
	}
	return defaultSecurityHubMaxFindingsPerProduct
}

func (c SecurityHubFindingsConfig) effectiveProducts() []string {
	if len(c.Products) > 0 {
		return c.Products
	}
	return append([]string(nil), defaultSecurityHubProducts...)
}

func parseSecurityHubFindingsConfig(config map[string]any) (SecurityHubFindingsConfig, error) {
	parsed := defaultSecurityHubFindingsConfig()
	if config == nil {
		return parsed, nil
	}

	shMap, findingsMap, sourceMap, err := parseServiceFindingsMaps(config, "securityhub")
	if err != nil {
		return SecurityHubFindingsConfig{}, err
	}

	maxFindings, maxSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "max_findings", "securityhub.findings.max_findings"},
			{findingsMap, "maxFindings", "securityhub.findings.maxFindings"},
			{shMap, "max_findings", "securityhub.max_findings"},
			{shMap, "maxFindings", "securityhub.maxFindings"},
			{sourceMap, "securityhub_max_findings", "source.securityhub_max_findings"},
			{config, "securityhub_max_findings", "securityhub_max_findings"},
		},
		0,
		math.MaxInt,
		"a non-negative integer",
	)
	if err != nil {
		return SecurityHubFindingsConfig{}, err
	}
	if maxSet {
		parsed.MaxFindings = maxFindings
		parsed.FindingsDisabled = maxFindings == 0
	}

	perProduct, perProductSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "max_findings_per_product", "securityhub.findings.max_findings_per_product"},
			{findingsMap, "maxFindingsPerProduct", "securityhub.findings.maxFindingsPerProduct"},
			{shMap, "max_findings_per_product", "securityhub.max_findings_per_product"},
			{shMap, "maxFindingsPerProduct", "securityhub.maxFindingsPerProduct"},
			{sourceMap, "securityhub_max_findings_per_product", "source.securityhub_max_findings_per_product"},
			{config, "securityhub_max_findings_per_product", "securityhub_max_findings_per_product"},
		},
		1,
		math.MaxInt,
		"a positive integer",
	)
	if err != nil {
		return SecurityHubFindingsConfig{}, err
	}
	if perProductSet {
		parsed.MaxFindingsPerProduct = perProduct
	}

	lookbackDays, lookbackSet, err := resolveFindingIntBound(
		[]findingIntLookup{
			{findingsMap, "lookback_days", "securityhub.findings.lookback_days"},
			{findingsMap, "lookbackDays", "securityhub.findings.lookbackDays"},
			{shMap, "lookback_days", "securityhub.lookback_days"},
			{shMap, "lookbackDays", "securityhub.lookbackDays"},
			{sourceMap, "securityhub_lookback_days", "source.securityhub_lookback_days"},
			{config, "securityhub_lookback_days", "securityhub_lookback_days"},
		},
		1,
		maxSecurityHubLookbackDays,
		fmt.Sprintf("an integer between 1 and %d", maxSecurityHubLookbackDays),
	)
	if err != nil {
		return SecurityHubFindingsConfig{}, err
	}
	if lookbackSet {
		parsed.LookbackDays = lookbackDays
	}

	minSev, sevSet, err := resolveSecurityHubMinSeverity(
		[]findingIntLookup{
			{findingsMap, "min_severity", "securityhub.findings.min_severity"},
			{findingsMap, "minSeverity", "securityhub.findings.minSeverity"},
			{shMap, "min_severity", "securityhub.min_severity"},
			{shMap, "minSeverity", "securityhub.minSeverity"},
			{sourceMap, "securityhub_min_severity", "source.securityhub_min_severity"},
			{config, "securityhub_min_severity", "securityhub_min_severity"},
		},
	)
	if err != nil {
		return SecurityHubFindingsConfig{}, err
	}
	if sevSet {
		parsed.MinSeverity = minSev
	}

	products, productsSet, err := resolveSecurityHubProducts(
		[]findingIntLookup{
			{findingsMap, "products", "securityhub.findings.products"},
			{shMap, "products", "securityhub.products"},
			{sourceMap, "securityhub_products", "source.securityhub_products"},
			{config, "securityhub_products", "securityhub_products"},
		},
	)
	if err != nil {
		return SecurityHubFindingsConfig{}, err
	}
	if productsSet {
		parsed.Products = products
	}

	return parsed, nil
}

func resolveSecurityHubMinSeverity(lookups []findingIntLookup) (string, bool, error) {
	for _, entry := range lookups {
		if entry.m == nil {
			continue
		}
		raw, ok := entry.m[entry.key]
		if !ok || raw == nil {
			continue
		}
		text, ok := raw.(string)
		if !ok {
			return "", false, fmt.Errorf("config %s must be one of CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL", entry.label)
		}
		normalized := strings.ToUpper(strings.TrimSpace(text))
		switch normalized {
		case securityfindingv1.SeverityLabelCritical,
			securityfindingv1.SeverityLabelHigh,
			securityfindingv1.SeverityLabelMedium,
			securityfindingv1.SeverityLabelLow,
			securityfindingv1.SeverityLabelInformational:
			return normalized, true, nil
		default:
			return "", false, fmt.Errorf("config %s must be one of CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL", entry.label)
		}
	}
	return "", false, nil
}

// resolveSecurityHubProducts returns the first configured products list,
// trimmed and deduplicated in first-seen order. Every name must exactly match
// one of securityHubKnownProducts; an unknown name fails closed with an
// error that names the value and lists the valid products. Empty lists, blank
// or non-string entries, and non-list values are rejected. An explicit null is
// treated as unset: the next lookup key is tried, then the defaults.
func resolveSecurityHubProducts(lookups []findingIntLookup) ([]string, bool, error) {
	for _, entry := range lookups {
		if entry.m == nil {
			continue
		}
		raw, ok := entry.m[entry.key]
		if !ok || raw == nil {
			continue
		}
		var items []string
		switch list := raw.(type) {
		case []any:
			if len(list) == 0 {
				return nil, false, fmt.Errorf("config %s must be a non-empty list of product names", entry.label)
			}
			items = make([]string, 0, len(list))
			for _, elem := range list {
				text, ok := elem.(string)
				if !ok || strings.TrimSpace(text) == "" {
					return nil, false, fmt.Errorf("config %s entries must be non-empty strings", entry.label)
				}
				items = append(items, strings.TrimSpace(text))
			}
		case []string:
			if len(list) == 0 {
				return nil, false, fmt.Errorf("config %s must be a non-empty list of product names", entry.label)
			}
			items = make([]string, 0, len(list))
			for _, elem := range list {
				if strings.TrimSpace(elem) == "" {
					return nil, false, fmt.Errorf("config %s entries must be non-empty strings", entry.label)
				}
				items = append(items, strings.TrimSpace(elem))
			}
		default:
			return nil, false, fmt.Errorf("config %s must be a non-empty list of product names", entry.label)
		}
		for _, name := range items {
			if !securityHubProductKnown(name) {
				return nil, false, fmt.Errorf("config %s has unknown product %q; valid products are %s",
					entry.label, name, strings.Join(securityHubKnownProducts, ", "))
			}
		}
		return compactNonEmptyStrings(items...), true, nil
	}
	return nil, false, nil
}

func securityHubProductKnown(name string) bool {
	for _, known := range securityHubKnownProducts {
		if name == known {
			return true
		}
	}
	return false
}
