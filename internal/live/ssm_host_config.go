// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// ssmHostInventoryService is the allowed_services name that turns on SSM
// managed-node host inventory collection. It is a service of its own, not
// part of ssm: Parameter Store deployments never start reading installed
// software, and the two new fact kinds need producer grants only where an
// operator selects this name.
const ssmHostInventoryService = "ssm_host_inventory"

// ssmHostInventoryConfigKey is the activation block that carries the
// explicit targets and limits.
const ssmHostInventoryConfigKey = "ssm_host_inventory"

// ssmHostDiscoveryMaxFilterValues is the AWS bound on one
// InstanceInformationStringFilter value list (API reference: at most 100
// items). Discovery sends every polled target in one InstanceIds filter, so
// the per-poll host cap can never exceed it.
const ssmHostDiscoveryMaxFilterValues = 100

// ssmHostInstanceIDPattern admits EC2 instance identifiers only: the short
// 8-hex and long 17-hex forms. Managed-instance ("mi-") identities are not
// EC2 nodes and are excluded from these fact kinds.
var ssmHostInstanceIDPattern = regexp.MustCompile(`^i-(?:[0-9a-f]{8}|[0-9a-f]{17})$`)

// ssmHostInventoryKnownKeys is the closed key set of the activation block.
// An unknown key fails closed: a misspelled limit must not silently fall
// back to anything.
var ssmHostInventoryKnownKeys = []string{
	"allowed_source_types",
	"capture_interval",
	"max_capture_age",
	"max_cross_type_skew",
	"max_entries_per_host_per_capture",
	"max_entry_bytes",
	"max_hosts_per_poll",
	"max_page_bytes",
	"max_pages_per_host_per_type_per_poll",
	"max_platform_observation_age",
	"retention_days",
	"targets",
}

// SSMHostInventoryConfig is the parsed ssm_host_inventory activation block:
// the explicit per-region target lists and every bounded limit the accepted
// record (eshu-hq/eshu#9302) requires. There is no default for any field and
// no discovery of unlisted hosts.
type SSMHostInventoryConfig struct {
	// Configured reports that the activation carried the block.
	Configured bool
	// Limits carries every bounded field. Its Targets stay empty: the
	// per-region lists live in Targets and limitsFor binds one region.
	Limits SSMHostInventoryLimits
	// Targets maps a region to its sorted, deduplicated EC2 instance IDs.
	// A region with no entry is not polled.
	Targets map[string][]string
}

// limitsFor returns the poll limits bound to one region's explicit targets.
// It reports false when the region has none, which means no AWS call.
func (c SSMHostInventoryConfig) limitsFor(region string) (SSMHostInventoryLimits, bool) {
	targets := c.Targets[region]
	if len(targets) == 0 {
		return SSMHostInventoryLimits{}, false
	}
	limits := c.Limits
	limits.Targets = append([]string(nil), targets...)
	limits.AllowedSourceTypes = append([]string(nil), c.Limits.AllowedSourceTypes...)
	return limits, true
}

// parseSSMHostInventoryConfig resolves and validates the ssm_host_inventory
// block. The block is required when the service is selected and is fully
// validated whenever it is present, so a malformed block fails the claim
// before any AWS call instead of waiting for the service to be turned on.
func parseSSMHostInventoryConfig(config map[string]any, regions, services []string) (SSMHostInventoryConfig, error) {
	raw := ssmHostInventoryBlockFrom(config)
	if raw == nil {
		if slices.Contains(services, ssmHostInventoryService) {
			return SSMHostInventoryConfig{}, fmt.Errorf(
				"config allowed_services entry %q requires an ssm_host_inventory block with explicit targets and limits (no defaults)",
				ssmHostInventoryService)
		}
		return SSMHostInventoryConfig{}, nil
	}
	block, ok := raw.(map[string]any)
	if !ok {
		return SSMHostInventoryConfig{}, fmt.Errorf("config ssm_host_inventory must be an object")
	}
	for key := range block {
		if !slices.Contains(ssmHostInventoryKnownKeys, key) {
			return SSMHostInventoryConfig{}, fmt.Errorf("config ssm_host_inventory carries unknown key %q", key)
		}
	}
	parsed := SSMHostInventoryConfig{Configured: true}
	for _, field := range []struct {
		key    string
		target *int
	}{
		{"max_hosts_per_poll", &parsed.Limits.MaxHostsPerPoll},
		{"max_pages_per_host_per_type_per_poll", &parsed.Limits.MaxPagesPerHostPerTypePerPoll},
		{"max_entries_per_host_per_capture", &parsed.Limits.MaxEntriesPerHostPerCapture},
		{"max_entry_bytes", &parsed.Limits.MaxEntryBytes},
		{"max_page_bytes", &parsed.Limits.MaxPageBytes},
		{"retention_days", &parsed.Limits.RetentionDays},
	} {
		value, err := ssmHostRequiredInt(block, field.key)
		if err != nil {
			return SSMHostInventoryConfig{}, err
		}
		*field.target = value
	}
	if parsed.Limits.MaxHostsPerPoll > ssmHostDiscoveryMaxFilterValues {
		return SSMHostInventoryConfig{}, fmt.Errorf(
			"config ssm_host_inventory.max_hosts_per_poll %d exceeds %d, the DescribeInstanceInformation filter bound",
			parsed.Limits.MaxHostsPerPoll, ssmHostDiscoveryMaxFilterValues)
	}
	for _, field := range []struct {
		key    string
		target *time.Duration
	}{
		{"capture_interval", &parsed.Limits.CaptureInterval},
		{"max_capture_age", &parsed.Limits.MaxCaptureAge},
		{"max_cross_type_skew", &parsed.Limits.MaxCrossTypeSkew},
		{"max_platform_observation_age", &parsed.Limits.MaxPlatformObservationAge},
	} {
		value, err := ssmHostRequiredDuration(block, field.key)
		if err != nil {
			return SSMHostInventoryConfig{}, err
		}
		*field.target = value
	}
	sourceTypes, err := ssmHostAllowedSourceTypes(block)
	if err != nil {
		return SSMHostInventoryConfig{}, err
	}
	parsed.Limits.AllowedSourceTypes = sourceTypes
	targets, err := ssmHostTargets(block, regions, parsed.Limits.MaxHostsPerPoll)
	if err != nil {
		return SSMHostInventoryConfig{}, err
	}
	parsed.Targets = targets
	// Validate owns the ceilings and the freshness coherence rules. Run it
	// per region so the explicit-target requirement binds every poll.
	for _, region := range sortedSSMHostRegions(targets) {
		limits, _ := parsed.limitsFor(region)
		if err := limits.Validate(); err != nil {
			return SSMHostInventoryConfig{}, fmt.Errorf("config ssm_host_inventory: %w", err)
		}
	}
	return parsed, nil
}

// ssmHostInventoryBlockFrom finds the block where a host may put it: the
// single scope object (targets are per account, like assume_role), then the
// top level, then the source block.
func ssmHostInventoryBlockFrom(config map[string]any) any {
	if scope, err := credentialScope(config); err == nil && scope != nil {
		if raw, ok := scope[ssmHostInventoryConfigKey]; ok && raw != nil {
			return raw
		}
	}
	if raw, ok := config[ssmHostInventoryConfigKey]; ok && raw != nil {
		return raw
	}
	if nested, ok := config["source"].(map[string]any); ok {
		if raw, ok := nested[ssmHostInventoryConfigKey]; ok && raw != nil {
			return raw
		}
	}
	return nil
}

func ssmHostRequiredInt(block map[string]any, key string) (int, error) {
	raw, ok := block[key]
	if !ok || raw == nil {
		return 0, fmt.Errorf("config ssm_host_inventory.%s is required (no default)", key)
	}
	number, ok := asJSONFloat(raw)
	if !ok || math.IsNaN(number) || math.IsInf(number, 0) || math.Trunc(number) != number ||
		number < 1 || number > math.MaxInt32 {
		return 0, fmt.Errorf("config ssm_host_inventory.%s must be a positive integer", key)
	}
	return int(number), nil
}

func ssmHostRequiredDuration(block map[string]any, key string) (time.Duration, error) {
	raw, ok := block[key]
	if !ok || raw == nil {
		return 0, fmt.Errorf("config ssm_host_inventory.%s is required (no default)", key)
	}
	text, ok := raw.(string)
	if !ok {
		return 0, fmt.Errorf("config ssm_host_inventory.%s must be a duration string such as \"24h\"", key)
	}
	value, err := time.ParseDuration(strings.TrimSpace(text))
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("config ssm_host_inventory.%s must be a positive duration string such as \"24h\"", key)
	}
	return value, nil
}

// ssmHostAllowedSourceTypes reads the explicit inventory-type allowlist. The
// poll reads AWS:Application only, so that is the only admissible entry;
// the list is still required so the allowlist is never implied.
func ssmHostAllowedSourceTypes(block map[string]any) ([]string, error) {
	entries, err := ssmHostStringList(block["allowed_source_types"], "allowed_source_types")
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry != collector.SSMHostInventoryTypeApplication {
			return nil, fmt.Errorf("config ssm_host_inventory.allowed_source_types entry %q is not supported (only %q)",
				entry, collector.SSMHostInventoryTypeApplication)
		}
	}
	return entries, nil
}

// ssmHostTargets reads the explicit per-region target lists. Every region
// must be an allowed region, every entry an EC2 instance ID, and no list may
// outgrow the per-poll host cap: the claim path keeps no cursor between
// claims, so a tail beyond the cap would be deferred forever.
func ssmHostTargets(block map[string]any, regions []string, maxHosts int) (map[string][]string, error) {
	raw, ok := block["targets"].(map[string]any)
	if !ok || len(raw) == 0 {
		return nil, fmt.Errorf("config ssm_host_inventory.targets must be a non-empty object mapping each region to its explicit EC2 instance IDs (no unlimited default)")
	}
	targets := make(map[string][]string, len(raw))
	for name, list := range raw {
		region := strings.ToLower(strings.TrimSpace(name))
		if !slices.Contains(regions, region) {
			return nil, fmt.Errorf("config ssm_host_inventory.targets region %q is not in allowed_regions", name)
		}
		if _, dup := targets[region]; dup {
			return nil, fmt.Errorf("config ssm_host_inventory.targets lists region %q twice", region)
		}
		entries, err := ssmHostStringList(list, "targets."+region)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if !ssmHostInstanceIDPattern.MatchString(entry) {
				return nil, fmt.Errorf("config ssm_host_inventory.targets.%s entry %q is not an EC2 instance ID", region, entry)
			}
		}
		if len(entries) > maxHosts {
			return nil, fmt.Errorf("config ssm_host_inventory.targets.%s lists %d hosts, above max_hosts_per_poll %d",
				region, len(entries), maxHosts)
		}
		targets[region] = entries
	}
	return targets, nil
}

// ssmHostStringList reads a required non-empty string list, trimming,
// sorting, and deduplicating its entries. Case is preserved: inventory type
// names and instance IDs are case-sensitive.
func ssmHostStringList(raw any, key string) ([]string, error) {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil, fmt.Errorf("config ssm_host_inventory.%s must be a non-empty list of strings", key)
	}
	seen := make(map[string]struct{}, len(list))
	entries := make([]string, 0, len(list))
	for _, item := range list {
		text, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("config ssm_host_inventory.%s entries must be strings", key)
		}
		trimmed := strings.TrimSpace(text)
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		entries = append(entries, trimmed)
	}
	sort.Strings(entries)
	return entries, nil
}

func sortedSSMHostRegions(targets map[string][]string) []string {
	regions := make([]string, 0, len(targets))
	for region := range targets {
		regions = append(regions, region)
	}
	sort.Strings(regions)
	return regions
}
