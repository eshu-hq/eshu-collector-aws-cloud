// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// ssmHostInventoryBlock returns a complete, valid ssm_host_inventory
// activation block for us-east-1.
func ssmHostInventoryBlock() map[string]any {
	return map[string]any{
		"targets": map[string]any{
			"us-east-1": []any{"i-0123456789abcdef1", "i-0123456789abcdef0", "i-0123456789abcdef0"},
		},
		"max_hosts_per_poll":                   25.0,
		"max_pages_per_host_per_type_per_poll": 100.0,
		"max_entries_per_host_per_capture":     5000.0,
		"max_entry_bytes":                      1024.0,
		"max_page_bytes":                       51200.0,
		"capture_interval":                     "30m",
		"max_capture_age":                      "24h",
		"max_cross_type_skew":                  "1h",
		"max_platform_observation_age":         "72h",
		"retention_days":                       30.0,
		"allowed_source_types":                 []any{"AWS:Application"},
	}
}

// ssmHostInventoryHostConfig returns a host activation selecting only the
// ssm_host_inventory service with a complete block.
func ssmHostInventoryHostConfig() map[string]any {
	return map[string]any{
		"target_scopes":      map[string]any{"account_id": "111111111111"},
		"allowed_regions":    []any{"us-east-1"},
		"allowed_services":   []any{"ssm_host_inventory"},
		"ssm_host_inventory": ssmHostInventoryBlock(),
	}
}

func TestParseConfigAdmitsCompleteSSMHostInventoryBlock(t *testing.T) {
	t.Parallel()

	parsed, err := ParseConfig(ssmHostInventoryHostConfig())
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	host := parsed.SSMHostInventory
	if !host.Configured {
		t.Fatal("SSMHostInventory.Configured = false, want true")
	}
	wantTargets := map[string][]string{"us-east-1": {"i-0123456789abcdef0", "i-0123456789abcdef1"}}
	if !reflect.DeepEqual(host.Targets, wantTargets) {
		t.Fatalf("Targets = %#v, want sorted deduplicated %#v", host.Targets, wantTargets)
	}
	want := SSMHostInventoryLimits{
		MaxHostsPerPoll:               25,
		MaxPagesPerHostPerTypePerPoll: 100,
		MaxEntriesPerHostPerCapture:   5000,
		MaxEntryBytes:                 1024,
		MaxPageBytes:                  51200,
		CaptureInterval:               30 * time.Minute,
		MaxCaptureAge:                 24 * time.Hour,
		MaxCrossTypeSkew:              time.Hour,
		MaxPlatformObservationAge:     72 * time.Hour,
		RetentionDays:                 30,
		AllowedSourceTypes:            []string{"AWS:Application"},
	}
	if !reflect.DeepEqual(host.Limits, want) {
		t.Fatalf("Limits = %#v, want %#v", host.Limits, want)
	}
	limits, ok := host.limitsFor("us-east-1")
	if !ok || !reflect.DeepEqual(limits.Targets, wantTargets["us-east-1"]) {
		t.Fatalf("limitsFor(us-east-1) = %#v, %v", limits, ok)
	}
	if err := limits.Validate(); err != nil {
		t.Fatalf("limitsFor(us-east-1).Validate() error = %v", err)
	}
	if _, ok := host.limitsFor("us-west-2"); ok {
		t.Fatal("limitsFor(us-west-2) ok = true, want no targets for an unlisted region")
	}
}

func TestParseConfigLeavesSSMHostInventoryUnconfiguredWithoutBlock(t *testing.T) {
	t.Parallel()

	parsed, err := ParseConfig(hostConfig())
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	if parsed.SSMHostInventory.Configured {
		t.Fatal("SSMHostInventory.Configured = true without a block")
	}
}

// TestParseConfigSSMHostInventoryBlockLocations proves the block resolves
// from the scope object (targets are per account), the top level, and the
// source block.
func TestParseConfigSSMHostInventoryBlockLocations(t *testing.T) {
	t.Parallel()

	scoped := ssmHostInventoryHostConfig()
	delete(scoped, "ssm_host_inventory")
	scoped["target_scopes"] = []any{map[string]any{
		"account_id": "111111111111", "ssm_host_inventory": ssmHostInventoryBlock(),
	}}
	nested := ssmHostInventoryHostConfig()
	delete(nested, "ssm_host_inventory")
	nested["source"] = map[string]any{"ssm_host_inventory": ssmHostInventoryBlock()}
	for name, config := range map[string]map[string]any{"scope": scoped, "source": nested} {
		parsed, err := ParseConfig(config)
		if err != nil {
			t.Fatalf("%s: ParseConfig() error = %v", name, err)
		}
		if !parsed.SSMHostInventory.Configured || len(parsed.SSMHostInventory.Targets["us-east-1"]) != 2 {
			t.Fatalf("%s: SSMHostInventory = %#v, want the configured block", name, parsed.SSMHostInventory)
		}
	}
}

// TestParseConfigSSMHostInventoryFailsClosed proves the accepted #9302
// contract at the activation boundary: an explicit target list and every
// limit are required, there is no default, and ceilings bind.
func TestParseConfigSSMHostInventoryFailsClosed(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		mutate func(config map[string]any, block map[string]any)
		want   string
	}{
		{"service selected without a block", func(c, _ map[string]any) { delete(c, "ssm_host_inventory") }, "requires an ssm_host_inventory block"},
		{"block is not an object", func(c, _ map[string]any) { c["ssm_host_inventory"] = "on" }, "must be an object"},
		{"unknown key", func(_, b map[string]any) { b["discover"] = true }, "unknown key"},
		{"missing targets", func(_, b map[string]any) { delete(b, "targets") }, "targets"},
		{"targets is a flat list", func(_, b map[string]any) { b["targets"] = []any{"i-0123456789abcdef0"} }, "targets"},
		{"empty targets object", func(_, b map[string]any) { b["targets"] = map[string]any{} }, "targets"},
		{"empty region target list", func(_, b map[string]any) { b["targets"] = map[string]any{"us-east-1": []any{}} }, "targets"},
		{"region outside allowed_regions", func(_, b map[string]any) {
			b["targets"] = map[string]any{"us-west-2": []any{"i-0123456789abcdef0"}}
		}, "allowed_regions"},
		{"blank target", func(_, b map[string]any) { b["targets"] = map[string]any{"us-east-1": []any{" "}} }, "EC2 instance ID"},
		{"non-EC2 target", func(_, b map[string]any) {
			b["targets"] = map[string]any{"us-east-1": []any{"mi-0123456789abcdef0"}}
		}, "EC2 instance ID"},
		{"wildcard target", func(_, b map[string]any) { b["targets"] = map[string]any{"us-east-1": []any{"*"}} }, "EC2 instance ID"},
		{"more targets than the host cap", func(_, b map[string]any) { b["max_hosts_per_poll"] = 1.0 }, "max_hosts_per_poll"},
		{"host cap above the discovery filter bound", func(_, b map[string]any) { b["max_hosts_per_poll"] = 101.0 }, "max_hosts_per_poll"},
		{"missing host cap", func(_, b map[string]any) { delete(b, "max_hosts_per_poll") }, "max_hosts_per_poll"},
		{"missing page cap", func(_, b map[string]any) { delete(b, "max_pages_per_host_per_type_per_poll") }, "max_pages_per_host_per_type_per_poll"},
		{"page cap above the ceiling", func(_, b map[string]any) { b["max_pages_per_host_per_type_per_poll"] = 101.0 }, "exceeds ceiling"},
		{"missing entry cap", func(_, b map[string]any) { delete(b, "max_entries_per_host_per_capture") }, "max_entries_per_host_per_capture"},
		{"entry cap above the ceiling", func(_, b map[string]any) { b["max_entries_per_host_per_capture"] = 5001.0 }, "exceeds ceiling"},
		{"missing entry bytes", func(_, b map[string]any) { delete(b, "max_entry_bytes") }, "max_entry_bytes"},
		{"entry bytes above the ceiling", func(_, b map[string]any) { b["max_entry_bytes"] = 1025.0 }, "exceeds ceiling"},
		{"missing page bytes", func(_, b map[string]any) { delete(b, "max_page_bytes") }, "max_page_bytes"},
		{"page bytes above the ceiling", func(_, b map[string]any) { b["max_page_bytes"] = 51201.0 }, "exceeds ceiling"},
		{"missing capture interval", func(_, b map[string]any) { delete(b, "capture_interval") }, "capture_interval"},
		{"numeric capture interval", func(_, b map[string]any) { b["capture_interval"] = 30.0 }, "capture_interval"},
		{"negative capture interval", func(_, b map[string]any) { b["capture_interval"] = "-30m" }, "capture_interval"},
		{"missing capture age", func(_, b map[string]any) { delete(b, "max_capture_age") }, "max_capture_age"},
		{"capture age below the interval", func(_, b map[string]any) { b["max_capture_age"] = "10m" }, "below capture interval"},
		{"missing cross-type skew", func(_, b map[string]any) { delete(b, "max_cross_type_skew") }, "max_cross_type_skew"},
		{"skew above the capture age", func(_, b map[string]any) { b["max_cross_type_skew"] = "48h" }, "exceeds max capture age"},
		{"missing platform observation age", func(_, b map[string]any) { delete(b, "max_platform_observation_age") }, "max_platform_observation_age"},
		{"missing retention", func(_, b map[string]any) { delete(b, "retention_days") }, "retention_days"},
		{"missing source allowlist", func(_, b map[string]any) { delete(b, "allowed_source_types") }, "allowed_source_types"},
		{"empty source allowlist", func(_, b map[string]any) { b["allowed_source_types"] = []any{} }, "allowed_source_types"},
		{"foreign source type", func(_, b map[string]any) { b["allowed_source_types"] = []any{"AWS:File"} }, "AWS:Application"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			config := ssmHostInventoryHostConfig()
			block, ok := config["ssm_host_inventory"].(map[string]any)
			if !ok {
				t.Fatal("test activation carries no ssm_host_inventory block")
			}
			tc.mutate(config, block)
			_, err := ParseConfig(config)
			if err == nil {
				t.Fatal("ParseConfig() error = nil, want fail closed")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ParseConfig() error = %q, want it to name %q", err, tc.want)
			}
		})
	}
}

// TestParseConfigValidatesUnselectedSSMHostInventoryBlock proves a malformed
// block fails closed even when the service is not selected: a typo must not
// sit unnoticed until someone enables the service.
func TestParseConfigValidatesUnselectedSSMHostInventoryBlock(t *testing.T) {
	t.Parallel()

	config := hostConfig()
	block := ssmHostInventoryBlock()
	delete(block, "retention_days")
	config["ssm_host_inventory"] = block
	if _, err := ParseConfig(config); err == nil {
		t.Fatal("ParseConfig() error = nil, want a malformed unselected block to fail closed")
	}
	config["ssm_host_inventory"] = ssmHostInventoryBlock()
	parsed, err := ParseConfig(config)
	if err != nil {
		t.Fatalf("ParseConfig() error = %v", err)
	}
	if !parsed.SSMHostInventory.Configured {
		t.Fatal("a valid unselected block must still parse")
	}
}
