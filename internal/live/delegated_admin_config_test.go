// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"reflect"
	"testing"
)

const (
	daMemberA = "111111111111"
	daMemberB = "222222222222"
	daMemberC = "333333333333"
)

func TestParseConfigDelegatedAdminDefaultsOff(t *testing.T) {
	t.Parallel()

	parsed, err := ParseConfig(hostConfig())
	if err != nil {
		t.Fatalf("ParseConfig error = %v", err)
	}
	da := parsed.DelegatedAdminFindings
	if da.Enabled {
		t.Fatal("delegated admin must default off")
	}
	if da.MaxMemberAccounts != 25 {
		t.Fatalf("MaxMemberAccounts = %d, want default 25", da.MaxMemberAccounts)
	}
	if len(da.MemberAccountIDs) != 0 || da.MemberFindingsDisabled {
		t.Fatalf("defaults = %+v, want empty allowlist and member findings unset", da)
	}
	if parsed.GuardDutyFindings.DelegatedAdmin.Enabled || parsed.SecurityHubFindings.DelegatedAdmin.Enabled || parsed.Inspector2Findings.DelegatedAdmin.Enabled {
		t.Fatal("service findings configs must mirror the default-off delegated admin config")
	}
}

func TestParseConfigDelegatedAdminFlatSnakeAndCamel(t *testing.T) {
	t.Parallel()

	snake := hostConfig()
	snake["delegated_admin_enabled"] = true
	snake["delegated_admin_member_account_ids"] = []any{daMemberB, daMemberA, daMemberA}
	snake["delegated_admin_max_member_accounts"] = 3.0
	snake["delegated_admin_max_findings_per_member_account"] = 7.0
	parsed, err := ParseConfig(snake)
	if err != nil {
		t.Fatalf("ParseConfig(snake) error = %v", err)
	}
	da := parsed.DelegatedAdminFindings
	if !da.Enabled || da.MaxMemberAccounts != 3 || da.MaxFindingsPerMemberAccount != 7 || da.MemberFindingsDisabled {
		t.Fatalf("snake = %+v, want enabled with caps 3 and 7", da)
	}
	if want := []string{daMemberA, daMemberB}; !reflect.DeepEqual(da.MemberAccountIDs, want) {
		t.Fatalf("MemberAccountIDs = %v, want deduplicated sorted %v", da.MemberAccountIDs, want)
	}
	if !parsed.GuardDutyFindings.DelegatedAdmin.Enabled || !parsed.SecurityHubFindings.DelegatedAdmin.Enabled || !parsed.Inspector2Findings.DelegatedAdmin.Enabled {
		t.Fatal("service findings configs must mirror the shared delegated admin config")
	}

	camel := hostConfig()
	camel["delegatedAdminEnabled"] = true
	camel["delegatedAdminMemberAccountIds"] = []any{daMemberA}
	camel["delegatedAdminMaxMemberAccounts"] = 2.0
	camel["delegatedAdminMaxFindingsPerMemberAccount"] = 0.0
	parsedCamel, err := ParseConfig(camel)
	if err != nil {
		t.Fatalf("ParseConfig(camel) error = %v", err)
	}
	daCamel := parsedCamel.DelegatedAdminFindings
	if !daCamel.Enabled || daCamel.MaxMemberAccounts != 2 || !daCamel.MemberFindingsDisabled || daCamel.MaxFindingsPerMemberAccount != 0 {
		t.Fatalf("camel = %+v, want enabled, max members 2, explicit zero member cap", daCamel)
	}
}

func TestParseConfigDelegatedAdminRejectsMalformed(t *testing.T) {
	t.Parallel()

	cases := map[string]func(map[string]any){
		"alias conflict": func(c map[string]any) {
			c["delegated_admin_enabled"] = true
			c["delegatedAdminEnabled"] = true
		},
		"explicit null": func(c map[string]any) {
			c["delegated_admin_enabled"] = nil
		},
		"unknown delegated key": func(c map[string]any) {
			c["delegated_admin_bogus"] = true
		},
		"invalid account id": func(c map[string]any) {
			c["delegated_admin_enabled"] = true
			c["delegated_admin_member_account_ids"] = []any{"12345"}
		},
		"non-string account id": func(c map[string]any) {
			c["delegated_admin_member_account_ids"] = []any{1.0}
		},
		"member ids not a list": func(c map[string]any) {
			c["delegated_admin_member_account_ids"] = daMemberA
		},
		"zero max member accounts": func(c map[string]any) {
			c["delegated_admin_max_member_accounts"] = 0.0
		},
		"max member accounts over hard bound": func(c map[string]any) {
			c["delegated_admin_max_member_accounts"] = 251.0
		},
		"negative per-member cap": func(c map[string]any) {
			c["delegated_admin_max_findings_per_member_account"] = -1.0
		},
		"fractional max member accounts": func(c map[string]any) {
			c["delegated_admin_max_member_accounts"] = 1.5
		},
		"string enabled": func(c map[string]any) {
			c["delegated_admin_enabled"] = "true"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := hostConfig()
			mutate(cfg)
			if _, err := ParseConfig(cfg); err == nil {
				t.Fatalf("ParseConfig(%s) succeeded, want fail-closed error", name)
			}
		})
	}
}
