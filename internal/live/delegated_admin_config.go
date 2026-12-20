// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

const (
	defaultDelegatedMaxMemberAccounts = 25
	maxDelegatedMaxMemberAccounts     = 250
)

// DelegatedAdminFindingsConfig is the shared, default-off opt-in that lets
// a delegated-administrator claim account emit member-account
// cloud_security_finding rows through the GuardDuty, Security Hub, and
// Inspector v2 finding loaders. MemberAccountIDs empty with Enabled set
// admits any AWS-returned member account up to MaxMemberAccounts; a
// non-empty list restricts admitted members to that allowlist.
// MaxFindingsPerMemberAccount unset selects each service's own finding
// cap for every member account; an explicit 0 (MemberFindingsDisabled)
// admits no member findings and never means unlimited.
type DelegatedAdminFindingsConfig struct {
	Enabled                     bool
	MemberAccountIDs            []string
	MaxMemberAccounts           int
	MaxFindingsPerMemberAccount int
	MemberFindingsDisabled      bool
}

func defaultDelegatedAdminFindingsConfig() DelegatedAdminFindingsConfig {
	return DelegatedAdminFindingsConfig{MaxMemberAccounts: defaultDelegatedMaxMemberAccounts}
}

// effectiveMaxMembers resolves the distinct-member bound for configs built
// outside ParseConfig, where a zero value must still mean the default.
func (c DelegatedAdminFindingsConfig) effectiveMaxMembers() int {
	if c.MaxMemberAccounts <= 0 {
		return defaultDelegatedMaxMemberAccounts
	}
	if c.MaxMemberAccounts > maxDelegatedMaxMemberAccounts {
		return maxDelegatedMaxMemberAccounts
	}
	return c.MaxMemberAccounts
}

// memberCap resolves one member account's finding cap for a service whose
// claim-account cap is serviceMax (serviceDefault when unset).
func (c DelegatedAdminFindingsConfig) memberCap(serviceMax, serviceDefault int) int {
	if c.MemberFindingsDisabled {
		return 0
	}
	if c.MaxFindingsPerMemberAccount > 0 {
		return c.MaxFindingsPerMemberAccount
	}
	if serviceMax > 0 {
		return serviceMax
	}
	return serviceDefault
}

// allowlist returns the admitted member set, or nil when any
// AWS-returned account may be admitted up to the member bound.
// Entries that are not canonical 12-digit account IDs are ignored, so
// a manually built config cannot admit a malformed account; a list
// with no valid entry admits no member (empty, non-nil set).
func (c DelegatedAdminFindingsConfig) allowlist() map[string]struct{} {
	if len(c.MemberAccountIDs) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(c.MemberAccountIDs))
	for _, id := range c.MemberAccountIDs {
		trimmed := strings.TrimSpace(id)
		if !accountPattern.MatchString(trimmed) {
			continue
		}
		set[trimmed] = struct{}{}
	}
	return set
}

// serverAccounts returns the account IDs a loader asks AWS for server
// side. filtered is false when the loader must omit its account filter
// and enforce admission client side (enabled with an empty allowlist).
func (c DelegatedAdminFindingsConfig) serverAccounts(claimAccount string) ([]string, bool) {
	claim := strings.TrimSpace(claimAccount)
	if !c.Enabled {
		if claim == "" {
			return nil, false
		}
		return []string{claim}, true
	}
	if len(c.MemberAccountIDs) == 0 {
		return nil, false
	}
	accounts := make([]string, 0, len(c.MemberAccountIDs)+1)
	if claim != "" {
		accounts = append(accounts, claim)
	}
	for _, id := range c.MemberAccountIDs {
		if id != claim {
			accounts = append(accounts, id)
		}
	}
	return accounts, true
}

// applyDelegatedAdmin mirrors the shared config into every findings
// config so loaders threaded only their service config see the same
// opt-in ParseConfig resolved once.
func applyDelegatedAdmin(gd *GuardDutyFindingsConfig, sh *SecurityHubFindingsConfig, insp *Inspector2FindingsConfig, da DelegatedAdminFindingsConfig) {
	gd.DelegatedAdmin = da
	sh.DelegatedAdmin = da
	insp.DelegatedAdmin = da
}

var delegatedShortKeys = map[string]struct{}{
	"enabled": {}, "member_account_ids": {}, "memberAccountIds": {},
	"max_member_accounts": {}, "maxMemberAccounts": {},
	"max_findings_per_member_account": {}, "maxFindingsPerMemberAccount": {},
}

var delegatedFlatKeys = map[string]struct{}{
	"delegated_admin_enabled": {}, "delegatedAdminEnabled": {},
	"delegated_admin_member_account_ids": {}, "delegatedAdminMemberAccountIds": {},
	"delegated_admin_max_member_accounts": {}, "delegatedAdminMaxMemberAccounts": {},
	"delegated_admin_max_findings_per_member_account": {}, "delegatedAdminMaxFindingsPerMemberAccount": {},
}

func parseDelegatedAdminFindingsConfig(config map[string]any) (DelegatedAdminFindingsConfig, error) {
	parsed := defaultDelegatedAdminFindingsConfig()
	if config == nil {
		return parsed, nil
	}
	keys, err := newFindingKeys(config, "delegated_admin")
	if err != nil {
		return DelegatedAdminFindingsConfig{}, err
	}
	if err := rejectUnknownDelegatedKeys(&keys, config); err != nil {
		return DelegatedAdminFindingsConfig{}, err
	}

	enabled, err := resolveFindingBool(delegatedLookups(&keys, "enabled", "", "delegatedAdminEnabled"))
	if err != nil {
		return DelegatedAdminFindingsConfig{}, keys.first(err)
	}
	if enabled != nil {
		parsed.Enabled = *enabled
	}

	members, membersSet, err := resolveDelegatedMemberAccounts(
		delegatedLookups(&keys, "member_account_ids", "memberAccountIds", "delegatedAdminMemberAccountIds"))
	if err != nil {
		return DelegatedAdminFindingsConfig{}, keys.first(err)
	}
	if membersSet {
		parsed.MemberAccountIDs = members
	}

	maxMembers, maxMembersSet, err := resolveFindingIntBound(
		delegatedLookups(&keys, "max_member_accounts", "maxMemberAccounts", "delegatedAdminMaxMemberAccounts"),
		1, maxDelegatedMaxMemberAccounts,
		fmt.Sprintf("an integer between 1 and %d", maxDelegatedMaxMemberAccounts))
	if err != nil {
		return DelegatedAdminFindingsConfig{}, keys.first(err)
	}
	if maxMembersSet {
		parsed.MaxMemberAccounts = maxMembers
	}

	perMember, perMemberSet, err := resolveFindingIntBound(
		delegatedLookups(&keys, "max_findings_per_member_account", "maxFindingsPerMemberAccount", "delegatedAdminMaxFindingsPerMemberAccount"),
		0, math.MaxInt, "a non-negative integer")
	if err != nil {
		return DelegatedAdminFindingsConfig{}, keys.first(err)
	}
	if perMemberSet {
		parsed.MaxFindingsPerMemberAccount = perMember
		parsed.MemberFindingsDisabled = perMember == 0
	}

	if keys.err != nil {
		return DelegatedAdminFindingsConfig{}, keys.err
	}
	return parsed, nil
}

// delegatedLookups returns the spellings of one delegated-admin key: the
// findingKeys locations (delegated_admin.findings, delegated_admin,
// source flat snake, top flat snake) plus the flat camelCase spelling at
// the top level and under source. Alias and explicit-null rules match
// the finding configs.
func delegatedLookups(keys *findingKeys, snake, camel, flatCamel string) []findingIntLookup {
	present := keys.lookup(snake, camel)
	if keys.err != nil {
		return nil
	}
	for _, extra := range []findingIntLookup{
		{keys.sourceMap, flatCamel, "source." + flatCamel},
		{keys.config, flatCamel, flatCamel},
	} {
		if extra.m == nil {
			continue
		}
		raw, ok := extra.m[extra.key]
		if !ok {
			continue
		}
		if raw == nil {
			keys.fail(fmt.Errorf("config %s must not be null; omit the key or give a value", extra.label))
			return nil
		}
		present = append(present, extra)
	}
	if len(present) > 1 {
		labels := make([]string, 0, len(present))
		for _, entry := range present {
			labels = append(labels, entry.label)
		}
		keys.fail(fmt.Errorf("config %s set the same key; keep exactly one", strings.Join(labels, " and ")))
		return nil
	}
	return present
}

// rejectUnknownDelegatedKeys fails closed on delegated-admin keys this
// config does not know, so a typo cannot silently leave the opt-in off
// (or a bound at its default) while the operator believes otherwise.
func rejectUnknownDelegatedKeys(keys *findingKeys, config map[string]any) error {
	// Only the top-level delegated_admin block is read (newFindingKeys);
	// a delegatedAdmin block anywhere, or a delegated_admin block under
	// source, is never read and must fail closed instead of silently
	// leaving the opt-in off.
	for i, m := range []map[string]any{config, keys.sourceMap} {
		for key := range m {
			if !strings.HasPrefix(key, "delegated_admin") && !strings.HasPrefix(key, "delegatedAdmin") {
				continue
			}
			if i == 0 && key == "delegated_admin" {
				continue
			}
			if _, known := delegatedFlatKeys[key]; !known {
				return fmt.Errorf("config %s is not a delegated-admin key", key)
			}
		}
	}
	for key := range keys.svcMap {
		if key == "findings" {
			continue
		}
		if _, known := delegatedShortKeys[key]; !known {
			return fmt.Errorf("config delegated_admin.%s is not a delegated-admin key", key)
		}
	}
	for key := range keys.findingsMap {
		if _, known := delegatedShortKeys[key]; !known {
			return fmt.Errorf("config delegated_admin.findings.%s is not a delegated-admin key", key)
		}
	}
	return nil
}

// resolveDelegatedMemberAccounts parses the member allowlist:
// 12-digit AWS account IDs, deduplicated and sorted. An explicitly
// empty list means the same as unset (any member up to the bound).
func resolveDelegatedMemberAccounts(lookups []findingIntLookup) ([]string, bool, error) {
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
			items = make([]string, 0, len(list))
			for _, elem := range list {
				text, ok := elem.(string)
				if !ok {
					return nil, false, fmt.Errorf("config %s entries must be 12-digit account ID strings", entry.label)
				}
				items = append(items, strings.TrimSpace(text))
			}
		case []string:
			items = make([]string, 0, len(list))
			for _, elem := range list {
				items = append(items, strings.TrimSpace(elem))
			}
		default:
			return nil, false, fmt.Errorf("config %s must be a list of 12-digit account IDs", entry.label)
		}
		seen := make(map[string]struct{}, len(items))
		accounts := make([]string, 0, len(items))
		for _, id := range items {
			if !accountPattern.MatchString(id) {
				return nil, false, fmt.Errorf("config %s entry %q is not a 12-digit account", entry.label, id)
			}
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			accounts = append(accounts, id)
		}
		sort.Strings(accounts)
		return accounts, true, nil
	}
	return nil, false, nil
}
