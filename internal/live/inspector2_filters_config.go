// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"strings"

	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
)

// inspector2AllowedResourceTypes lists the Inspector v2 resource types that
// inspector2.findings.resource_types accepts. Names are the Inspector
// ResourceType enum values and match case-sensitively after trimming.
var inspector2AllowedResourceTypes = []string{
	string(inspectortypes.ResourceTypeAwsEc2Instance),
	string(inspectortypes.ResourceTypeAwsEcrContainerImage),
	string(inspectortypes.ResourceTypeAwsEcrRepository),
	string(inspectortypes.ResourceTypeAwsLambdaFunction),
}

// resolveInspector2ResourceTypes returns the first configured
// resource_types list, trimmed and deduplicated in first-seen order. Unknown
// names, an explicit null, empty or blank lists, blank or non-string entries,
// and non-list values fail closed so a typo never widens emission to every
// resource type. Only an absent key means unset.
func resolveInspector2ResourceTypes(lookups []findingIntLookup) ([]string, error) {
	allowed := strings.Join(inspector2AllowedResourceTypes, ", ")
	for _, entry := range lookups {
		if entry.m == nil {
			continue
		}
		raw, ok := entry.m[entry.key]
		if !ok {
			continue
		}
		if raw == nil {
			return nil, fmt.Errorf("config %s must not be null; omit the key or give a non-empty list of resource types (%s)", entry.label, allowed)
		}
		items, err := stringListEntries(raw)
		if err != nil || len(items) == 0 {
			return nil, fmt.Errorf("config %s must be a non-empty list of resource types (%s)", entry.label, allowed)
		}
		resolved := make([]string, 0, len(items))
		seen := make(map[string]struct{}, len(items))
		for _, item := range items {
			name := strings.TrimSpace(item)
			if !inspector2ResourceTypeAllowed(name) {
				return nil, fmt.Errorf("config %s has unknown resource type %q; valid resource types are %s", entry.label, name, allowed)
			}
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			resolved = append(resolved, name)
		}
		return resolved, nil
	}
	return nil, nil
}

// resolveInspector2ExploitAvailable returns the first configured
// exploit_available boolean. Unlike the shared optional-bool resolver, an
// explicit null or a non-boolean fails closed: only an absent key means
// unset, so a null cannot silently drop the filter.
func resolveInspector2ExploitAvailable(lookups []findingIntLookup) (*bool, error) {
	for _, entry := range lookups {
		if entry.m == nil {
			continue
		}
		raw, ok := entry.m[entry.key]
		if !ok {
			continue
		}
		if raw == nil {
			return nil, fmt.Errorf("config %s must not be null; omit the key or give a boolean", entry.label)
		}
		b, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("config %s must be a boolean", entry.label)
		}
		return &b, nil
	}
	return nil, nil
}

func inspector2ResourceTypeAllowed(name string) bool {
	for _, allowed := range inspector2AllowedResourceTypes {
		if name == allowed {
			return true
		}
	}
	return false
}

// stringListEntries returns raw as a string slice when raw is a JSON-decoded
// []any of strings or a []string. A non-list value, or an entry that is not a
// non-blank string, is an error.
func stringListEntries(raw any) ([]string, error) {
	switch list := raw.(type) {
	case []string:
		for _, elem := range list {
			if strings.TrimSpace(elem) == "" {
				return nil, fmt.Errorf("blank entry")
			}
		}
		return list, nil
	case []any:
		items := make([]string, 0, len(list))
		for _, elem := range list {
			text, ok := elem.(string)
			if !ok || strings.TrimSpace(text) == "" {
				return nil, fmt.Errorf("entry is not a non-blank string")
			}
			items = append(items, text)
		}
		return items, nil
	default:
		return nil, fmt.Errorf("not a list")
	}
}

// inspector2FindingResourceTypeMatches reports whether any resource on f has a
// type in allowed. A finding with no resources, or only blank resource types,
// does not match, so the filter fails closed.
func inspector2FindingResourceTypeMatches(f inspectortypes.Finding, allowed []string) bool {
	for _, resource := range f.Resources {
		resourceType := strings.TrimSpace(string(resource.Type))
		if resourceType == "" {
			continue
		}
		for _, want := range allowed {
			if resourceType == want {
				return true
			}
		}
	}
	return false
}

// inspector2FindingExploitAvailableMatches reports whether f's
// exploitAvailable attribute equals the configured filter. A finding that
// lacks the attribute, or carries an unrecognized value, never matches.
func inspector2FindingExploitAvailableMatches(f inspectortypes.Finding, want bool) bool {
	if want {
		return f.ExploitAvailable == inspectortypes.ExploitAvailableYes
	}
	return f.ExploitAvailable == inspectortypes.ExploitAvailableNo
}
