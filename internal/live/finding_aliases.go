// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"fmt"
	"strings"
)

// findingIntLookup is one spelling of a finding key: the object that may hold
// it, the key name inside that object, and the dotted label errors use.
type findingIntLookup struct {
	m     map[string]any
	key   string
	label string
}

// findingKeys reads one service's finding settings. Each logical key may be
// written under exactly one spelling and may not be null: a second spelling
// would be silently ignored, and a null would silently widen to the default.
// The first violation is kept in err. Parsers must return it, and must pass
// every resolver error through first so a later parse error cannot replace it.
type findingKeys struct {
	service                                string
	config, svcMap, findingsMap, sourceMap map[string]any
	err                                    error
}

// newFindingKeys resolves the objects that can hold service's finding keys. A
// present but null or non-object service, findings, or source block is an error.
func newFindingKeys(config map[string]any, service string) (findingKeys, error) {
	keys := findingKeys{service: service, config: config}
	svcMap, err := findingBlock(config, service, service)
	if err != nil {
		return findingKeys{}, err
	}
	findingsMap, err := findingBlock(svcMap, "findings", service+".findings")
	if err != nil {
		return findingKeys{}, err
	}
	sourceMap, err := findingBlock(config, "source", "source")
	if err != nil {
		return findingKeys{}, err
	}
	keys.svcMap, keys.findingsMap, keys.sourceMap = svcMap, findingsMap, sourceMap
	return keys, nil
}

// findingBlock returns parent[key] as an object, or nil when the key is absent.
func findingBlock(parent map[string]any, key, label string) (map[string]any, error) {
	raw, ok := parent[key]
	if !ok {
		return nil, nil
	}
	if raw == nil {
		return nil, fmt.Errorf("config %s must not be null; omit the key or give an object", label)
	}
	block, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("config %s must be an object", label)
	}
	return block, nil
}

// lookup returns the single configured spelling of a finding key, or nothing
// when the key is absent. camel is empty for a key with no camelCase form. An
// explicit null, or two spellings at once (even with equal values), records an
// error and returns nothing.
func (k *findingKeys) lookup(snake, camel string) []findingIntLookup {
	flat := k.service + "_" + snake
	aliases := []findingIntLookup{
		{k.findingsMap, snake, k.service + ".findings." + snake},
		{k.findingsMap, camel, k.service + ".findings." + camel},
		{k.svcMap, snake, k.service + "." + snake},
		{k.svcMap, camel, k.service + "." + camel},
		{k.sourceMap, flat, "source." + flat},
		{k.config, flat, flat},
	}
	var present []findingIntLookup
	var labels []string
	for _, alias := range aliases {
		if alias.key == "" {
			continue
		}
		raw, ok := alias.m[alias.key]
		if !ok {
			continue
		}
		if raw == nil {
			k.fail(fmt.Errorf("config %s must not be null; omit the key or give a value", alias.label))
			return nil
		}
		present = append(present, alias)
		labels = append(labels, alias.label)
	}
	if len(present) > 1 {
		k.fail(fmt.Errorf("config %s set the same key; keep exactly one", strings.Join(labels, " and ")))
		return nil
	}
	return present
}

// first returns the recorded violation when there is one, and err otherwise.
func (k *findingKeys) first(err error) error {
	if k.err != nil {
		return k.err
	}
	return err
}

func (k *findingKeys) fail(err error) {
	if k.err == nil {
		k.err = err
	}
}
