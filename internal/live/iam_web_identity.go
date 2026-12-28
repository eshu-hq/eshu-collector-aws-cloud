// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"sort"
	"strings"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// iamWebIdentitySubjectSummary reduces the ":sub" conditions of one trust
// statement to redaction-safe evidence: fingerprints of exact Kubernetes
// service-account subjects and a flag for anything broader.
//
// Fingerprints let the trust-chain reducer prove an exact IRSA match without
// the subject ever being stored. The wildcard flag keeps broad trust visible as
// posture evidence that can never prove an exact chain. The summary fails
// closed: a subject with a glob, a ":sub" test under an operator that cannot
// prove an exact match (negated, case-insensitive, IfExists, ForAllValues), a
// wildcard principal, or an inverted NotPrincipal or NotAction element sets the
// flag instead of minting trust that reads as exact. A non-glob subject that is
// not a service account (for example "sts.amazonaws.com") contributes nothing.
//
// A statement with no exact ":sub" condition carries no fingerprint, so the
// reducer can never match it as exact web-identity trust; it needs no flag.
func iamWebIdentitySubjectSummary(statement map[string]any, assumePrincipals []string) ([]string, bool) {
	_, notPrincipal := statement["NotPrincipal"]
	_, notAction := statement["NotAction"]
	wildcard := notPrincipal || notAction
	for _, principal := range assumePrincipals {
		if strings.TrimSpace(principal) == "*" {
			wildcard = true
		}
	}
	operators, ok := statement["Condition"].(map[string]any)
	if !ok {
		return nil, wildcard
	}
	seen := make(map[string]struct{})
	for operator, operatorValue := range operators {
		keyMap, ok := operatorValue.(map[string]any)
		if !ok {
			continue
		}
		for key, raw := range keyMap {
			if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(key)), ":sub") {
				continue
			}
			if !iamExactSubjectOperator(operator) {
				wildcard = true
				continue
			}
			for _, subject := range iamStringList(raw) {
				fingerprint, subjectWildcard := iamWebIdentitySubjectFingerprint(subject)
				if subjectWildcard {
					wildcard = true
					continue
				}
				if fingerprint != "" {
					seen[fingerprint] = struct{}{}
				}
			}
		}
	}
	if len(seen) == 0 {
		return nil, wildcard
	}
	fingerprints := make([]string, 0, len(seen))
	for fingerprint := range seen {
		fingerprints = append(fingerprints, fingerprint)
	}
	sort.Strings(fingerprints)
	return fingerprints, wildcard
}

// iamExactSubjectOperator reports whether a condition operator can establish
// an exact ":sub" match: a plain or ForAnyValue-qualified StringEquals or
// StringLike. Negated, case-insensitive, IfExists, and ForAllValues operators
// admit subjects the policy author did not name, so they never fingerprint.
func iamExactSubjectOperator(operator string) bool {
	operator = strings.ToLower(strings.TrimSpace(operator))
	operator = strings.TrimPrefix(operator, "foranyvalue:")
	return operator == "stringequals" || operator == "stringlike"
}

// iamWebIdentitySubjectFingerprint returns the fingerprint of one exact
// service-account subject, or reports the subject as wildcard when it carries
// a glob character. Any other subject returns no fingerprint and no flag.
func iamWebIdentitySubjectFingerprint(subject string) (string, bool) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return "", false
	}
	if strings.ContainsAny(subject, "*?[]") {
		return "", true
	}
	if !iamExactKubernetesSubject(subject) {
		return "", false
	}
	return collector.WebIdentitySubjectFingerprint(subject), false
}

// iamExactKubernetesSubject reports whether subject has the exact
// system:serviceaccount:<namespace>:<name> shape.
func iamExactKubernetesSubject(subject string) bool {
	parts := strings.Split(strings.TrimSpace(subject), ":")
	return len(parts) == 4 &&
		parts[0] == "system" &&
		parts[1] == "serviceaccount" &&
		strings.TrimSpace(parts[2]) != "" &&
		strings.TrimSpace(parts[3]) != ""
}
