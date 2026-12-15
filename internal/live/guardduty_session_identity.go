// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"encoding/json"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const (
	// guardDutyMaxPrincipalRunes bounds the principal id, role session name,
	// and user name copied from GuardDuty access key details. An STS session
	// name is at most 64 characters and a role unique id about 21, so 256
	// leaves headroom without letting a malformed value inflate a fact.
	guardDutyMaxPrincipalRunes = 256
	// guardDutyMaxAdditionalInfoBytes bounds the service.additionalInfo
	// value the sample probe will JSON-parse.
	guardDutyMaxAdditionalInfoBytes = 64 * 1024
	// guardDutySampleCriterion is the GuardDuty finding-criteria attribute
	// that marks findings produced by CreateSampleFindings.
	guardDutySampleCriterion = "service.additionalInfo.sample"
)

// applyGuardDutySessionIdentity copies the raw principal id and user name from
// GuardDuty access key details onto the actor and, for assumed-role style
// sessions, derives the role session name. PrincipalARN stays owned by
// iamPrincipalARNFromParts so existing resource correlation is untouched.
func applyGuardDutySessionIdentity(actor *securityfindingv1.ActorSummary, ak *guarddutytypes.AccessKeyDetails) {
	if ak == nil {
		return
	}
	principalID := strings.TrimSpace(aws.ToString(ak.PrincipalId))
	userName := strings.TrimSpace(aws.ToString(ak.UserName))
	actor.PrincipalID = strPtrIfNonEmpty(sanitizeBoundedText(principalID, guardDutyMaxPrincipalRunes))
	actor.UserName = strPtrIfNonEmpty(sanitizeBoundedText(userName, guardDutyMaxPrincipalRunes))
	switch strings.TrimSpace(aws.ToString(ak.UserType)) {
	case "AssumedRole", "FederatedUser", "SAMLUser":
		actor.RoleSessionName = strPtrIfNonEmpty(sanitizeBoundedText(
			guardDutyRoleSessionName(principalID, userName), guardDutyMaxPrincipalRunes))
	}
}

// guardDutyRoleSessionName derives the session name deterministically. It
// prefers the suffix after the first colon of a principal id
// ("AROAEXAMPLE:alice@example.com"), which STS never allows inside a session
// name, and falls back to the role/session segment of an assumed-role path in
// the principal id or user name. Both inputs are already trimmed.
func guardDutyRoleSessionName(principalID, userName string) string {
	if !strings.HasPrefix(principalID, "arn:") {
		if idx := strings.IndexByte(principalID, ':'); idx >= 0 {
			if session := strings.TrimSpace(principalID[idx+1:]); session != "" {
				return session
			}
		}
	}
	if session := sessionFromRolePath(principalID); session != "" {
		return session
	}
	return sessionFromRolePath(userName)
}

// sessionFromRolePath returns the session segment of "assumed-role/<role>/<session>"
// (also as the tail of a full STS ARN) or of a bare "<role>/<session>".
func sessionFromRolePath(raw string) string {
	path := raw
	if idx := strings.Index(path, "assumed-role/"); idx >= 0 {
		path = path[idx+len("assumed-role/"):]
	} else if strings.HasPrefix(path, "arn:") {
		return ""
	}
	parts := strings.SplitN(strings.TrimLeft(path, "/"), "/", 3)
	if len(parts) < 2 {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

// guardDutySampleFlag reports whether GuardDuty marked the finding as a
// CreateSampleFindings sample. GuardDuty carries the marker in the JSON
// object held by service.additionalInfo.value. It returns nil when the
// finding does not report the flag so absent never reads as false.
func guardDutySampleFlag(f guarddutytypes.Finding) *bool {
	if f.Service == nil || f.Service.AdditionalInfo == nil {
		return nil
	}
	raw := strings.TrimSpace(aws.ToString(f.Service.AdditionalInfo.Value))
	if raw == "" || len(raw) > guardDutyMaxAdditionalInfoBytes {
		return nil
	}
	var info map[string]any
	if err := json.Unmarshal([]byte(raw), &info); err != nil {
		return nil
	}
	var flag bool
	switch v := info["sample"].(type) {
	case bool:
		flag = v
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true":
			flag = true
		case "false":
			flag = false
		default:
			return nil
		}
	default:
		return nil
	}
	return &flag
}
