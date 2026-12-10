// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

const maxTrustedAdvisorMetadataValueRunes = 256

var (
	taAWSAccessKeyPattern = regexp.MustCompile(`(?:^|[^A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?:$|[^A-Za-z0-9])`)
	taEmailValuePattern   = regexp.MustCompile(`[^\s@]+@[^\s@]+\.[^\s@]+`)
)

// trustedAdvisorAllowedMetadataKeys is the explicit allowlist of safe
// structural resource metadata keys permitted inside
// CloudTrustedAdvisorResource.Metadata. Neither sdk.Validator nor
// factschema.DecodeCloudTrustedAdvisorResource screens arbitrary PII keys
// (such as email, phone, or owner_name), so every unlisted key is dropped.
var trustedAdvisorAllowedMetadataKeys = map[string]struct{}{
	"region":              {},
	"aws_service":         {},
	"status":              {},
	"exclusion_status":    {},
	"resource_type":       {},
	"zone_name":           {},
	"record_type":         {},
	"port":                {},
	"cidr":                {},
	"protocol":            {},
	"encryption_status":   {},
	"rotation_enabled":    {},
	"tag_immutability":    {},
	"availability_zone":   {},
	"vpc_id":              {},
	"subnet_id":           {},
	"engine":              {},
	"engine_version":      {},
	"multi_az":            {},
	"publicly_accessible": {},
	"storage_encrypted":   {},
	"versioning_status":   {},
	"public_access_block": {},
	"scan_on_push":        {},
	"lifecycle_policy":    {},
	"launch_type":         {},
	"network_mode":        {},
	"target_type":         {},
	"days_since_rotation": {},
}

// TrustedAdvisorCheckObservation describes one sanitized AWS Trusted Advisor
// check or recommendation summary ready to be encoded as a
// cloud_trusted_advisor_check v1 fact.
type TrustedAdvisorCheckObservation struct {
	Boundary          Boundary
	Provider          string
	CheckID           string
	DedupKey          string
	Name              string
	Status            string
	Source            string
	ErrorCount        int64
	WarningCount      int64
	OKCount           int64
	SuppressedCount   int64
	Region            string
	RecommendationARN string
	AWSService        string
	Category          string
	Pillars           []string
	Description       string
	RecommendedAction string
	LastUpdatedAt     string
	ConsoleURL        string
	SourceURI         string
	SourceRecordID    string
}

// TrustedAdvisorResourceObservation describes one sanitized flagged or
// evaluated resource under a Trusted Advisor check, ready to be encoded as a
// cloud_trusted_advisor_resource v1 fact.
type TrustedAdvisorResourceObservation struct {
	Boundary           Boundary
	Provider           string
	CheckID            string
	ResourceID         string
	DedupKey           string
	Status             string
	Region             string
	RecommendationARN  string
	Source             string
	AWSService         string
	ResourceType       string
	ResourceARN        string
	TargetResourceID   string
	ExclusionStatus    string
	IsExcluded         *bool
	CorrelationAnchors []string
	Metadata           map[string]string
	LastUpdatedAt      string
	SourceURI          string
	SourceRecordID     string
}

// SanitizeTrustedAdvisorMetadata normalizes candidate metadata keys and keeps
// strictly the explicitly allowlisted structural keys whose values are
// non-empty, free of control characters, bounded in length, and free of
// credential markers. All unlisted keys (including PII such as email, phone,
// and owner_name, or raw positional columns) are dropped.
func SanitizeTrustedAdvisorMetadata(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	sanitized := make(map[string]string)
	for _, rawKey := range slices.Sorted(maps.Keys(raw)) {
		key := canonicalTrustedAdvisorMetadataKey(rawKey)
		if _, allowed := trustedAdvisorAllowedMetadataKeys[key]; !allowed {
			continue
		}
		val := sanitizeMetadataScalar(raw[rawKey])
		if val == "" || isUnsafeTrustedAdvisorMetadataValue(key, val) {
			continue
		}
		sanitized[key] = val
	}
	if len(sanitized) == 0 {
		return nil
	}
	return sanitized
}

func canonicalTrustedAdvisorMetadataKey(raw string) string {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	prevUnderscore := false
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if ch == ' ' || ch == '-' || ch == '_' {
			if !prevUnderscore && b.Len() > 0 {
				b.WriteByte('_')
				prevUnderscore = true
			}
			continue
		}
		b.WriteByte(ch)
		prevUnderscore = false
	}
	return strings.TrimSuffix(b.String(), "_")
}

func sanitizeMetadataScalar(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for _, r := range trimmed {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(cleaned) > maxTrustedAdvisorMetadataValueRunes {
		cleaned = string([]rune(cleaned)[:maxTrustedAdvisorMetadataValueRunes])
	}
	return cleaned
}

func isSafeTrustedAdvisorStructuralValue(key, val string) bool {
	lower := strings.ToLower(val)
	switch key {
	case "aws_service":
		return lower == "secretsmanager"
	case "resource_type":
		return lower == "aws_secretsmanager_secret"
	default:
		return false
	}
}

func isUnsafeTrustedAdvisorMetadataValue(key, val string) bool {
	if isSafeTrustedAdvisorStructuralValue(key, val) {
		return false
	}
	lower := strings.ToLower(val)
	return ContainsCredentialText(val) ||
		strings.Contains(lower, "private key") ||
		strings.Contains(lower, "-----begin ") ||
		taAWSAccessKeyPattern.MatchString(val) ||
		taEmailValuePattern.MatchString(val)
}

// NewTrustedAdvisorCheckFact builds a deterministic, schema-validated
// cloud_trusted_advisor_check v1 fact from one sanitized observation.
func NewTrustedAdvisorCheckFact(observation TrustedAdvisorCheckObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	accountID := strings.TrimSpace(observation.Boundary.AccountID)
	provider := strings.TrimSpace(observation.Provider)
	checkID := strings.TrimSpace(observation.CheckID)
	dedupKey := strings.TrimSpace(observation.DedupKey)
	name := strings.TrimSpace(observation.Name)
	status := strings.TrimSpace(observation.Status)
	source := strings.TrimSpace(observation.Source)
	recARN := strings.TrimSpace(observation.RecommendationARN)

	for _, req := range []struct {
		name, value string
	}{
		{"provider", provider},
		{"check_id", checkID},
		{"dedup_key", dedupKey},
		{"name", name},
		{"status", status},
		{"source", source},
	} {
		if req.value == "" {
			return sdk.Fact{}, fmt.Errorf("cloud_trusted_advisor_check observation requires %s", req.name)
		}
	}
	for _, field := range []struct {
		name, value string
	}{
		{"account_id", accountID},
		{"provider", provider},
		{"check_id", checkID},
		{"dedup_key", dedupKey},
		{"status", status},
		{"source", source},
		{"recommendation_arn", recARN},
	} {
		if hasControlChars(field.value) {
			return sdk.Fact{}, fmt.Errorf("cloud_trusted_advisor_check %s contains control characters", field.name)
		}
	}

	stableKey, err := specialtyStableKey(CloudKindTrustedAdvisorCheck, map[string]any{
		"account_id": accountID,
		"check_id":   checkID,
		"dedup_key":  dedupKey,
		"provider":   provider,
	})
	if err != nil {
		return sdk.Fact{}, err
	}

	pillars := specialtyAnchors(observation.Pillars)
	if len(pillars) == 0 {
		pillars = nil
	}

	check := securityfindingv1.CloudTrustedAdvisorCheck{
		Provider:            provider,
		AccountID:           accountID,
		CheckID:             checkID,
		DedupKey:            dedupKey,
		Name:                name,
		Status:              status,
		Source:              source,
		ErrorCount:          observation.ErrorCount,
		WarningCount:        observation.WarningCount,
		OKCount:             observation.OKCount,
		SuppressedCount:     observation.SuppressedCount,
		CollectorInstanceID: specialtyBoundaryValue(observation.Boundary.CollectorInstanceID),
		Region:              nonEmptyStringPtr(observation.Region),
		RecommendationARN:   nonEmptyStringPtr(recARN),
		AWSService:          nonEmptyStringPtr(observation.AWSService),
		Category:            nonEmptyStringPtr(observation.Category),
		Pillars:             pillars,
		Description:         nonEmptyStringPtr(observation.Description),
		RecommendedAction:   nonEmptyStringPtr(observation.RecommendedAction),
		LastUpdatedAt:       nonEmptyStringPtr(observation.LastUpdatedAt),
		ConsoleURL:          nonEmptyStringPtr(observation.ConsoleURL),
	}

	payload, err := factschema.EncodeCloudTrustedAdvisorCheck(check)
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode cloud_trusted_advisor_check payload: %w", err)
	}
	if _, err := factschema.DecodeCloudTrustedAdvisorCheck(factschema.Envelope{
		FactKind:      CloudKindTrustedAdvisorCheck,
		SchemaVersion: "1.0.0",
		Payload:       payload,
	}); err != nil {
		return sdk.Fact{}, fmt.Errorf("validate cloud_trusted_advisor_check payload: %w", err)
	}

	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = dedupKey
	}
	return specialtyFact(CloudKindTrustedAdvisorCheck, stableKey, observation.Boundary, observation.SourceURI, recordID, payload)
}

// NewTrustedAdvisorResourceFact builds a deterministic, schema-validated
// cloud_trusted_advisor_resource v1 fact from one sanitized observation.
// Arbitrary metadata keys are unconditionally filtered through
// SanitizeTrustedAdvisorMetadata so PII and free-form keys are never emitted.
func NewTrustedAdvisorResourceFact(observation TrustedAdvisorResourceObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	accountID := strings.TrimSpace(observation.Boundary.AccountID)
	provider := strings.TrimSpace(observation.Provider)
	checkID := strings.TrimSpace(observation.CheckID)
	resourceID := strings.TrimSpace(observation.ResourceID)
	dedupKey := strings.TrimSpace(observation.DedupKey)
	status := strings.TrimSpace(observation.Status)
	recARN := strings.TrimSpace(observation.RecommendationARN)
	resourceARN := strings.TrimSpace(observation.ResourceARN)

	for _, req := range []struct {
		name, value string
	}{
		{"provider", provider},
		{"check_id", checkID},
		{"resource_id", resourceID},
		{"dedup_key", dedupKey},
		{"status", status},
	} {
		if req.value == "" {
			return sdk.Fact{}, fmt.Errorf("cloud_trusted_advisor_resource observation requires %s", req.name)
		}
	}
	for _, field := range []struct {
		name, value string
	}{
		{"account_id", accountID},
		{"provider", provider},
		{"check_id", checkID},
		{"resource_id", resourceID},
		{"dedup_key", dedupKey},
		{"status", status},
		{"recommendation_arn", recARN},
		{"resource_arn", resourceARN},
	} {
		if hasControlChars(field.value) {
			return sdk.Fact{}, fmt.Errorf("cloud_trusted_advisor_resource %s contains control characters", field.name)
		}
	}

	stableKey, err := specialtyStableKey(CloudKindTrustedAdvisorResource, map[string]any{
		"account_id":  accountID,
		"check_id":    checkID,
		"dedup_key":   dedupKey,
		"provider":    provider,
		"resource_id": resourceID,
	})
	if err != nil {
		return sdk.Fact{}, err
	}

	anchors := specialtyAnchors(observation.CorrelationAnchors)
	if len(anchors) == 0 {
		anchors = nil
	}

	resource := securityfindingv1.CloudTrustedAdvisorResource{
		Provider:            provider,
		AccountID:           accountID,
		CheckID:             checkID,
		ResourceID:          resourceID,
		DedupKey:            dedupKey,
		Status:              status,
		CollectorInstanceID: specialtyBoundaryValue(observation.Boundary.CollectorInstanceID),
		Region:              nonEmptyStringPtr(observation.Region),
		RecommendationARN:   nonEmptyStringPtr(recARN),
		Source:              nonEmptyStringPtr(observation.Source),
		AWSService:          nonEmptyStringPtr(observation.AWSService),
		ResourceType:        nonEmptyStringPtr(observation.ResourceType),
		ResourceARN:         nonEmptyStringPtr(resourceARN),
		TargetResourceID:    nonEmptyStringPtr(observation.TargetResourceID),
		ExclusionStatus:     nonEmptyStringPtr(observation.ExclusionStatus),
		IsExcluded:          cloneBoolPtr(observation.IsExcluded),
		CorrelationAnchors:  anchors,
		Metadata:            SanitizeTrustedAdvisorMetadata(observation.Metadata),
		LastUpdatedAt:       nonEmptyStringPtr(observation.LastUpdatedAt),
	}

	payload, err := factschema.EncodeCloudTrustedAdvisorResource(resource)
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode cloud_trusted_advisor_resource payload: %w", err)
	}
	if _, err := factschema.DecodeCloudTrustedAdvisorResource(factschema.Envelope{
		FactKind:      CloudKindTrustedAdvisorResource,
		SchemaVersion: "1.0.0",
		Payload:       payload,
	}); err != nil {
		return sdk.Fact{}, fmt.Errorf("validate cloud_trusted_advisor_resource payload: %w", err)
	}

	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = dedupKey
	}
	return specialtyFact(CloudKindTrustedAdvisorResource, stableKey, observation.Boundary, observation.SourceURI, recordID, payload)
}
