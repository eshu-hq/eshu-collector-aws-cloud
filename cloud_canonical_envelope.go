// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	cloudv1 "github.com/eshu-hq/eshu-sdk/factschema/cloud/v1"
)

// NewCloudResourceFact builds the canonical cloud.resource fact emitted
// alongside aws_resource for one AWS resource observation.
func NewCloudResourceFact(observation ResourceObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	arn := strings.TrimSpace(observation.ARN)
	resourceID := strings.TrimSpace(observation.ResourceID)
	if arn == "" && resourceID == "" {
		return sdk.Fact{}, fmt.Errorf("cloud resource observation requires arn or resource_id")
	}
	if resourceID == "" {
		resourceID = arn
	}
	resourceType := strings.TrimSpace(observation.ResourceType)
	if resourceType == "" {
		return sdk.Fact{}, fmt.Errorf("cloud resource observation requires resource_type")
	}
	uri := strings.TrimSpace(observation.SourceURI)
	if uri == "" {
		return sdk.Fact{}, fmt.Errorf("cloud resource observation requires source_uri")
	}
	if err := checkSourceURI(uri); err != nil {
		return sdk.Fact{}, err
	}

	boundary := observation.Boundary
	stableKey, err := canonicalCloudStableKey(CloudKindResource, map[string]any{
		"provider":      SourceSystem,
		"account_id":    boundary.AccountID,
		"region":        boundary.Region,
		"resource_id":   resourceID,
		"resource_type": resourceType,
	})
	if err != nil {
		return sdk.Fact{}, err
	}
	attributes, err := snapshotResourceAttributes(observation.Attributes)
	if err != nil {
		return sdk.Fact{}, err
	}
	var remainder map[string]any
	if len(attributes) > 0 {
		remainder = map[string]any{"attributes": attributes}
	}
	normalizedID := arn
	if normalizedID == "" {
		normalizedID = resourceID
	}
	payload, err := factschema.EncodeCloudResource(cloudv1.Resource{
		Provider:             SourceSystem,
		AccountID:            boundary.AccountID,
		ResourceID:           resourceID,
		ResourceType:         resourceType,
		Region:               cloudOptionalStringPtr(boundary.Region),
		NormalizedResourceID: cloudOptionalStringPtr(normalizedID),
		ARN:                  cloudOptionalStringPtr(arn),
		Name:                 cloudOptionalStringPtr(observation.Name),
		State:                cloudOptionalStringPtr(observation.State),
		ServiceKind:          cloudOptionalStringPtr(boundary.ServiceKind),
		Tags:                 cloneResourceTags(observation.Tags),
		CorrelationAnchors:   normalizedResourceAnchors(observation.CorrelationAnchors, arn, resourceID),
		CollectorInstanceID:  cloudOptionalStringPtr(boundary.CollectorInstanceID),
		Attributes:           remainder,
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode cloud.resource payload: %w", err)
	}
	if err := validateCloudShareSafePayload(CloudKindResource, payload); err != nil {
		return sdk.Fact{}, err
	}
	observedAt := boundary.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = resourceID
	}
	return sdk.Fact{
		Kind:             CloudKindResource,
		SchemaVersion:    "1.0.0",
		StableKey:        stableKey,
		SourceConfidence: sdk.SourceConfidenceReported,
		ObservedAt:       observedAt,
		SourceRef: sdk.SourceRef{
			SourceSystem: SourceSystem,
			ScopeID:      boundary.ScopeID,
			GenerationID: boundary.GenerationID,
			FactKey:      stableKey,
			URI:          uri,
			RecordID:     recordID,
		},
		Payload: payload,
	}, nil
}

// NewCloudRelationshipFact builds the canonical cloud.relationship fact
// emitted alongside aws_relationship for one AWS relationship observation.
func NewCloudRelationshipFact(observation RelationshipObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	kind := strings.TrimSpace(observation.RelationshipType)
	sourceID := strings.TrimSpace(observation.SourceResourceID)
	targetID := strings.TrimSpace(observation.TargetResourceID)
	sourceARN := strings.TrimSpace(observation.SourceARN)
	targetARN := strings.TrimSpace(observation.TargetARN)
	if sourceID == "" {
		sourceID = sourceARN
	}
	if targetID == "" {
		targetID = targetARN
	}
	if kind == "" || sourceID == "" || targetID == "" {
		return sdk.Fact{}, fmt.Errorf("cloud relationship requires type and source/target identity")
	}
	uri := strings.TrimSpace(observation.SourceURI)
	if uri == "" {
		return sdk.Fact{}, fmt.Errorf("cloud relationship requires source_uri")
	}
	if err := checkSourceURI(uri); err != nil {
		return sdk.Fact{}, err
	}
	attrs, err := snapshotResourceAttributes(observation.Attributes)
	if err != nil {
		return sdk.Fact{}, err
	}
	var remainder map[string]any
	if len(attrs) > 0 {
		remainder = map[string]any{"attributes": attrs}
	}
	stableKey, err := canonicalCloudStableKey(CloudKindRelationship, map[string]any{
		"provider":           SourceSystem,
		"account_id":         observation.Boundary.AccountID,
		"region":             observation.Boundary.Region,
		"relationship_type":  kind,
		"source_resource_id": sourceID,
		"target_resource_id": targetID,
	})
	if err != nil {
		return sdk.Fact{}, err
	}
	payload, err := factschema.EncodeCloudRelationship(cloudv1.Relationship{
		Provider:                   SourceSystem,
		RelationshipType:           kind,
		SourceResourceID:           sourceID,
		TargetResourceID:           targetID,
		AccountID:                  cloudOptionalStringPtr(observation.Boundary.AccountID),
		Region:                     cloudOptionalStringPtr(observation.Boundary.Region),
		ServiceKind:                cloudOptionalStringPtr(observation.Boundary.ServiceKind),
		SourceNormalizedResourceID: cloudOptionalStringPtr(sourceARN),
		TargetNormalizedResourceID: cloudOptionalStringPtr(targetARN),
		TargetResourceType:         cloudOptionalStringPtr(observation.TargetType),
		CollectorInstanceID:        cloudOptionalStringPtr(observation.Boundary.CollectorInstanceID),
		Attributes:                 remainder,
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode cloud.relationship payload: %w", err)
	}
	if err := validateCloudShareSafePayload(CloudKindRelationship, payload); err != nil {
		return sdk.Fact{}, err
	}
	observedAt := observation.Boundary.ObservedAt.UTC()
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = sourceID + "->" + targetID
	}
	return sdk.Fact{
		Kind:             CloudKindRelationship,
		SchemaVersion:    "1.0.0",
		StableKey:        stableKey,
		SourceConfidence: sdk.SourceConfidenceReported,
		ObservedAt:       observedAt,
		SourceRef: sdk.SourceRef{
			SourceSystem: SourceSystem,
			ScopeID:      observation.Boundary.ScopeID,
			GenerationID: observation.Boundary.GenerationID,
			FactKey:      stableKey,
			URI:          uri,
			RecordID:     recordID,
		},
		Payload: payload,
	}, nil
}

// NewCloudDNSRecordFact builds the canonical cloud.dns_record fact emitted
// alongside aws_dns_record for one Route 53 DNS record observation.
func NewCloudDNSRecordFact(observation DNSRecordObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	hostedZoneID := strings.TrimSpace(observation.HostedZoneID)
	recordName := strings.TrimSpace(observation.RecordName)
	recordType := strings.ToUpper(strings.TrimSpace(observation.RecordType))
	if hostedZoneID == "" {
		return sdk.Fact{}, fmt.Errorf("cloud dns record observation requires hosted_zone_id")
	}
	if recordName == "" {
		return sdk.Fact{}, fmt.Errorf("cloud dns record observation requires record_name")
	}
	if recordType == "" {
		return sdk.Fact{}, fmt.Errorf("cloud dns record observation requires record_type")
	}
	normalizedRecordName := normalizeDNSName(recordName)
	setIdentifier := strings.TrimSpace(observation.SetIdentifier)
	stableKey, err := canonicalCloudStableKey(CloudKindDNSRecord, map[string]any{
		"provider":               SourceSystem,
		"account_id":             observation.Boundary.AccountID,
		"region":                 observation.Boundary.Region,
		"zone_id":                hostedZoneID,
		"normalized_record_name": normalizedRecordName,
		"record_type":            recordType,
		"set_identifier":         setIdentifier,
	})
	if err != nil {
		return sdk.Fact{}, err
	}
	aliasMap, err := cloudStructToMap(dnsAliasTargetPayload(observation.AliasTarget))
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode cloud.dns_record alias_target: %w", err)
	}
	routingMap, err := cloudStructToMap(dnsRoutingPolicyPayload(observation.RoutingPolicy))
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode cloud.dns_record routing_policy: %w", err)
	}
	targets := cloneDNSStrings(observation.Values)
	var targetCount *int64
	if len(targets) > 0 {
		count := int64(len(targets))
		targetCount = &count
	}
	payload, err := factschema.EncodeCloudDNSRecord(cloudv1.DNSRecord{
		Provider:             SourceSystem,
		ZoneID:               hostedZoneID,
		RecordType:           recordType,
		AccountID:            cloudOptionalStringPtr(observation.Boundary.AccountID),
		Region:               cloudOptionalStringPtr(observation.Boundary.Region),
		ZoneName:             cloudOptionalStringPtr(observation.HostedZoneName),
		ZonePrivate:          specialtyBoolPtr(observation.HostedZonePrivate),
		RecordName:           specialtyStringPtr(recordName),
		NormalizedRecordName: specialtyStringPtr(normalizedRecordName),
		Targets:              targets,
		TargetCount:          targetCount,
		TTLSeconds:           observation.TTL,
		SetIdentifier:        cloudOptionalStringPtr(setIdentifier),
		HasAliasTarget:       specialtyBoolPtr(observation.AliasTarget != nil),
		AliasTarget:          aliasMap,
		RoutingPolicy:        routingMap,
		CorrelationAnchors:   dnsRecordAnchors(recordName, observation.Values, observation.AliasTarget),
		CollectorInstanceID:  cloudOptionalStringPtr(observation.Boundary.CollectorInstanceID),
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode cloud.dns_record payload: %w", err)
	}
	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = dnsRecordSourceID(hostedZoneID, recordName, recordType, setIdentifier)
	}
	return specialtyFact(CloudKindDNSRecord, stableKey, observation.Boundary, observation.SourceURI, recordID, payload)
}

// NewCloudWarningFact builds the canonical cloud.warning fact emitted
// alongside aws_warning for one non-fatal AWS collection warning. When the
// observation carries no explicit outcome attribute, Outcome defaults to
// "partial".
func NewCloudWarningFact(w WarningObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(w.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	operation, ok := w.Attributes["operation"].(string)
	if !ok {
		operation = ""
	}
	resource, rok := w.Attributes["resource"].(string)
	if !rok {
		resource = ""
	}
	effect, eok := w.Attributes["effect"].(string)
	if !eok {
		effect = ""
	}
	if strings.TrimSpace(w.WarningKind) == "" || operation == "" || resource == "" || effect == "" {
		return sdk.Fact{}, fmt.Errorf("cloud warning requires kind, operation, resource and effect")
	}
	if err := checkSourceURI(w.SourceURI); err != nil {
		return sdk.Fact{}, err
	}
	stableKey, err := canonicalCloudStableKey(CloudKindWarning, map[string]any{
		"provider":     SourceSystem,
		"account_id":   w.Boundary.AccountID,
		"region":       w.Boundary.Region,
		"service_kind": w.Boundary.ServiceKind,
		"generation":   w.Boundary.GenerationID,
		"warning_kind": w.WarningKind,
		"operation":    operation,
		"resource":     resource,
		"effect":       effect,
	})
	if err != nil {
		return sdk.Fact{}, err
	}
	payload, err := encodeCloudWarningPayload(w, operation)
	if err != nil {
		return sdk.Fact{}, err
	}
	if err := validateCloudShareSafePayload(CloudKindWarning, payload); err != nil {
		return sdk.Fact{}, err
	}
	recordID := strings.TrimSpace(w.SourceRecordID)
	if recordID == "" {
		recordID = operation + ":" + resource
	}
	return sdk.Fact{
		Kind:             CloudKindWarning,
		SchemaVersion:    "1.0.0",
		StableKey:        stableKey,
		SourceConfidence: sdk.SourceConfidenceReported,
		ObservedAt:       w.Boundary.ObservedAt,
		SourceRef: sdk.SourceRef{
			SourceSystem: SourceSystem,
			ScopeID:      w.Boundary.ScopeID,
			GenerationID: w.Boundary.GenerationID,
			FactKey:      stableKey,
			URI:          w.SourceURI,
			RecordID:     recordID,
		},
		Payload: payload,
	}, nil
}

func encodeCloudWarningPayload(w WarningObservation, operation string) (map[string]any, error) {
	attrs, err := snapshotResourceAttributes(w.Attributes)
	if err != nil {
		return nil, err
	}
	payload, err := factschema.EncodeCloudWarning(cloudv1.Warning{
		Provider:            SourceSystem,
		WarningKind:         w.WarningKind,
		Outcome:             cloudWarningOutcome(w.Attributes),
		AccountID:           cloudOptionalStringPtr(w.Boundary.AccountID),
		Region:              cloudOptionalStringPtr(w.Boundary.Region),
		ServiceKind:         cloudOptionalStringPtr(w.Boundary.ServiceKind),
		ErrorClass:          cloudOptionalStringPtr(w.ErrorClass),
		Endpoint:            cloudOptionalStringPtr(operation),
		Message:             cloudOptionalStringPtr(w.Message),
		CollectorInstanceID: cloudOptionalStringPtr(w.Boundary.CollectorInstanceID),
		Attributes:          attrs,
	})
	if err != nil {
		return nil, fmt.Errorf("encode cloud.warning payload: %w", err)
	}
	return payload, nil
}

func cloudWarningPayloadBytes(w WarningObservation) (int, error) {
	operation, ok := w.Attributes["operation"].(string)
	if !ok {
		operation = ""
	}
	payload, err := encodeCloudWarningPayload(w, operation)
	if err != nil {
		return 0, err
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return 0, fmt.Errorf("encode cloud.warning payload: %w", err)
	}
	return len(encoded), nil
}

func cloudWarningOutcome(attrs map[string]any) string {
	if raw, ok := attrs["outcome"].(string); ok {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			return trimmed
		}
	}
	return "partial"
}

func canonicalCloudStableKey(factType string, identity map[string]any) (string, error) {
	record := map[string]any{"fact_type": factType, "identity": identity}
	encoded, err := json.Marshal(record)
	if err != nil {
		return "", fmt.Errorf("encode %s identity: %w", factType, err)
	}
	sum := sha256.Sum256(encoded)
	return factType + ":" + hex.EncodeToString(sum[:]), nil
}

func cloudOptionalStringPtr(value string) *string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func cloudStructToMap(value any) (map[string]any, error) {
	if value == nil {
		return nil, nil
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(bytes.TrimSpace(encoded), []byte("null")) {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func validateCloudShareSafePayload(kind string, payload map[string]any) error {
	encodedPayload, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode %s payload: %w", kind, err)
	}
	var sharedPayload any
	if err := json.Unmarshal(encodedPayload, &sharedPayload); err != nil {
		return fmt.Errorf("decode %s validation payload: %w", kind, err)
	}
	if err := sdk.ValidateShareSafeKeys(sharedPayload); err != nil {
		return fmt.Errorf("%s payload contains unredacted sensitive key: %w", kind, err)
	}
	return nil
}
