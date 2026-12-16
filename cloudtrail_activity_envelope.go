// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// CloudTrailActivitySummaryObservation describes one bounded, finding-anchored
// summary of redacted CloudTrail LookupEvents tuples for a single GuardDuty
// finding actor and time window.
type CloudTrailActivitySummaryObservation struct {
	Boundary               Boundary
	AnchorFindingUID       string
	AnchorFindingUpdatedAt string
	AnchorKind             string
	AnchorValue            string
	WindowStart            string
	WindowEnd              string
	Events                 []awsv1.CloudTrailActivityEvent
	Truncated              bool
	SourceService          string
	SourceURI              string
	SourceRecordID         string
}

// NewCloudTrailActivitySummaryFact builds a deterministic, schema-validated
// aws_cloudtrail_activity_summary v1 fact from one observation. It encodes
// through factschema and validates against DecodeAWSCloudTrailActivitySummary
// so invalid bounds or non-ARN resource values fail closed before emission.
func NewCloudTrailActivitySummaryFact(observation CloudTrailActivitySummaryObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	accountID := strings.TrimSpace(observation.Boundary.AccountID)
	region := strings.TrimSpace(observation.Boundary.Region)
	findingUID := strings.TrimSpace(observation.AnchorFindingUID)
	updatedAt := strings.TrimSpace(observation.AnchorFindingUpdatedAt)
	anchorKind := strings.TrimSpace(observation.AnchorKind)
	anchorValue := strings.TrimSpace(observation.AnchorValue)
	windowStart := strings.TrimSpace(observation.WindowStart)
	windowEnd := strings.TrimSpace(observation.WindowEnd)
	for _, req := range []struct{ name, value string }{
		{"anchor_finding_uid", findingUID},
		{"anchor_finding_updated_at", updatedAt},
		{"anchor_kind", anchorKind},
		{"anchor_value", anchorValue},
		{"window_start", windowStart},
		{"window_end", windowEnd},
	} {
		if req.value == "" {
			return sdk.Fact{}, fmt.Errorf("aws_cloudtrail_activity_summary observation requires %s", req.name)
		}
		if hasControlChars(req.value) {
			return sdk.Fact{}, fmt.Errorf("aws_cloudtrail_activity_summary %s contains control characters", req.name)
		}
	}
	events := cloneCloudTrailEvents(observation.Events)
	summary := awsv1.CloudTrailActivitySummary{
		AccountID:              accountID,
		Region:                 region,
		AnchorFindingUID:       findingUID,
		AnchorFindingUpdatedAt: updatedAt,
		AnchorKind:             anchorKind,
		AnchorValue:            anchorValue,
		WindowStart:            windowStart,
		WindowEnd:              windowEnd,
		Events:                 events,
		Truncated:              observation.Truncated,
		CollectorInstanceID:    specialtyBoundaryValue(observation.Boundary.CollectorInstanceID),
		SourceService:          nonEmptyStringPtr(observation.SourceService),
	}
	payload, err := factschema.EncodeAWSCloudTrailActivitySummary(summary)
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode aws_cloudtrail_activity_summary payload: %w", err)
	}
	if _, err := factschema.DecodeAWSCloudTrailActivitySummary(factschema.Envelope{
		FactKind:      AWSKindCloudTrailActivitySummary,
		SchemaVersion: "1.0.0",
		Payload:       payload,
	}); err != nil {
		return sdk.Fact{}, fmt.Errorf("validate aws_cloudtrail_activity_summary payload: %w", err)
	}
	stableKey, err := specialtyStableKey(AWSKindCloudTrailActivitySummary, map[string]any{
		"account_id":                accountID,
		"anchor_finding_uid":        findingUID,
		"anchor_finding_updated_at": updatedAt,
		"anchor_kind":               anchorKind,
		"anchor_value":              anchorValue,
		"region":                    region,
	})
	if err != nil {
		return sdk.Fact{}, err
	}
	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = findingUID + "@" + updatedAt
	}
	return specialtyFact(AWSKindCloudTrailActivitySummary, stableKey, observation.Boundary, observation.SourceURI, recordID, payload)
}

func cloneCloudTrailEvents(in []awsv1.CloudTrailActivityEvent) []awsv1.CloudTrailActivityEvent {
	if in == nil {
		return []awsv1.CloudTrailActivityEvent{}
	}
	out := make([]awsv1.CloudTrailActivityEvent, len(in))
	for i, ev := range in {
		ev.SourceIPAddress = cloneTrimmedStringPtr(ev.SourceIPAddress)
		ev.UserAgent = cloneTrimmedStringPtr(ev.UserAgent)
		ev.ErrorCode = cloneTrimmedStringPtr(ev.ErrorCode)
		ev.ReadOnly = cloneBoolPtr(ev.ReadOnly)
		ev.UserIdentityType = cloneTrimmedStringPtr(ev.UserIdentityType)
		ev.UserIdentityARN = cloneTrimmedStringPtr(ev.UserIdentityARN)
		ev.PrincipalID = cloneTrimmedStringPtr(ev.PrincipalID)
		ev.AccessKeyID = cloneTrimmedStringPtr(ev.AccessKeyID)
		if ev.ResourceARNs != nil {
			ev.ResourceARNs = append([]string(nil), ev.ResourceARNs...)
		}
		out[i] = ev
	}
	return out
}
