// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	securityfindingv1 "github.com/eshu-hq/eshu-sdk/factschema/securityfinding/v1"
)

// SecurityFindingObservation describes one sanitized, metadata-only cloud
// security finding ready to be encoded as a cloud_security_finding v1 fact.
type SecurityFindingObservation struct {
	Boundary          Boundary
	Provider          string
	SourceService     string
	ProductName       string
	FindingID         string
	FindingARN        string
	DetectorID        string
	DedupKey          string
	Category          string
	FindingType       string
	Title             string
	SeverityScore     *float64
	SeverityLabel     string
	RecordState       string
	WorkflowStatus    string
	FirstSeenAt       string
	LastSeenAt        string
	EventCount        *int64
	ArchivedCount     *int64
	ActionType        string
	ActionSummary     *securityfindingv1.ActionSummary
	ActorSummary      *securityfindingv1.ActorSummary
	AffectedResources []securityfindingv1.AffectedResource
	ConsoleURL        string
	FixAvailable      *bool
	ExploitAvailable  *bool
	EPSSScore         *float64
	CVEID             string
	PackageName       string
	InstalledVersion  string
	FixedVersion      string
	RemediationAction string
	SourceURI         string
	SourceRecordID    string
	// IsSample reports whether the provider generated the finding as a
	// synthetic sample. Nil means the provider did not report it; callers
	// must never default it to false.
	IsSample *bool
}

// NewSecurityFindingFact builds a deterministic, schema-validated
// cloud_security_finding v1 fact from one sanitized finding observation.
func NewSecurityFindingFact(observation SecurityFindingObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	accountID := strings.TrimSpace(observation.Boundary.AccountID)
	region := strings.TrimSpace(observation.Boundary.Region)
	provider := strings.TrimSpace(observation.Provider)
	sourceService := strings.TrimSpace(observation.SourceService)
	findingID := strings.TrimSpace(observation.FindingID)
	dedupKey := strings.TrimSpace(observation.DedupKey)
	findingType := strings.TrimSpace(observation.FindingType)
	severityLabel := strings.TrimSpace(observation.SeverityLabel)
	recordState := strings.TrimSpace(observation.RecordState)
	findingARN := strings.TrimSpace(observation.FindingARN)
	detectorID := strings.TrimSpace(observation.DetectorID)

	for _, req := range []struct {
		name, value string
	}{
		{"provider", provider},
		{"source_service", sourceService},
		{"finding_id", findingID},
		{"dedup_key", dedupKey},
		{"finding_type", findingType},
		{"severity_label", severityLabel},
		{"record_state", recordState},
	} {
		if req.value == "" {
			return sdk.Fact{}, fmt.Errorf("cloud_security_finding observation requires %s", req.name)
		}
	}
	for _, field := range []struct {
		name, value string
	}{
		{"account_id", accountID},
		{"region", region},
		{"provider", provider},
		{"source_service", sourceService},
		{"finding_id", findingID},
		{"dedup_key", dedupKey},
		{"finding_type", findingType},
		{"finding_arn", findingARN},
		{"detector_id", detectorID},
		{"severity_label", severityLabel},
		{"record_state", recordState},
	} {
		if hasControlChars(field.value) {
			return sdk.Fact{}, fmt.Errorf("cloud_security_finding %s contains control characters", field.name)
		}
	}

	stableKey, err := specialtyStableKey(CloudKindSecurityFinding, map[string]any{
		"account_id":     accountID,
		"dedup_key":      dedupKey,
		"provider":       provider,
		"region":         region,
		"source_service": sourceService,
	})
	if err != nil {
		return sdk.Fact{}, err
	}

	finding := securityfindingv1.CloudSecurityFinding{
		Provider:            provider,
		SourceService:       sourceService,
		AccountID:           accountID,
		Region:              region,
		FindingID:           findingID,
		DedupKey:            dedupKey,
		FindingType:         findingType,
		SeverityLabel:       severityLabel,
		RecordState:         recordState,
		CollectorInstanceID: specialtyBoundaryValue(observation.Boundary.CollectorInstanceID),
		ProductName:         nonEmptyStringPtr(observation.ProductName),
		FindingARN:          nonEmptyStringPtr(findingARN),
		DetectorID:          nonEmptyStringPtr(detectorID),
		Category:            nonEmptyStringPtr(observation.Category),
		Title:               nonEmptyStringPtr(observation.Title),
		SeverityScore:       cloneFloat64Ptr(observation.SeverityScore),
		WorkflowStatus:      nonEmptyStringPtr(observation.WorkflowStatus),
		FirstSeenAt:         nonEmptyStringPtr(observation.FirstSeenAt),
		LastSeenAt:          nonEmptyStringPtr(observation.LastSeenAt),
		EventCount:          cloneInt64Ptr(observation.EventCount),
		ArchivedCount:       cloneInt64Ptr(observation.ArchivedCount),
		ActionType:          nonEmptyStringPtr(observation.ActionType),
		ActionSummary:       cloneActionSummary(observation.ActionSummary),
		ActorSummary:        cloneActorSummary(observation.ActorSummary),
		AffectedResources:   cloneAffectedResources(observation.AffectedResources),
		ConsoleURL:          nonEmptyStringPtr(observation.ConsoleURL),
		FixAvailable:        cloneBoolPtr(observation.FixAvailable),
		ExploitAvailable:    cloneBoolPtr(observation.ExploitAvailable),
		EPSSScore:           cloneFloat64Ptr(observation.EPSSScore),
		CVEID:               nonEmptyStringPtr(observation.CVEID),
		PackageName:         nonEmptyStringPtr(observation.PackageName),
		InstalledVersion:    nonEmptyStringPtr(observation.InstalledVersion),
		FixedVersion:        nonEmptyStringPtr(observation.FixedVersion),
		RemediationAction:   nonEmptyStringPtr(observation.RemediationAction),
		IsSample:            cloneBoolPtr(observation.IsSample),
	}

	payload, err := factschema.EncodeCloudSecurityFinding(finding)
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode cloud_security_finding payload: %w", err)
	}
	if _, err := factschema.DecodeCloudSecurityFinding(factschema.Envelope{
		FactKind:      CloudKindSecurityFinding,
		SchemaVersion: "1.0.0",
		Payload:       payload,
	}); err != nil {
		return sdk.Fact{}, fmt.Errorf("validate cloud_security_finding payload: %w", err)
	}

	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = dedupKey
	}
	return specialtyFact(CloudKindSecurityFinding, stableKey, observation.Boundary, observation.SourceURI, recordID, payload)
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func nonEmptyStringPtr(s string) *string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}

func cloneTrimmedStringPtr(p *string) *string {
	if p == nil {
		return nil
	}
	return nonEmptyStringPtr(*p)
}

func cloneFloat64Ptr(p *float64) *float64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneInt64Ptr(p *int64) *int64 {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneBoolPtr(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneActionSummary(in *securityfindingv1.ActionSummary) *securityfindingv1.ActionSummary {
	if in == nil {
		return nil
	}
	out := securityfindingv1.ActionSummary{
		ServiceName: cloneTrimmedStringPtr(in.ServiceName),
		Operation:   cloneTrimmedStringPtr(in.Operation),
		Direction:   cloneTrimmedStringPtr(in.Direction),
		Protocol:    cloneTrimmedStringPtr(in.Protocol),
		RemotePort:  cloneInt64Ptr(in.RemotePort),
		Domain:      cloneTrimmedStringPtr(in.Domain),
		Blocked:     cloneBoolPtr(in.Blocked),
	}
	if out.ServiceName == nil && out.Operation == nil && out.Direction == nil &&
		out.Protocol == nil && out.RemotePort == nil && out.Domain == nil && out.Blocked == nil {
		return nil
	}
	return &out
}

func cloneActorSummary(in *securityfindingv1.ActorSummary) *securityfindingv1.ActorSummary {
	if in == nil {
		return nil
	}
	out := securityfindingv1.ActorSummary{
		PrincipalARN:    cloneTrimmedStringPtr(in.PrincipalARN),
		PrincipalType:   cloneTrimmedStringPtr(in.PrincipalType),
		PrincipalID:     cloneTrimmedStringPtr(in.PrincipalID),
		RoleSessionName: cloneTrimmedStringPtr(in.RoleSessionName),
		UserName:        cloneTrimmedStringPtr(in.UserName),
		AccessKeyID:     cloneTrimmedStringPtr(in.AccessKeyID),
		RemoteIP:        cloneTrimmedStringPtr(in.RemoteIP),
		RemoteASN:       cloneTrimmedStringPtr(in.RemoteASN),
		RemoteCountry:   cloneTrimmedStringPtr(in.RemoteCountry),
		UserAgent:       cloneTrimmedStringPtr(in.UserAgent),
	}
	if out.PrincipalARN == nil && out.PrincipalType == nil && out.PrincipalID == nil &&
		out.RoleSessionName == nil && out.UserName == nil && out.AccessKeyID == nil &&
		out.RemoteIP == nil && out.RemoteASN == nil && out.RemoteCountry == nil && out.UserAgent == nil {
		return nil
	}
	return &out
}

func cloneAffectedResources(in []securityfindingv1.AffectedResource) []securityfindingv1.AffectedResource {
	if len(in) == 0 {
		return nil
	}
	out := make([]securityfindingv1.AffectedResource, 0, len(in))
	for _, res := range in {
		anchors := specialtyAnchors(res.CorrelationAnchors)
		if len(anchors) == 0 {
			anchors = nil
		}
		imageTags := specialtyAnchors(res.ImageTags)
		if len(imageTags) == 0 {
			imageTags = nil
		}
		item := securityfindingv1.AffectedResource{
			ResourceType:       cloneTrimmedStringPtr(res.ResourceType),
			ResourceID:         cloneTrimmedStringPtr(res.ResourceID),
			ResourceARN:        cloneTrimmedStringPtr(res.ResourceARN),
			CorrelationAnchors: anchors,
			Platform:           cloneTrimmedStringPtr(res.Platform),
			ImageDigest:        cloneTrimmedStringPtr(res.ImageDigest),
			ImageTags:          imageTags,
			RepositoryName:     cloneTrimmedStringPtr(res.RepositoryName),
		}
		if item.ResourceType == nil && item.ResourceID == nil && item.ResourceARN == nil &&
			len(item.CorrelationAnchors) == 0 && item.Platform == nil &&
			item.ImageDigest == nil && len(item.ImageTags) == 0 && item.RepositoryName == nil {
			continue
		}
		out = append(out, item)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
