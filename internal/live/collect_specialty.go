// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

func newEmptyOutcome() Outcome {
	return Outcome{
		Report:                      collector.Report{Records: []collector.Record{}},
		Warnings:                    []string{},
		WarningObservations:         []collector.WarningObservation{},
		ServiceAttempts:             []collector.ServiceAttemptObservation{},
		Resources:                   []collector.ResourceObservation{},
		Relationships:               []collector.RelationshipObservation{},
		ImageReferences:             []collector.ImageReferenceObservation{},
		S3Postures:                  []collector.S3BucketPostureObservation{},
		S3Grants:                    []collector.S3ExternalPrincipalGrantObservation{},
		ResourcePolicyPermissions:   []collector.ResourcePolicyPermissionObservation{},
		iamOutcome:                  newIAMOutcome(),
		SGPostures:                  []collector.SecurityGroupRuleObservation{},
		EC2Postures:                 []collector.EC2InstancePostureObservation{},
		RDSPostures:                 []collector.RDSPostureObservation{},
		DNSRecords:                  []collector.DNSRecordObservation{},
		SecurityFindings:            []collector.SecurityFindingObservation{},
		VulnerabilityPostures:       []collector.VulnerabilityPostureObservation{},
		TrustedAdvisorChecks:        []collector.TrustedAdvisorCheckObservation{},
		TrustedAdvisorResources:     []collector.TrustedAdvisorResourceObservation{},
		CloudTrailActivitySummaries: []collector.CloudTrailActivitySummaryObservation{},
		SSMHostApplications:         []collector.SSMHostApplicationObservation{},
		SSMHostPlatforms:            []collector.SSMHostPlatformObservation{},
	}
}

// appendRecordObservations fans out one live loader row into the Outcome's
// typed observation slices and, unless TypedOnly, its report records.
func (o *Outcome) appendRecordObservations(item collector.Record, accountID string) {
	if item.S3Posture != nil {
		posture := *item.S3Posture
		posture.Boundary.AccountID = accountID
		o.S3Postures = append(o.S3Postures, posture)
	}
	for _, grant := range item.S3Grants {
		grant.Boundary.AccountID = accountID
		o.S3Grants = append(o.S3Grants, grant)
	}
	for _, statement := range item.ResourcePolicyStatements {
		statement.Boundary.AccountID = accountID
		o.ResourcePolicyPermissions = append(o.ResourcePolicyPermissions, statement)
	}
	for _, statement := range item.IAMPermissionStatements {
		statement.Boundary.AccountID = accountID
		o.IAMPermissions = append(o.IAMPermissions, statement)
	}
	for _, principal := range item.IAMPrincipals {
		principal.Boundary.AccountID = accountID
		o.IAMPrincipals = append(o.IAMPrincipals, principal)
	}
	for _, trust := range item.IAMTrustPolicies {
		trust.Boundary.AccountID = accountID
		o.IAMTrustPolicies = append(o.IAMTrustPolicies, trust)
	}
	if item.SGPosture != nil {
		posture := *item.SGPosture
		posture.Boundary.AccountID = accountID
		o.SGPostures = append(o.SGPostures, posture)
	}
	if item.EC2Posture != nil {
		posture := *item.EC2Posture
		posture.Boundary.AccountID = accountID
		o.EC2Postures = append(o.EC2Postures, posture)
	}
	if item.RDSPosture != nil {
		posture := *item.RDSPosture
		posture.Boundary.AccountID = accountID
		o.RDSPostures = append(o.RDSPostures, posture)
	}
	if item.DNSRecord != nil {
		dnsRecord := *item.DNSRecord
		dnsRecord.Boundary.AccountID = accountID
		o.DNSRecords = append(o.DNSRecords, dnsRecord)
	}
	var skippedFindings, skippedPostures int
	if o.delegatedAdmin.Enabled {
		o.SecurityFindings, skippedFindings = appendRecordSecurityFindingsDelegated(o.SecurityFindings, item.SecurityFindings, accountID, o.delegatedAdmin)
	} else {
		o.SecurityFindings, skippedFindings = appendRecordSecurityFindings(o.SecurityFindings, item.SecurityFindings, accountID)
	}
	o.VulnerabilityPostures, skippedPostures = appendRecordVulnerabilityPostures(o.VulnerabilityPostures, item.VulnerabilityPostures, accountID)
	o.SkippedForeignAccount += skippedFindings + skippedPostures
	appendRecordTrustedAdvisorObservations(&o.TrustedAdvisorChecks, &o.TrustedAdvisorResources, item, accountID)
	o.SkippedForeignAccount += o.appendRecordSSMHostObservations(item, accountID)
	if !item.TypedOnly {
		o.Report.Records = append(o.Report.Records, item)
	}
	if edge := item.Relationship; edge != nil {
		o.Relationships = append(o.Relationships, relationshipObservation(accountID, *edge))
	}
	for _, edge := range item.Relationships {
		o.Relationships = append(o.Relationships, relationshipObservation(accountID, edge))
	}
	if image := item.ImageReference; image != nil {
		o.ImageReferences = append(o.ImageReferences, collector.ImageReferenceObservation{
			Boundary:      collector.Boundary{AccountID: accountID, Region: image.Region, ServiceKind: image.ServiceKind},
			RepositoryARN: image.RepositoryARN, RepositoryName: image.RepositoryName, RegistryID: image.RegistryID,
			ImageDigest: image.ImageDigest, ManifestDigest: image.ManifestDigest, Tag: image.Tag,
			PushedAt: image.PushedAt, ImageSizeInBytes: image.ImageSizeInBytes,
			ManifestMediaType: image.ManifestMediaType, ArtifactMediaType: image.ArtifactMediaType,
		})
	}
	if item.Resource != nil {
		o.Resources = append(o.Resources, resourceObservation(accountID, item.Resource))
	}
}

// readNothingFailure reports whether this outcome is the read-nothing
// failure CollectReport returns instead of an empty success: nothing was
// read, warnings explain why, and at least one pair failed ordinarily (or
// no typed warning survived to carry the partial result).
func (o Outcome) readNothingFailure(ordinaryFailure bool) bool {
	return o.readNothing() && len(o.Warnings) > 0 &&
		(ordinaryFailure || len(o.WarningObservations) == 0)
}

func (o Outcome) readNothing() bool {
	// A clean empty read is collected evidence: its succeeded attempt
	// proves the service ran, so another service's failure must not
	// discard the claim as read-nothing.
	for _, attempt := range o.ServiceAttempts {
		if attempt.Outcome == awsv1.AttemptOutcomeSucceeded {
			return false
		}
	}
	return len(o.Report.Records) == 0 &&
		len(o.Resources) == 0 &&
		len(o.SecurityFindings) == 0 &&
		len(o.VulnerabilityPostures) == 0 &&
		len(o.TrustedAdvisorChecks) == 0 &&
		len(o.TrustedAdvisorResources) == 0 &&
		len(o.SSMHostApplications) == 0 &&
		len(o.SSMHostPlatforms) == 0
}
