// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/factschema"
	iamv1 "github.com/eshu-hq/eshu-sdk/factschema/iam/v1"
	secretsiamv1 "github.com/eshu-hq/eshu-sdk/factschema/secretsiam/v1"
)

const (
	// iamPostureProvider is the provider token every aws_iam_principal and
	// aws_iam_trust_policy payload carries.
	iamPostureProvider = "aws_iam"
	// iamPostureRedactionPolicyVersion names the metadata-only redaction
	// contract the secrets/IAM posture fact family is emitted under.
	iamPostureRedactionPolicyVersion = "secrets_iam_posture_v1"
	// iamPolicySourceTrust marks a trust-policy statement payload.
	iamPolicySourceTrust = "trust"
	// iamWebIdentitySubjectFactType keys the web-identity subject fingerprint
	// hash. It must stay byte-identical to the core reducer's join anchor.
	iamWebIdentitySubjectFactType = "SecretsIAMWebIdentitySubject"
)

// IAMPrincipalObservation describes one provider-native IAM principal source
// identity. It preserves join identity without carrying credential material.
type IAMPrincipalObservation struct {
	Boundary         Boundary
	PrincipalARN     string
	PrincipalType    string
	Name             string
	Path             string
	CorrelationHints []string
	SourceURI        string
	SourceRecordID   string
}

// IAMTrustPolicyObservation describes one normalized IAM role trust policy
// statement. It carries condition summaries, assume principals, and
// web-identity subject fingerprints, never raw policy JSON or condition values.
type IAMTrustPolicyObservation struct {
	Boundary                       Boundary
	RoleARN                        string
	StatementSID                   string
	Effect                         string
	Actions                        []string
	ConditionKeys                  []string
	ConditionOperators             []string
	AssumePrincipals               []string
	WebIdentitySubjectFingerprints []string
	WebIdentitySubjectWildcard     bool
	SourceURI                      string
	SourceRecordID                 string
}

// WebIdentitySubjectFingerprint returns the redaction-safe join fingerprint for
// an exact IAM web-identity subject such as system:serviceaccount:<ns>:<name>.
// It hashes exactly like the core reducer's join anchor, so a trust-policy
// fingerprint equals the matching Kubernetes IRSA annotation fingerprint. A
// blank subject has no fingerprint.
func WebIdentitySubjectFingerprint(subject string) string {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return ""
	}
	key, err := specialtyStableKey(iamWebIdentitySubjectFactType, map[string]any{"subject": subject})
	if err != nil {
		// The identity is one string; marshaling it cannot fail. Fail closed
		// with no fingerprint rather than a partial one.
		return ""
	}
	return "sha256:" + key
}

// NewIAMPrincipalFact builds the durable aws_iam_principal fact for one IAM
// principal. The payload carries identity only: ARN, type, name, and path.
func NewIAMPrincipalFact(observation IAMPrincipalObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	principalARN := strings.TrimSpace(observation.PrincipalARN)
	if principalARN == "" {
		return sdk.Fact{}, fmt.Errorf("aws iam principal observation requires principal_arn")
	}
	principalType := strings.TrimSpace(observation.PrincipalType)
	if principalType == "" {
		return sdk.Fact{}, fmt.Errorf("aws iam principal observation requires principal_type")
	}
	boundary := observation.Boundary
	stableKey, err := specialtyStableKey(AWSKindIAMPrincipal, map[string]any{
		"account_id":     boundary.AccountID,
		"principal_arn":  principalARN,
		"principal_type": principalType,
		"region":         boundary.Region,
	})
	if err != nil {
		return sdk.Fact{}, err
	}
	payload, err := factschema.EncodeAWSIAMPrincipal(iamv1.Principal{
		AccountID:              strings.TrimSpace(boundary.AccountID),
		Region:                 strings.TrimSpace(boundary.Region),
		PrincipalARN:           principalARN,
		PrincipalID:            specialtyStringPtr(principalARN),
		PrincipalType:          principalType,
		Provider:               specialtyStringPtr(iamPostureProvider),
		CollectorInstanceID:    specialtyStringPtr(strings.TrimSpace(boundary.CollectorInstanceID)),
		RedactionPolicyVersion: specialtyStringPtr(iamPostureRedactionPolicyVersion),
		Name:                   specialtyStringPtr(strings.TrimSpace(observation.Name)),
		Path:                   specialtyStringPtr(strings.TrimSpace(observation.Path)),
		URLFingerprint:         specialtyStringPtr(""),
		URLPresent:             specialtyBoolPtr(false),
		ClientIDCount:          specialtyIntPtr(0),
		ThumbprintCount:        specialtyIntPtr(0),
		CorrelationHints:       normalizeIAMPatternList(observation.CorrelationHints),
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode aws_iam_principal payload: %w", err)
	}
	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = principalARN
	}
	return specialtyFact(AWSKindIAMPrincipal, stableKey, boundary, observation.SourceURI, recordID, payload)
}

// NewIAMTrustPolicyFact builds the durable aws_iam_trust_policy fact for one
// normalized IAM role trust policy statement.
//
// The stable identity, normalization (trimmed, lowercased actions, sorted
// de-duplicated lists, Allow/Deny effect gate), and payload fields mirror the
// core secrets/IAM posture builder so the trust-chain reducer joins on the same
// values. The payload never carries the raw trust document or any condition
// value; web-identity subjects appear only as fingerprints.
func NewIAMTrustPolicyFact(observation IAMTrustPolicyObservation) (sdk.Fact, error) {
	if err := validateResourceBoundary(observation.Boundary); err != nil {
		return sdk.Fact{}, err
	}
	roleARN := strings.TrimSpace(observation.RoleARN)
	if roleARN == "" {
		return sdk.Fact{}, fmt.Errorf("aws iam trust policy observation requires role_arn")
	}
	effect := normalizeIAMEffect(observation.Effect)
	if effect == "" {
		return sdk.Fact{}, fmt.Errorf("aws iam trust policy observation requires effect")
	}
	boundary := observation.Boundary
	actions := normalizeIAMActionList(observation.Actions)
	conditionKeys := normalizeIAMKeyList(observation.ConditionKeys)
	conditionOperators := normalizeIAMKeyList(observation.ConditionOperators)
	assumePrincipals := normalizeIAMPatternList(observation.AssumePrincipals)
	webIdentitySubjects := normalizeIAMPatternList(observation.WebIdentitySubjectFingerprints)
	statementSID := strings.TrimSpace(observation.StatementSID)

	stableIdentity := map[string]any{
		"account_id":            boundary.AccountID,
		"actions":               strings.Join(actions, ","),
		"assume_principals":     strings.Join(assumePrincipals, ","),
		"effect":                effect,
		"region":                boundary.Region,
		"role_arn":              roleARN,
		"statement_sid":         statementSID,
		"web_identity_subjects": strings.Join(webIdentitySubjects, ","),
	}
	if observation.WebIdentitySubjectWildcard {
		stableIdentity["web_identity_subject_wildcard"] = true
	}
	addConditionSummaryIdentity(stableIdentity, conditionKeys, conditionOperators)
	stableKey, err := specialtyStableKey(AWSKindIAMTrustPolicy, stableIdentity)
	if err != nil {
		return sdk.Fact{}, err
	}
	payload, err := factschema.EncodeAWSIAMTrustPolicy(secretsiamv1.AWSIAMTrustPolicy{
		AccountID:                      strings.TrimSpace(boundary.AccountID),
		Region:                         strings.TrimSpace(boundary.Region),
		Provider:                       iamPostureProvider,
		CollectorInstanceID:            strings.TrimSpace(boundary.CollectorInstanceID),
		RedactionPolicyVersion:         iamPostureRedactionPolicyVersion,
		RoleARN:                        roleARN,
		PolicySource:                   iamPolicySourceTrust,
		Effect:                         effect,
		StatementSID:                   specialtyStringPtr(statementSID),
		Actions:                        actions,
		ConditionKeys:                  conditionKeys,
		ConditionOperators:             conditionOperators,
		ConditionOperatorCount:         specialtyIntPtr(len(conditionOperators)),
		AssumePrincipals:               assumePrincipals,
		HasConditions:                  specialtyBoolPtr(len(conditionKeys) > 0 || len(conditionOperators) > 0),
		WebIdentitySubjectFingerprints: webIdentitySubjects,
		WebIdentitySubjectWildcard:     specialtyBoolPtr(observation.WebIdentitySubjectWildcard),
	})
	if err != nil {
		return sdk.Fact{}, fmt.Errorf("encode aws_iam_trust_policy payload: %w", err)
	}
	recordID := strings.TrimSpace(observation.SourceRecordID)
	if recordID == "" {
		recordID = strings.Join([]string{roleARN, iamPolicySourceTrust, statementSID, effect, strings.Join(actions, ",")}, "#")
	}
	return specialtyFact(AWSKindIAMTrustPolicy, stableKey, boundary, observation.SourceURI, recordID, payload)
}
