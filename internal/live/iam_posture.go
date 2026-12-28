// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"strings"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/catalog"
	iamservice "github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/iam"
)

// iamOutcome groups the IAM observations one claim carries. IAMPermissions holds
// one normalized metadata-only statement per identity, trust, or
// permission-boundary policy statement. IAMPrincipals and IAMTrustPolicies hold
// the aws_iam_principal and aws_iam_trust_policy posture identity per role.
type iamOutcome struct {
	IAMPermissions   []collector.IAMPermissionObservation
	IAMPrincipals    []collector.IAMPrincipalObservation
	IAMTrustPolicies []collector.IAMTrustPolicyObservation
}

// newIAMOutcome returns empty, non-nil slices so typed fan-out never emits null.
func newIAMOutcome() iamOutcome {
	return iamOutcome{
		IAMPermissions:   []collector.IAMPermissionObservation{},
		IAMPrincipals:    []collector.IAMPrincipalObservation{},
		IAMTrustPolicies: []collector.IAMTrustPolicyObservation{},
	}
}

// iamPostureBoundary is the account-global IAM scan boundary every secrets/IAM
// posture fact carries, matching the role resource and permission facts.
func iamPostureBoundary() collector.Boundary {
	return collector.Boundary{Region: "aws-global", ServiceKind: catalog.ServiceIAM}
}

// iamRolePrincipalObservation projects one role onto the aws_iam_principal
// identity the trust-chain reducer joins on. Only identifiers cross: ARN, name,
// path, and correlation hints.
func iamRolePrincipalObservation(roleARN, name, path string) collector.IAMPrincipalObservation {
	roleARN = strings.TrimSpace(roleARN)
	name = strings.TrimSpace(name)
	return collector.IAMPrincipalObservation{
		Boundary:         iamPostureBoundary(),
		PrincipalARN:     roleARN,
		PrincipalType:    iamPrincipalTypeRole,
		Name:             name,
		Path:             strings.TrimSpace(path),
		CorrelationHints: []string{roleARN, name},
		SourceRecordID:   roleARN,
	}
}

// iamRoleTrustPolicyObservations projects the trust statements of one role onto
// aws_iam_trust_policy observations. Non-trust statements are skipped: they
// reach the graph as aws_iam_permission facts. No raw document and no
// condition value crosses this seam.
func iamRoleTrustPolicyObservations(roleARN string, statements []iamservice.PolicyStatement) []collector.IAMTrustPolicyObservation {
	var observations []collector.IAMTrustPolicyObservation
	for _, statement := range statements {
		if strings.TrimSpace(statement.Source) != iamservice.PolicySourceTrust {
			continue
		}
		observations = append(observations, collector.IAMTrustPolicyObservation{
			Boundary:                       iamPostureBoundary(),
			RoleARN:                        strings.TrimSpace(roleARN),
			StatementSID:                   statement.StatementSID,
			Effect:                         statement.Effect,
			Actions:                        statement.Actions,
			ConditionKeys:                  statement.ConditionKeys,
			ConditionOperators:             statement.ConditionOperators,
			AssumePrincipals:               statement.AssumePrincipals,
			WebIdentitySubjectFingerprints: statement.WebIdentitySubjectFingerprints,
			WebIdentitySubjectWildcard:     statement.WebIdentitySubjectWildcard,
		})
	}
	return observations
}
