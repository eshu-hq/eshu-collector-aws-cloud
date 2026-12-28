// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// The golden values below were produced by the core secrets/IAM posture
// builders (posture.WebIdentitySubjectFingerprint, NewPrincipalEnvelope,
// NewTrustPolicyEnvelope) for the same inputs, so the satellite reproduces
// them byte for byte. Stable keys exclude scope and generation, so they stay
// valid across claims.
const (
	// goldenIRSASubjectFingerprint is the core fingerprint of
	// system:serviceaccount:ns:sa. The Kubernetes IRSA annotation fact carries
	// the same value, which is what the trust-chain reducer joins on.
	goldenIRSASubjectFingerprint = "sha256:261f8a5c04e00402e57506928dd90a6e2f46aab3b9edf590a511cb420a99915a"
	goldenPrincipalStableKey     = "57a92f510d824c8a83d3e08546594eb43fb3d706c42e09d55d2b3c8b7045bcdd"
	goldenIRSATrustStableKey     = "c89608d75452d59cae110ae09838e92afe6d91e8fda18b117bcac03607149999"
	goldenPodTrustStableKey      = "d5aa311475039bde433fade3f886a686dfc4b814cd44b7f17881a58309148d54"

	iamPostureRoleARN   = "arn:aws:iam::123456789012:role/app"
	iamPostureOIDCARN   = "arn:aws:iam::123456789012:oidc-provider/oidc.example/id/ABC"
	iamPosturePodRole   = "arn:aws:iam::123456789012:role/pod"
	iamPostureSubjectID = "system:serviceaccount:ns:sa"
)

func iamPostureBoundaryFixture() Boundary {
	return Boundary{
		AccountID: "123456789012", Region: "aws-global", ServiceKind: "iam",
		ScopeID: "scope-1", GenerationID: "gen-1", CollectorInstanceID: "inst-1", ClaimToken: "fence-1",
		ObservedAt: testObservedAt(),
	}
}

func irsaTrustObservation() IAMTrustPolicyObservation {
	return IAMTrustPolicyObservation{
		Boundary:                       iamPostureBoundaryFixture(),
		SourceURI:                      "aws://123456789012",
		RoleARN:                        iamPostureRoleARN,
		Effect:                         "Allow",
		Actions:                        []string{"sts:AssumeRoleWithWebIdentity"},
		ConditionKeys:                  []string{"oidc.example/id/ABC:sub"},
		ConditionOperators:             []string{"StringEquals"},
		AssumePrincipals:               []string{iamPostureOIDCARN},
		WebIdentitySubjectFingerprints: []string{WebIdentitySubjectFingerprint(iamPostureSubjectID)},
	}
}

func TestWebIdentitySubjectFingerprintMatchesCore(t *testing.T) {
	t.Parallel()

	if got := WebIdentitySubjectFingerprint(iamPostureSubjectID); got != goldenIRSASubjectFingerprint {
		t.Fatalf("fingerprint = %q, want core value %q", got, goldenIRSASubjectFingerprint)
	}
	if got := WebIdentitySubjectFingerprint("  " + iamPostureSubjectID + "\t"); got != goldenIRSASubjectFingerprint {
		t.Fatalf("fingerprint must trim whitespace like core, got %q", got)
	}
	if got := WebIdentitySubjectFingerprint("   "); got != "" {
		t.Fatalf("blank subject fingerprint = %q, want empty", got)
	}
}

func TestNewIAMPrincipalFactMatchesCoreContract(t *testing.T) {
	t.Parallel()

	fact, err := NewIAMPrincipalFact(IAMPrincipalObservation{
		Boundary:         iamPostureBoundaryFixture(),
		SourceURI:        "aws://123456789012",
		PrincipalARN:     iamPostureRoleARN,
		PrincipalType:    "aws_iam_role",
		Name:             "app",
		Path:             "/",
		CorrelationHints: []string{iamPostureRoleARN, "app"},
		SourceRecordID:   iamPostureRoleARN,
	})
	if err != nil {
		t.Fatal(err)
	}
	if fact.Kind != AWSKindIAMPrincipal || fact.SchemaVersion != "1.0.0" || fact.SourceConfidence != sdk.SourceConfidenceReported {
		t.Fatalf("fact envelope = %s %s %s", fact.Kind, fact.SchemaVersion, fact.SourceConfidence)
	}
	if fact.StableKey != goldenPrincipalStableKey {
		t.Fatalf("stable key = %s, want core %s", fact.StableKey, goldenPrincipalStableKey)
	}
	if fact.SourceRef.RecordID != iamPostureRoleARN {
		t.Fatalf("record id = %q", fact.SourceRef.RecordID)
	}
	want := map[string]any{
		"account_id": "123456789012", "region": "aws-global",
		"principal_arn": iamPostureRoleARN, "principal_id": iamPostureRoleARN, "principal_type": "aws_iam_role",
		"provider": "aws_iam", "collector_instance_id": "inst-1", "redaction_policy_version": "secrets_iam_posture_v1",
		"name": "app", "path": "/", "url_fingerprint": "", "url_present": false,
		"client_id_count": 0, "thumbprint_count": 0,
		"correlation_hints": []string{"app", iamPostureRoleARN},
	}
	if !reflect.DeepEqual(fact.Payload, want) {
		t.Fatalf("payload mismatch:\n got=%#v\nwant=%#v", fact.Payload, want)
	}
}

func TestNewIAMPrincipalFactRejectsIncompleteObservations(t *testing.T) {
	t.Parallel()

	base := IAMPrincipalObservation{Boundary: iamPostureBoundaryFixture(), SourceURI: "aws://123456789012", PrincipalARN: iamPostureRoleARN, PrincipalType: "aws_iam_role"}
	for name, mutate := range map[string]func(*IAMPrincipalObservation){
		"blank arn":     func(o *IAMPrincipalObservation) { o.PrincipalARN = "  " },
		"blank type":    func(o *IAMPrincipalObservation) { o.PrincipalType = "" },
		"no account":    func(o *IAMPrincipalObservation) { o.Boundary.AccountID = "" },
		"no source uri": func(o *IAMPrincipalObservation) { o.SourceURI = "" },
	} {
		observation := base
		mutate(&observation)
		if _, err := NewIAMPrincipalFact(observation); err == nil {
			t.Errorf("%s: principal fact accepted an incomplete observation", name)
		}
	}
}

func TestNewIAMTrustPolicyFactIRSAMatchesCoreContract(t *testing.T) {
	t.Parallel()

	fact, err := NewIAMTrustPolicyFact(irsaTrustObservation())
	if err != nil {
		t.Fatal(err)
	}
	if fact.Kind != AWSKindIAMTrustPolicy || fact.SchemaVersion != "1.0.0" {
		t.Fatalf("fact envelope = %s %s", fact.Kind, fact.SchemaVersion)
	}
	if fact.StableKey != goldenIRSATrustStableKey {
		t.Fatalf("stable key = %s, want core %s", fact.StableKey, goldenIRSATrustStableKey)
	}
	if want := iamPostureRoleARN + "#trust##Allow#sts:assumerolewithwebidentity"; fact.SourceRef.RecordID != want {
		t.Fatalf("record id = %q, want %q", fact.SourceRef.RecordID, want)
	}
	want := map[string]any{
		"account_id": "123456789012", "region": "aws-global", "provider": "aws_iam",
		"collector_instance_id": "inst-1", "redaction_policy_version": "secrets_iam_posture_v1",
		"role_arn": iamPostureRoleARN, "policy_source": "trust", "effect": "Allow", "statement_sid": "",
		"actions":                  []string{"sts:assumerolewithwebidentity"},
		"condition_keys":           []string{"oidc.example/id/ABC:sub"},
		"condition_operators":      []string{"StringEquals"},
		"condition_operator_count": 1, "has_conditions": true,
		"assume_principals":                 []string{iamPostureOIDCARN},
		"web_identity_subject_fingerprints": []string{goldenIRSASubjectFingerprint},
		"web_identity_subject_wildcard":     false,
	}
	if !reflect.DeepEqual(fact.Payload, want) {
		t.Fatalf("payload mismatch:\n got=%#v\nwant=%#v", fact.Payload, want)
	}
	encoded, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), iamPostureSubjectID) {
		t.Fatalf("raw web-identity subject leaked into the payload: %s", encoded)
	}
}

func TestNewIAMTrustPolicyFactPodIdentityMatchesCoreContract(t *testing.T) {
	t.Parallel()

	fact, err := NewIAMTrustPolicyFact(IAMTrustPolicyObservation{
		Boundary: iamPostureBoundaryFixture(), SourceURI: "aws://123456789012", RoleARN: iamPosturePodRole,
		Effect:           "Allow",
		Actions:          []string{"sts:TagSession", "sts:AssumeRole"},
		AssumePrincipals: []string{"pods.eks.amazonaws.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if fact.StableKey != goldenPodTrustStableKey {
		t.Fatalf("stable key = %s, want core %s", fact.StableKey, goldenPodTrustStableKey)
	}
	// The reducer's exactPodIdentityTrust needs Allow, sts:assumerole in the
	// lowercased action set, and the pods.eks.amazonaws.com service principal.
	if fact.Payload["effect"] != "Allow" ||
		!reflect.DeepEqual(fact.Payload["actions"], []string{"sts:assumerole", "sts:tagsession"}) ||
		!reflect.DeepEqual(fact.Payload["assume_principals"], []string{"pods.eks.amazonaws.com"}) {
		t.Fatalf("pod identity payload = %#v", fact.Payload)
	}
	if fact.Payload["has_conditions"] != false || fact.Payload["web_identity_subject_wildcard"] != false {
		t.Fatalf("pod identity payload flags = %#v", fact.Payload)
	}
}

func TestNewIAMTrustPolicyFactKeepsDenyAndWildcardDistinct(t *testing.T) {
	t.Parallel()

	allow, err := NewIAMTrustPolicyFact(irsaTrustObservation())
	if err != nil {
		t.Fatal(err)
	}
	deny := irsaTrustObservation()
	deny.Effect = "deny"
	denied, err := NewIAMTrustPolicyFact(deny)
	if err != nil {
		t.Fatal(err)
	}
	if denied.Payload["effect"] != "Deny" {
		t.Fatalf("deny statement effect = %v, want Deny", denied.Payload["effect"])
	}
	if denied.StableKey == allow.StableKey {
		t.Fatal("deny and allow statements must not share a stable key")
	}
	wildcard := irsaTrustObservation()
	wildcard.WebIdentitySubjectFingerprints = nil
	wildcard.WebIdentitySubjectWildcard = true
	broad, err := NewIAMTrustPolicyFact(wildcard)
	if err != nil {
		t.Fatal(err)
	}
	if broad.Payload["web_identity_subject_wildcard"] != true ||
		!reflect.DeepEqual(broad.Payload["web_identity_subject_fingerprints"], []string{}) {
		t.Fatalf("wildcard payload = %#v", broad.Payload)
	}
	// Exact-only vs same-fingerprint mixed (exact + glob) statements must not
	// collapse to the same stable key, while exact-only retains core parity.
	mixed := irsaTrustObservation()
	mixed.WebIdentitySubjectWildcard = true
	mixedFact, err := NewIAMTrustPolicyFact(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if mixedFact.StableKey == allow.StableKey {
		t.Fatalf("exact and same-fingerprint wildcard statements collapsed to stable key %s", allow.StableKey)
	}
	claim := testClaim()
	base := mustCollect(t, "complete.json", claim, testObservedAt(), "")
	exactObs := irsaTrustObservation()
	exactObs.Boundary = Boundary{AccountID: "123456789012", Region: "aws-global", ServiceKind: "iam"}
	mixedObs := exactObs
	mixedObs.WebIdentitySubjectWildcard = true
	appended, err := AppendLiveIAMPosture(base, nil, []IAMTrustPolicyObservation{exactObs, mixedObs}, "aws://123456789012", ResourceUse{})
	if err != nil {
		t.Fatal(err)
	}
	if len(appended.Facts) != len(base.Facts)+2 {
		t.Fatalf("appended facts = %d, want %d (exact and mixed trust statements kept distinct)", len(appended.Facts), len(base.Facts)+2)
	}
}

func TestNewIAMTrustPolicyFactRejectsIncompleteObservations(t *testing.T) {
	t.Parallel()

	for name, mutate := range map[string]func(*IAMTrustPolicyObservation){
		"blank role":     func(o *IAMTrustPolicyObservation) { o.RoleARN = " " },
		"unknown effect": func(o *IAMTrustPolicyObservation) { o.Effect = "maybe" },
		"blank effect":   func(o *IAMTrustPolicyObservation) { o.Effect = "" },
		"no scope":       func(o *IAMTrustPolicyObservation) { o.Boundary.ScopeID = "" },
	} {
		observation := irsaTrustObservation()
		mutate(&observation)
		if _, err := NewIAMTrustPolicyFact(observation); err == nil {
			t.Errorf("%s: trust policy fact accepted an incomplete observation", name)
		}
	}
}

func TestAppendLiveIAMPostureBindsClaimDeduplicatesAndValidates(t *testing.T) {
	claim := testClaim()
	base := mustCollect(t, "complete.json", claim, testObservedAt(), "")
	principal := IAMPrincipalObservation{
		Boundary:      Boundary{AccountID: "123456789012", Region: "aws-global", ServiceKind: "iam"},
		PrincipalARN:  iamPostureRoleARN,
		PrincipalType: "aws_iam_role", Name: "app", Path: "/",
	}
	trust := irsaTrustObservation()
	trust.Boundary = Boundary{AccountID: "123456789012", Region: "aws-global", ServiceKind: "iam"}

	result, err := AppendLiveIAMPosture(base, []IAMPrincipalObservation{principal, principal}, []IAMTrustPolicyObservation{trust, trust}, "aws://123456789012", ResourceUse{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Facts) != len(base.Facts)+2 {
		t.Fatalf("facts = %d, want %d (one principal, one trust policy)", len(result.Facts), len(base.Facts)+2)
	}
	for _, fact := range result.Facts[len(base.Facts):] {
		if fact.SourceRef.ScopeID != claim.Scope.ID || fact.SourceRef.GenerationID != claim.GenerationID {
			t.Fatalf("fact is not bound to the claim: %#v", fact.SourceRef)
		}
		if fact.Payload["collector_instance_id"] != claim.InstanceID {
			t.Fatalf("collector_instance_id = %v, want claim instance %q", fact.Payload["collector_instance_id"], claim.InstanceID)
		}
	}
	replayed, err := AppendLiveIAMPosture(result, []IAMPrincipalObservation{principal}, []IAMTrustPolicyObservation{trust}, "aws://123456789012", ResourceUse{})
	if err != nil {
		t.Fatal(err)
	}
	if len(replayed.Facts) != len(result.Facts) {
		t.Fatalf("retry facts = %d, want idempotent %d", len(replayed.Facts), len(result.Facts))
	}
	if _, err := sdk.NewValidator(Contract()).ValidateResult(replayed); err != nil {
		t.Fatalf("SDK rejected claim-bound posture result: %v", err)
	}
}

func TestAppendLiveIAMPostureFailsClosedOnBudgetAndFencing(t *testing.T) {
	claim := testClaim()
	base := mustCollect(t, "complete.json", claim, testObservedAt(), "")
	principal := IAMPrincipalObservation{
		Boundary: Boundary{AccountID: "123456789012", Region: "aws-global", ServiceKind: "iam"}, PrincipalARN: iamPostureRoleARN, PrincipalType: "aws_iam_role",
	}
	terminal, err := AppendLiveIAMPosture(base, []IAMPrincipalObservation{principal}, nil, "aws://123456789012", ResourceUse{MaxRecordsPerClaim: len(base.Facts)})
	if err != nil {
		t.Fatal(err)
	}
	if terminal.State != sdk.ResultTerminal {
		t.Fatalf("state = %s, want terminal on record-budget breach", terminal.State)
	}
	unfenced := base
	unfenced.Claim.FencingToken = ""
	if _, err := AppendLiveIAMPosture(unfenced, []IAMPrincipalObservation{principal}, nil, "aws://123456789012", ResourceUse{}); err == nil {
		t.Fatal("appender accepted a claim without a fencing token")
	}
}
