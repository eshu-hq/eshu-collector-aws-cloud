// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	iamservice "github.com/eshu-hq/eshu-collector-aws-cloud/internal/service/iam"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// goldenIRSASubject is the core posture fingerprint of
// system:serviceaccount:ns:sa. The Kubernetes IRSA annotation fact carries the
// same value, so a trust fact only joins when this matches byte for byte.
const goldenIRSASubject = "sha256:261f8a5c04e00402e57506928dd90a6e2f46aab3b9edf590a511cb420a99915a"

const iamPostureOIDCProvider = "arn:aws:iam::123456789012:oidc-provider/oidc.example/id/ABC"

func irsaTrustDocument(operator, subjectJSON string) string {
	return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow",` +
		`"Principal":{"Federated":"` + iamPostureOIDCProvider + `"},` +
		`"Action":"sts:AssumeRoleWithWebIdentity",` +
		`"Condition":{"` + operator + `":{"oidc.example/id/ABC:sub":` + subjectJSON + `,"oidc.example/id/ABC:aud":"sts.amazonaws.com"}}}]}`
}

// trustSummary is the part of one normalized trust statement the posture
// facts depend on.
type trustSummary struct {
	Fingerprints []string
	Wildcard     bool
	Effect       string
	Principals   []string
	Actions      []string
}

func onlyTrustStatement(t *testing.T, document string) (statement trustSummary) {
	t.Helper()
	statements, err := normalizeIAMTrustPolicyDocument(document)
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 1 {
		t.Fatalf("trust statements = %+v, want exactly one", statements)
	}
	got := statements[0]
	statement.Fingerprints, statement.Wildcard = got.WebIdentitySubjectFingerprints, got.WebIdentitySubjectWildcard
	statement.Effect, statement.Principals, statement.Actions = got.Effect, got.AssumePrincipals, got.Actions
	return statement
}

func TestIAMTrustExactIRSASubjectIsFingerprintedNotStored(t *testing.T) {
	t.Parallel()

	for _, operator := range []string{"StringEquals", "StringLike", "ForAnyValue:StringEquals", "ForAnyValue:StringLike"} {
		got := onlyTrustStatement(t, irsaTrustDocument(operator, `"system:serviceaccount:ns:sa"`))
		if !reflect.DeepEqual(got.Fingerprints, []string{goldenIRSASubject}) || got.Wildcard {
			t.Errorf("%s: fingerprints=%v wildcard=%v, want [%s] false", operator, got.Fingerprints, got.Wildcard, goldenIRSASubject)
		}
		if got.Effect != "Allow" || !reflect.DeepEqual(got.Principals, []string{iamPostureOIDCProvider}) {
			t.Errorf("%s: effect=%q principals=%v", operator, got.Effect, got.Principals)
		}
	}
	// A list of exact subjects fingerprints each one, sorted.
	got := onlyTrustStatement(t, irsaTrustDocument("StringEquals", `["system:serviceaccount:ns:sa","system:serviceaccount:ns:other"]`))
	if len(got.Fingerprints) != 2 || got.Wildcard {
		t.Fatalf("multi-subject fingerprints=%v wildcard=%v", got.Fingerprints, got.Wildcard)
	}
	if got.Fingerprints[0] > got.Fingerprints[1] {
		t.Fatalf("fingerprints not sorted: %v", got.Fingerprints)
	}
}

func TestIAMTrustWildcardOrUnprovableSubjectNeverFingerprints(t *testing.T) {
	t.Parallel()

	// Every case sets the wildcard flag. Cases with a glob-only subject or an
	// operator that cannot prove an exact match mint no fingerprint at all.
	for name, tc := range map[string]struct{ operator, subject string }{
		"star glob":           {"StringLike", `"system:serviceaccount:ns:*"`},
		"question glob":       {"StringLike", `"system:serviceaccount:ns:s?"`},
		"any-value glob":      {"ForAnyValue:StringLike", `"system:serviceaccount:*:sa"`},
		"bracket character":   {"StringLike", `"system:serviceaccount:ns:[ab]"`},
		"namespace wide glob": {"StringLike", `"system:serviceaccount:*"`},
		"cluster wide star":   {"StringLike", `"*"`},
		"negated operator":    {"StringNotEquals", `"system:serviceaccount:ns:sa"`},
		"negated like":        {"StringNotLike", `"system:serviceaccount:ns:sa"`},
		"ignore case":         {"StringEqualsIgnoreCase", `"system:serviceaccount:ns:sa"`},
		"if exists":           {"StringEqualsIfExists", `"system:serviceaccount:ns:sa"`},
		"for all values":      {"ForAllValues:StringEquals", `"system:serviceaccount:ns:sa"`},
	} {
		got := onlyTrustStatement(t, irsaTrustDocument(tc.operator, tc.subject))
		if !got.Wildcard {
			t.Errorf("%s: wildcard = false, want true", name)
		}
		if len(got.Fingerprints) != 0 {
			t.Errorf("%s: minted fingerprints %v, want none", name, got.Fingerprints)
		}
	}
	// A glob beside an exact subject keeps the exact fingerprint but still
	// flags the statement, so the reducer skips it as non-exact trust.
	mixed := onlyTrustStatement(t, irsaTrustDocument("StringLike", `["system:serviceaccount:ns:sa","system:serviceaccount:other:*"]`))
	if !mixed.Wildcard || !reflect.DeepEqual(mixed.Fingerprints, []string{goldenIRSASubject}) {
		t.Fatalf("mixed subjects: fingerprints=%v wildcard=%v", mixed.Fingerprints, mixed.Wildcard)
	}
}

func TestIAMTrustWildcardPrincipalFailsClosed(t *testing.T) {
	t.Parallel()

	for name, principal := range map[string]string{"bare": `"*"`, "aws key": `{"AWS":"*"}`, "in list": `{"AWS":["arn:aws:iam::123456789012:root","*"]}`} {
		document := `{"Statement":[{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole"}]}`
		if got := onlyTrustStatement(t, document); !got.Wildcard {
			t.Errorf("%s: wildcard principal did not set web_identity_subject_wildcard", name)
		}
	}
	scoped := onlyTrustStatement(t, `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRole"}]}`)
	if scoped.Wildcard {
		t.Error("an account-root principal is not a wildcard")
	}
}

func TestIAMTrustInvertedElementsFailClosed(t *testing.T) {
	t.Parallel()

	for name, inverted := range map[string]string{
		"not principal": `"NotPrincipal":{"AWS":"arn:aws:iam::123456789012:root"},"Action":"sts:AssumeRoleWithWebIdentity"`,
		"not action":    `"Principal":{"Federated":"` + iamPostureOIDCProvider + `"},"NotAction":"sts:GetCallerIdentity"`,
	} {
		document := `{"Statement":[{"Effect":"Allow",` + inverted + `,"Condition":{"StringEquals":{"oidc.example/id/ABC:sub":"system:serviceaccount:ns:sa"}}}]}`
		if got := onlyTrustStatement(t, document); !got.Wildcard {
			t.Errorf("%s: inverted trust element did not set web_identity_subject_wildcard", name)
		}
	}
}

func TestIAMTrustNonServiceAccountSubjectIsNotExact(t *testing.T) {
	t.Parallel()

	got := onlyTrustStatement(t, irsaTrustDocument("StringEquals", `"not-a-serviceaccount"`))
	if len(got.Fingerprints) != 0 || got.Wildcard {
		t.Fatalf("non service-account subject: fingerprints=%v wildcard=%v, want none/false", got.Fingerprints, got.Wildcard)
	}
}

func TestIAMTrustDenyStatementKeepsDenyEffect(t *testing.T) {
	t.Parallel()

	document := strings.Replace(irsaTrustDocument("StringEquals", `"system:serviceaccount:ns:sa"`), `"Effect":"Allow"`, `"Effect":"Deny"`, 1)
	got := onlyTrustStatement(t, document)
	if got.Effect != "Deny" {
		t.Fatalf("effect = %q, want Deny", got.Effect)
	}
	observations := iamRoleTrustPolicyObservations("arn:aws:iam::123456789012:role/app", mustTrustStatements(t, document))
	fact, err := collector.NewIAMTrustPolicyFact(withBoundary(observations[0]))
	if err != nil {
		t.Fatal(err)
	}
	if fact.Payload["effect"] != "Deny" {
		t.Fatalf("emitted effect = %v, a Deny statement must never read as Allow", fact.Payload["effect"])
	}
}

func TestIAMTrustPodIdentityStatement(t *testing.T) {
	t.Parallel()

	document := `{"Statement":[{"Effect":"Allow","Principal":{"Service":"pods.eks.amazonaws.com"},"Action":["sts:AssumeRole","sts:TagSession"]}]}`
	observations := iamRoleTrustPolicyObservations("arn:aws:iam::123456789012:role/pod", mustTrustStatements(t, document))
	if len(observations) != 1 {
		t.Fatalf("observations = %+v", observations)
	}
	fact, err := collector.NewIAMTrustPolicyFact(withBoundary(observations[0]))
	if err != nil {
		t.Fatal(err)
	}
	if fact.Payload["effect"] != "Allow" ||
		!reflect.DeepEqual(fact.Payload["actions"], []string{"sts:assumerole", "sts:tagsession"}) ||
		!reflect.DeepEqual(fact.Payload["assume_principals"], []string{"pods.eks.amazonaws.com"}) ||
		fact.Payload["web_identity_subject_wildcard"] != false {
		t.Fatalf("pod identity trust payload = %#v", fact.Payload)
	}
}

func mustTrustStatements(t *testing.T, document string) []iamservice.PolicyStatement {
	t.Helper()
	statements, err := normalizeIAMTrustPolicyDocument(document)
	if err != nil {
		t.Fatal(err)
	}
	return statements
}

func withBoundary(observation collector.IAMTrustPolicyObservation) collector.IAMTrustPolicyObservation {
	observation.Boundary.AccountID = "123456789012"
	observation.Boundary.ScopeID = "scope-1"
	observation.Boundary.GenerationID = "gen-1"
	observation.Boundary.CollectorInstanceID = "inst-1"
	observation.Boundary.ClaimToken = "fence-1"
	observation.SourceURI = "aws://123456789012"
	return observation
}

func irsaRoleFixture(trustDocument string) *fakeIAMPermissionRoleAPI {
	fixture := iamPermissionRoleFixture()
	fixture.detail.AssumeRolePolicyDocument = aws.String(trustDocument)
	return fixture
}

func TestIAMRoleReadEmitsPrincipalAndTrustPostureObservations(t *testing.T) {
	t.Parallel()

	rows, err := listIAMRoleRecords(context.Background(),
		irsaRoleFixture(irsaTrustDocument("StringEquals", `"system:serviceaccount:ns:sa"`)), "us-east-1",
		VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	row := rows[0]
	if len(row.IAMPrincipals) != 1 {
		t.Fatalf("principals = %+v, want one", row.IAMPrincipals)
	}
	principal := row.IAMPrincipals[0]
	if principal.PrincipalARN != "arn:aws:iam::123456789012:role/demo" || principal.PrincipalType != "aws_iam_role" ||
		principal.Name != "demo" || principal.Path != "/" ||
		principal.Boundary.Region != "aws-global" || principal.Boundary.ServiceKind != "iam" {
		t.Fatalf("principal = %+v", principal)
	}
	// One trust statement in the document; the inline and managed statements
	// stay aws_iam_permission facts and never become trust facts.
	if len(row.IAMTrustPolicies) != 1 {
		t.Fatalf("trust policies = %+v, want one", row.IAMTrustPolicies)
	}
	trust := row.IAMTrustPolicies[0]
	if trust.RoleARN != principal.PrincipalARN || trust.Effect != "Allow" ||
		!reflect.DeepEqual(trust.WebIdentitySubjectFingerprints, []string{goldenIRSASubject}) || trust.WebIdentitySubjectWildcard {
		t.Fatalf("trust policy = %+v", trust)
	}
	encoded, err := json.Marshal(row.IAMTrustPolicies)
	if err != nil {
		t.Fatal(err)
	}
	for _, leaked := range []string{"system:serviceaccount", `"Statement"`, `"Version"`, "sts.amazonaws.com"} {
		if strings.Contains(string(encoded), leaked) {
			t.Fatalf("trust observation leaked %q: %s", leaked, encoded)
		}
	}
	// A retried read yields the identical observations.
	again, err := listIAMRoleRecords(context.Background(),
		irsaRoleFixture(irsaTrustDocument("StringEquals", `"system:serviceaccount:ns:sa"`)), "us-east-1",
		VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil || !reflect.DeepEqual(row.IAMTrustPolicies, again[0].IAMTrustPolicies) || !reflect.DeepEqual(row.IAMPrincipals, again[0].IAMPrincipals) {
		t.Fatalf("retry changed posture observations: %v", err)
	}
}

func TestIAMRoleReadMalformedTrustPolicyFailsClosedWithoutLeaking(t *testing.T) {
	t.Parallel()

	const marker = "SECRET-TRUST-MARKER-9f3a"
	for name, document := range map[string]string{
		"truncated object": `{"Statement":[{"Effect":"Allow","Principal":{"AWS":"` + marker + `"`,
		"not json":         marker + " is not a policy document",
	} {
		rows, err := listIAMRoleRecords(context.Background(), irsaRoleFixture(document), "us-east-1",
			VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
		if err == nil {
			t.Fatalf("%s: malformed trust policy was accepted: rows=%+v", name, rows)
		}
		if len(rows) != 0 {
			t.Fatalf("%s: malformed trust policy still emitted rows: %+v", name, rows)
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "Statement") {
			t.Fatalf("%s: error leaked raw trust content: %v", name, err)
		}
	}
	// The statement normalizer is fail-closed on its own too.
	if statements, err := normalizeIAMTrustPolicyDocument(`{"Statement":[{"Effect":"Allow"`); err == nil || statements != nil {
		t.Fatalf("normalizer accepted truncated JSON: statements=%+v err=%v", statements, err)
	} else if strings.Contains(err.Error(), "Allow") {
		t.Fatalf("normalizer error leaked document content: %v", err)
	}
	// A malformed statement without a recognizable effect emits nothing.
	if got := iamRoleTrustPolicyObservations("arn:aws:iam::123456789012:role/app", mustTrustStatements(t, `{"Statement":[{"Effect":"Maybe","Principal":"*"}]}`)); len(got) != 0 {
		t.Fatalf("statement with an unknown effect produced trust observations: %+v", got)
	}
}

// TestCollectReportCarriesIAMPosture proves the fan-out wiring end to end:
// record observations flow through CollectReport into the Outcome and through
// AppendOutcomeFacts into SDK-validated aws_iam_principal and
// aws_iam_trust_policy facts. Dropping either seam fails here instead of
// silently emitting zero posture facts in production.
func TestCollectReportCarriesIAMPosture(t *testing.T) {
	t.Parallel()

	rows, err := listIAMRoleRecords(context.Background(),
		irsaRoleFixture(irsaTrustDocument("StringEquals", `"system:serviceaccount:ns:sa"`)), "us-east-1",
		VerifiedIdentity{AccountID: "123456789012", Partition: "aws"})
	if err != nil {
		t.Fatal(err)
	}
	c := Collector{
		LoadConfig: fakeConfig(&[]string{}), VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Loaders: map[string]Loader{"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return rows, nil
		}},
	}
	outcome, err := c.CollectReport(context.Background(), Config{AccountID: "123456789012", Regions: []string{"us-east-1"}, Services: []string{"iam"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.IAMPrincipals) != 1 || len(outcome.IAMTrustPolicies) != 1 ||
		outcome.IAMPrincipals[0].Boundary.AccountID != "123456789012" || outcome.IAMTrustPolicies[0].Boundary.AccountID != "123456789012" {
		t.Fatalf("outcome posture = principals %+v trust %+v", outcome.IAMPrincipals, outcome.IAMTrustPolicies)
	}
	observedAt := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           sdk.ResultComplete,
		Claim: sdk.Claim{
			ComponentID: collector.ComponentID, InstanceID: "aws-posture-iam",
			CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
			Scope:       sdk.Scope{ID: "aws:123456789012:us-east-1", Kind: "component"},
			SourceRunID: "iam-posture-run", GenerationID: "aws:123456789012:us-east-1:iam:1",
			WorkItemID: "iam-posture-work", FencingToken: "iam-posture-token",
			Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
		},
		Generation: sdk.Generation{ID: "aws:123456789012:us-east-1:iam:1", ObservedAt: observedAt},
	}
	if result, _, err = AppendOutcomeFacts(result, outcome, "aws:iam:us-east-1:iam-posture", collector.DefaultResourceUse()); err != nil {
		t.Fatal(err)
	}
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(result); err != nil {
		t.Fatalf("SDK rejected pipeline result carrying posture facts: %v", err)
	}
	kinds := map[string]int{}
	for _, fact := range result.Facts {
		kinds[fact.Kind]++
		if fact.Kind == collector.AWSKindIAMTrustPolicy {
			if fact.Payload["collector_instance_id"] != "aws-posture-iam" ||
				!reflect.DeepEqual(fact.Payload["web_identity_subject_fingerprints"], []string{goldenIRSASubject}) {
				t.Fatalf("trust fact payload = %#v", fact.Payload)
			}
		}
	}
	if kinds[collector.AWSKindIAMPrincipal] != 1 || kinds[collector.AWSKindIAMTrustPolicy] != 1 {
		t.Fatalf("posture fact kinds = %v, want one principal and one trust policy", kinds)
	}
}

func TestIAMTrustDistinctSIDsProduceDistinctFacts(t *testing.T) {
	t.Parallel()

	document := `{"Version":"2012-10-17","Statement":[` +
		`{"Sid":"AllowClusterA","Effect":"Allow","Principal":{"Federated":"` + iamPostureOIDCProvider + `"},` +
		`"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"oidc.example/id/ABC:sub":"system:serviceaccount:ns:sa"}}},` +
		`{"Sid":"AllowClusterB","Effect":"Allow","Principal":{"Federated":"` + iamPostureOIDCProvider + `"},` +
		`"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"oidc.example/id/ABC:sub":"system:serviceaccount:ns:sa"}}}` +
		`]}`
	statements := mustTrustStatements(t, document)
	if len(statements) != 2 || statements[0].StatementSID != "AllowClusterA" || statements[1].StatementSID != "AllowClusterB" {
		t.Fatalf("statements = %+v, want two statements with distinct StatementSID", statements)
	}
	observations := iamRoleTrustPolicyObservations("arn:aws:iam::123456789012:role/app", statements)
	first, err := collector.NewIAMTrustPolicyFact(withBoundary(observations[0]))
	if err != nil {
		t.Fatal(err)
	}
	second, err := collector.NewIAMTrustPolicyFact(withBoundary(observations[1]))
	if err != nil {
		t.Fatal(err)
	}
	if first.StableKey == second.StableKey {
		t.Fatalf("distinct Sid statements collapsed to identical stable key %s", first.StableKey)
	}
	if first.Payload["statement_sid"] != "AllowClusterA" || second.Payload["statement_sid"] != "AllowClusterB" {
		t.Fatalf("statement_sid payloads = %v / %v", first.Payload["statement_sid"], second.Payload["statement_sid"])
	}
	observedAt := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	result := sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1, State: sdk.ResultComplete,
		Claim: sdk.Claim{
			ComponentID: collector.ComponentID, InstanceID: "aws-posture-sid",
			CollectorKind: collector.CollectorKind, SourceSystem: collector.SourceSystem,
			Scope:       sdk.Scope{ID: "aws:123456789012:us-east-1", Kind: "component"},
			SourceRunID: "iam-sid-run", GenerationID: "aws:123456789012:us-east-1:iam:1",
			WorkItemID: "iam-sid-work", FencingToken: "iam-sid-token",
			Attempt: 1, Deadline: observedAt.Add(time.Hour), ConfigHandle: "component-config:aws-cloud",
		},
		Generation: sdk.Generation{ID: "aws:123456789012:us-east-1:iam:1", ObservedAt: observedAt},
	}
	var outcome Outcome
	outcome.IAMTrustPolicies = []collector.IAMTrustPolicyObservation{
		withBoundary(observations[0]),
		withBoundary(observations[1]),
	}
	result, _, err = AppendOutcomeFacts(result, outcome, "aws:iam:us-east-1:iam-sid", collector.DefaultResourceUse())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Facts) != 2 {
		t.Fatalf("AppendOutcomeFacts emitted %d facts, want 2 distinct trust facts", len(result.Facts))
	}
}
