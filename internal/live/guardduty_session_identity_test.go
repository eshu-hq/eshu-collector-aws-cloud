// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	guarddutytypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"
)

func accessKeyFinding(ak guarddutytypes.AccessKeyDetails, additionalInfo *guarddutytypes.ServiceAdditionalInfo) guarddutytypes.Finding {
	return guarddutytypes.Finding{
		Id:   aws.String("f-1"),
		Type: aws.String("Recon:IAMUser/UserPermissions"),
		Service: &guarddutytypes.Service{
			Archived:       aws.Bool(false),
			AdditionalInfo: additionalInfo,
			Action: &guarddutytypes.Action{
				ActionType: aws.String("AWS_API_CALL"),
				AwsApiCallAction: &guarddutytypes.AwsApiCallAction{
					ServiceName: aws.String("iam"),
					Api:         aws.String("ListUsers"),
					CallerType:  aws.String("Remote IP"),
				},
			},
		},
		Resource: &guarddutytypes.Resource{AccessKeyDetails: &ak},
	}
}

func TestGuardDutyActorPreservesSessionIdentity(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name          string
		ak            guarddutytypes.AccessKeyDetails
		wantARN       string
		wantType      string
		wantPrincipal string
		wantSession   string
		wantUserName  string
	}{
		{
			name: "assumed role from AWS SSO keeps the session name from principal id",
			ak: guarddutytypes.AccessKeyDetails{
				AccessKeyId: aws.String("ASIAEXAMPLE"),
				PrincipalId: aws.String("AROA123456:alice@example.com"),
				UserName:    aws.String("AWSReservedSSO_Admin_abc123"),
				UserType:    aws.String("AssumedRole"),
			},
			wantARN:       "arn:aws:iam::123456789012:role/AWSReservedSSO_Admin_abc123",
			wantType:      "AssumedRole",
			wantPrincipal: "AROA123456:alice@example.com",
			wantSession:   "alice@example.com",
			wantUserName:  "AWSReservedSSO_Admin_abc123",
		},
		{
			name: "assumed role falls back to assumed-role/role/session user name",
			ak: guarddutytypes.AccessKeyDetails{
				PrincipalId: aws.String("AROA123456"),
				UserName:    aws.String("assumed-role/app-role/deploy-session"),
				UserType:    aws.String("AssumedRole"),
			},
			wantARN:       "arn:aws:iam::123456789012:role/app-role",
			wantType:      "AssumedRole",
			wantPrincipal: "AROA123456",
			wantSession:   "deploy-session",
			wantUserName:  "assumed-role/app-role/deploy-session",
		},
		{
			name: "role/session user name fallback",
			ak: guarddutytypes.AccessKeyDetails{
				PrincipalId: aws.String("AROA123456:  "),
				UserName:    aws.String("app-role/ci-run-7"),
				UserType:    aws.String("AssumedRole"),
			},
			wantARN:       "arn:aws:iam::123456789012:role/app-role",
			wantType:      "AssumedRole",
			wantPrincipal: "AROA123456:",
			wantSession:   "ci-run-7",
			wantUserName:  "app-role/ci-run-7",
		},
		{
			name: "plain role name with no session derives nothing",
			ak: guarddutytypes.AccessKeyDetails{
				PrincipalId: aws.String("AROA123456"),
				UserName:    aws.String("app-role"),
				UserType:    aws.String("AssumedRole"),
			},
			wantARN:       "arn:aws:iam::123456789012:role/app-role",
			wantType:      "AssumedRole",
			wantPrincipal: "AROA123456",
			wantUserName:  "app-role",
		},
		{
			name: "federated user keeps the session name",
			ak: guarddutytypes.AccessKeyDetails{
				PrincipalId: aws.String("123456789012:bob-federated"),
				UserName:    aws.String("bob-federated"),
				UserType:    aws.String("FederatedUser"),
			},
			wantType:      "FederatedUser",
			wantPrincipal: "123456789012:bob-federated",
			wantSession:   "bob-federated",
			wantUserName:  "bob-federated",
		},
		{
			name: "saml user keeps the session name",
			ak: guarddutytypes.AccessKeyDetails{
				PrincipalId: aws.String("AROASAML:carol@example.com"),
				UserName:    aws.String("saml-role"),
				UserType:    aws.String("SAMLUser"),
			},
			wantType:      "SAMLUser",
			wantPrincipal: "AROASAML:carol@example.com",
			wantSession:   "carol@example.com",
			wantUserName:  "saml-role",
		},
		{
			name: "iam user has no session name",
			ak: guarddutytypes.AccessKeyDetails{
				PrincipalId: aws.String("AIDAEXAMPLE"),
				UserName:    aws.String("dev-user"),
				UserType:    aws.String("IAMUser"),
			},
			wantARN:       "arn:aws:iam::123456789012:user/dev-user",
			wantType:      "IAMUser",
			wantPrincipal: "AIDAEXAMPLE",
			wantUserName:  "dev-user",
		},
		{
			name: "root has no session name",
			ak: guarddutytypes.AccessKeyDetails{
				PrincipalId: aws.String("123456789012"),
				UserName:    aws.String("Root"),
				UserType:    aws.String("Root"),
			},
			wantARN:       "arn:aws:iam::123456789012:root",
			wantType:      "Root",
			wantPrincipal: "123456789012",
			wantUserName:  "Root",
		},
		{
			name: "arn principal id is not split on its colons",
			ak: guarddutytypes.AccessKeyDetails{
				PrincipalId: aws.String("arn:aws:sts::123456789012:assumed-role/app-role/arn-session"),
				UserType:    aws.String("AssumedRole"),
			},
			wantARN:       "arn:aws:sts::123456789012:assumed-role/app-role/arn-session",
			wantType:      "AssumedRole",
			wantPrincipal: "arn:aws:sts::123456789012:assumed-role/app-role/arn-session",
			wantSession:   "arn-session",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, actor := guardDutyActionAndActor(accessKeyFinding(tc.ak, nil), "aws", "123456789012")
			if actor == nil {
				t.Fatal("actor = nil")
			}
			assertStrPtr(t, "PrincipalARN", actor.PrincipalARN, tc.wantARN)
			assertStrPtr(t, "PrincipalType", actor.PrincipalType, tc.wantType)
			assertStrPtr(t, "PrincipalID", actor.PrincipalID, tc.wantPrincipal)
			assertStrPtr(t, "RoleSessionName", actor.RoleSessionName, tc.wantSession)
			assertStrPtr(t, "UserName", actor.UserName, tc.wantUserName)
		})
	}
}

func TestGuardDutyActorSessionIdentityOnlyActorIsKept(t *testing.T) {
	t.Parallel()

	f := guarddutytypes.Finding{
		Resource: &guarddutytypes.Resource{AccessKeyDetails: &guarddutytypes.AccessKeyDetails{
			PrincipalId: aws.String("AROA123456:alice@example.com"),
		}},
	}
	_, _, actor := guardDutyActionAndActor(f, "", "")
	if actor == nil {
		t.Fatal("actor = nil, want an actor carrying PrincipalID")
	}
	assertStrPtr(t, "PrincipalID", actor.PrincipalID, "AROA123456:alice@example.com")
}

func TestGuardDutyActorSessionIdentityIsBoundedAndSanitized(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", guardDutyMaxPrincipalRunes+50)
	f := accessKeyFinding(guarddutytypes.AccessKeyDetails{
		PrincipalId: aws.String("AROA\n123:" + long),
		UserName:    aws.String("role\x00name " + long),
		UserType:    aws.String("AssumedRole"),
	}, nil)
	_, _, actor := guardDutyActionAndActor(f, "aws", "123456789012")
	if actor == nil || actor.PrincipalID == nil || actor.RoleSessionName == nil || actor.UserName == nil {
		t.Fatalf("actor = %+v, want PrincipalID, RoleSessionName, UserName", actor)
	}
	for name, got := range map[string]string{
		"PrincipalID":     *actor.PrincipalID,
		"RoleSessionName": *actor.RoleSessionName,
		"UserName":        *actor.UserName,
	} {
		if len([]rune(got)) > guardDutyMaxPrincipalRunes {
			t.Fatalf("%s has %d runes, want <= %d", name, len([]rune(got)), guardDutyMaxPrincipalRunes)
		}
		if strings.ContainsAny(got, "\n\x00") {
			t.Fatalf("%s = %q contains control characters", name, got)
		}
	}
}

func assertStrPtr(t *testing.T, field string, got *string, want string) {
	t.Helper()
	if want == "" {
		if got != nil {
			t.Fatalf("%s = %q, want nil", field, *got)
		}
		return
	}
	if got == nil || *got != want {
		var gs string
		if got != nil {
			gs = *got
		}
		t.Fatalf("%s = %q, want %q", field, gs, want)
	}
}

func TestGuardDutySampleFlagFromAdditionalInfo(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		info *guarddutytypes.ServiceAdditionalInfo
		want *bool
	}{
		{"no additional info", nil, nil},
		{"empty value", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String("")}, nil},
		{"value without sample", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"threatListName":"x"}`)}, nil},
		{"malformed json", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{not json`)}, nil},
		{"non-object json", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`["sample"]`)}, nil},
		{"sample true bool", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"sample":true}`)}, aws.Bool(true)},
		{"sample true string", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"sample":"true"}`)}, aws.Bool(true)},
		{"sample true string mixed case", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"sample":" True "}`)}, aws.Bool(true)},
		{"sample false bool", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"sample":false}`)}, aws.Bool(false)},
		{"sample false string", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"sample":"false"}`)}, aws.Bool(false)},
		{"sample unrecognized value", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"sample":"maybe"}`)}, nil},
		{"sample number", &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"sample":1}`)}, nil},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := guarddutytypes.Finding{Service: &guarddutytypes.Service{AdditionalInfo: tc.info}}
			got := guardDutySampleFlag(f)
			switch {
			case tc.want == nil && got != nil:
				t.Fatalf("guardDutySampleFlag = %v, want nil", *got)
			case tc.want != nil && (got == nil || *got != *tc.want):
				t.Fatalf("guardDutySampleFlag = %v, want %v", got, *tc.want)
			}
		})
	}
	if got := guardDutySampleFlag(guarddutytypes.Finding{}); got != nil {
		t.Fatalf("guardDutySampleFlag(no service) = %v, want nil", *got)
	}
}

func TestMapGuardDutyFindingStampsIsSampleOnlyWhenReported(t *testing.T) {
	t.Parallel()

	identity := VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}
	ak := guarddutytypes.AccessKeyDetails{UserType: aws.String("IAMUser"), UserName: aws.String("dev-user")}

	sample, ok := mapGuardDutyFinding(accessKeyFinding(ak, &guarddutytypes.ServiceAdditionalInfo{Value: aws.String(`{"sample":true}`)}), "det-1", "us-east-1", identity)
	if !ok || sample.IsSample == nil || !*sample.IsSample {
		t.Fatalf("sample IsSample = %v (ok=%v), want true", sample.IsSample, ok)
	}
	realObs, ok := mapGuardDutyFinding(accessKeyFinding(ak, nil), "det-1", "us-east-1", identity)
	if !ok || realObs.IsSample != nil {
		t.Fatalf("realObs IsSample = %v (ok=%v), want nil", realObs.IsSample, ok)
	}
}

func TestGuardDutyRoleSessionNameIgnoresLeadingColon(t *testing.T) {
	t.Parallel()

	if got := guardDutyRoleSessionName(":foo", ""); got != "" {
		t.Fatalf("guardDutyRoleSessionName(\":foo\") = %q, want empty (no role id before the colon)", got)
	}
	if got := guardDutyRoleSessionName("AROA123:alice", ""); got != "alice" {
		t.Fatalf("guardDutyRoleSessionName(AROA123:alice) = %q, want alice", got)
	}
}
