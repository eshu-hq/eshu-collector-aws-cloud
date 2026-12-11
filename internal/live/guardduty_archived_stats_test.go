// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"net/http"
	"testing"

	awsguardduty "github.com/aws/aws-sdk-go-v2/service/guardduty"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// archivedStatsStub answers GetFindingsStatistics with status and body, and
// records whether the request carried the accountId criterion.
func archivedStatsStub(t *testing.T, status int, errorType, body string, sawAccount *bool) *awsguardduty.Client {
	t.Helper()
	cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/detector/det-1/findings/statistics" {
			t.Errorf("unexpected guardduty request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req map[string]any
		mustDecodeJSON(t, r, &req)
		has := false
		if criteria, ok := req["findingCriteria"].(map[string]any); ok {
			if criterion, ok := criteria["criterion"].(map[string]any); ok {
				_, has = criterion["accountId"]
			}
		}
		*sawAccount = has
		w.Header().Set("Content-Type", "application/json")
		if errorType != "" {
			w.Header().Set("X-Amzn-Errortype", errorType)
		}
		w.WriteHeader(status)
		if _, err := w.Write([]byte(body)); err != nil {
			t.Errorf("write stub response: %v", err)
		}
	}))
	return awsguardduty.NewFromConfig(cfg)
}

// TestGuardDutyArchivedCountsDegradeWhenAccountCriterionRejected proves that a
// BadRequestException from GetFindingsStatistics, sent with the claim-account
// criterion that AWS documents only for ListFindings, degrades to one warning
// with no archived count. It never fails the GuardDuty read and never falls
// back to an unscoped count that would include member accounts.
func TestGuardDutyArchivedCountsDegradeWhenAccountCriterionRejected(t *testing.T) {
	t.Parallel()
	var sawAccount bool
	client := archivedStatsStub(t, http.StatusBadRequest, "BadRequestException",
		`{"message":"The request is rejected because an invalid or out-of-range value is specified as an input parameter.","__type":"BadRequestException"}`, &sawAccount)

	counts, total, available, denials, err := guardDutyArchivedFindingCounts(context.Background(), client, "det-1", "123456789012")
	if err != nil {
		t.Fatalf("error = %v, want degraded warning", err)
	}
	if !sawAccount {
		t.Fatal("request lacked the accountId criterion")
	}
	if counts != nil || total != 0 || available {
		t.Fatalf("counts=%v total=%d available=%v, want no archived count", counts, total, available)
	}
	if len(denials) != 1 {
		t.Fatalf("denials = %d, want 1", len(denials))
	}
	d := denials[0]
	if d.operation != "GetFindingsStatistics" || d.effect != "guardduty-archived-statistics-rejected" ||
		d.warningKind != awsv1.WarningKindLoaderFailed || d.errorClass != awsv1.ErrorClassLoaderError ||
		d.attributes["error_code"] != "BadRequestException" || d.attributes["criterion"] != "accountId" {
		t.Fatalf("denial = %+v", d)
	}
}

// TestGuardDutyArchivedCountsFailOtherwise pins the cases that still fail the
// read: a BadRequestException when no account criterion was sent (the claim
// account is blank), and a server error with the criterion.
func TestGuardDutyArchivedCountsFailOtherwise(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, account, errorType string
		status                   int
		wantCriterion            bool
	}{
		{"bad request without account criterion", "", "BadRequestException", http.StatusBadRequest, false},
		{"server error with account criterion", "123456789012", "InternalServerErrorException", http.StatusInternalServerError, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var sawAccount bool
			client := archivedStatsStub(t, tc.status, tc.errorType, `{"message":"no","__type":"`+tc.errorType+`"}`, &sawAccount)
			_, _, _, denials, err := guardDutyArchivedFindingCounts(context.Background(), client, "det-1", tc.account)
			if err == nil || len(denials) != 0 {
				t.Fatalf("err=%v denials=%v, want an error and no denial", err, denials)
			}
			if sawAccount != tc.wantCriterion {
				t.Fatalf("accountId criterion sent = %v, want %v", sawAccount, tc.wantCriterion)
			}
		})
	}
}
