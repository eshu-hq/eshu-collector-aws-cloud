// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"

	inspectortypes "github.com/aws/aws-sdk-go-v2/service/inspector2/types"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// TestInspector2SeverityEnumPinnedAtSixValues fails when the SDK adds a
// Severity value, so the emission label list is reviewed instead of silently
// missing a new tier.
func TestInspector2SeverityEnumPinnedAtSixValues(t *testing.T) {
	t.Parallel()

	var got []string
	for _, value := range inspectortypes.Severity("").Values() {
		got = append(got, string(value))
	}
	sort.Strings(got)
	want := []string{"CRITICAL", "HIGH", "INFORMATIONAL", "LOW", "MEDIUM", "UNTRIAGED"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("inspector2 Severity enum = %v, want exactly %v; review inspector2EmissionSeverityLabels before updating this pin", got, want)
	}
	for _, label := range inspector2EmissionSeverityLabels("INFORMATIONAL") {
		if label != "" {
			t.Fatalf("INFORMATIONAL must omit the severity criterion, got label %q", label)
		}
	}
	if got := strings.Join(inspector2EmissionSeverityLabels("LOW"), ","); got != "CRITICAL,HIGH,MEDIUM,LOW" {
		t.Fatalf("labels at LOW = %s", got)
	}
}

// TestInspector2ThrottledEmissionPageRetriesOnceWithoutDoubleCharge proves a
// throttle on a later emission stream fails the read as a throttled error, the
// end-of-pass retry repeats it once, and the retry returns the same findings
// as an unthrottled run: no claim budget charged for the failed attempt, no
// duplicate finding, no warning.
func TestInspector2ThrottledEmissionPageRetriesOnceWithoutDoubleCharge(t *testing.T) {
	t.Parallel()

	const ec2 = "AWS_EC2_INSTANCE"
	doc := strings.ReplaceAll(stubFindingsDoc(
		stubFindingJSON("f-crit", "CRITICAL", 9.5, ec2),
		stubFindingJSON("f-high", "HIGH", 8.5, ec2),
	), "111122223333", "123456789012")
	run := func(throttle bool) (Outcome, int) {
		stub := newInspector2CriteriaStub(t, doc, 100)
		throttledHigh := 0
		stub.fail = func(call inspector2StubCall, _ int) (int, string, bool) {
			if call.resourceType == ec2 && call.severity == "HIGH" && call.token == "" {
				throttledHigh++
				return http.StatusTooManyRequests, "ThrottlingException", throttle && throttledHigh == 1
			}
			return 0, "", false
		}
		cfg := stubAWSConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/status/batch/get":
				serveJSON(t, `{"accounts":[{"accountId":"123456789012","state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"}}}]}`)(w, r)
			case "/findings/aggregation/list":
				serveJSON(t, `{"aggregationType":"ACCOUNT","responses":[]}`)(w, r)
			case "/coverage/list":
				serveJSON(t, `{"coveredResources":[]}`)(w, r)
			case "/findings/list":
				body := map[string]any{}
				mustDecodeJSON(t, r, &body)
				stub.handle(w, r, body)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		config := Config{
			AccountID: "123456789012", Regions: []string{"us-east-1"}, Services: []string{"inspector2"},
			Limits: collector.DefaultResourceUse(), Retry: RetryConfig{MaxAttempts: 1},
			Inspector2Findings: Inspector2FindingsConfig{MaxFindings: 2, ResourceTypes: []string{ec2}},
		}
		outcome, err := findingRetryCollector(cfg).CollectReport(t.Context(), config)
		if err != nil {
			t.Fatalf("CollectReport(throttle=%v) error = %v", throttle, err)
		}
		highStarts := 0
		for _, call := range stub.emissionCalls() {
			if call.severity == "HIGH" && call.token == "" {
				highStarts++
			}
		}
		return outcome, highStarts
	}
	baseline, baselineStarts := run(false)
	got, starts := run(true)
	if baselineStarts != 1 || starts != 2 {
		t.Fatalf("EC2/HIGH stream starts baseline=%d throttled=%d, want 1 and 2 (first attempt plus one end-of-pass retry)", baselineStarts, starts)
	}
	ids := func(o Outcome) []string {
		var out []string
		for _, f := range o.SecurityFindings {
			out = append(out, f.FindingID)
		}
		sort.Strings(out)
		return out
	}
	if want := 2; len(ids(baseline)) != want {
		t.Fatalf("baseline findings = %v, want %d", ids(baseline), want)
	}
	if !reflect.DeepEqual(ids(got), ids(baseline)) {
		t.Fatalf("retried findings = %v, want the unthrottled run's %v (no double charge, no duplicates)", ids(got), ids(baseline))
	}
	if len(got.WarningObservations) != 0 {
		t.Fatalf("warnings = %+v, want none after the retry recovered", got.WarningObservations)
	}
}
