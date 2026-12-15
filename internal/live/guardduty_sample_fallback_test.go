// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// gdFindingJSON returns the shared sample or real finding fixture under a new
// id so a stub can serve many distinct findings.
func gdFindingJSON(sample bool, id string) string {
	base, oldID := realFindingJSON, "f-real"
	if sample {
		base, oldID = sampleFindingJSON, "f-sample"
	}
	return strings.ReplaceAll(base, oldID, id)
}

// gdStub serves one GuardDuty detector per name. list answers a ListFindings
// call and receives the request's token and whether it carried the sample
// criterion; getBody answers GetFindings for the requested ids.
type gdStub struct {
	mu       sync.Mutex
	detector []string
	list     func(w http.ResponseWriter, detector, token string, hasSample bool)
	listN    map[string]int
	getN     map[string]int
}

func (s *gdStub) handler(t *testing.T) http.Handler {
	t.Helper()
	s.listN = map[string]int{}
	s.getN = map[string]int{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case r.Method == http.MethodGet && path == "/detector":
			serveJSON(t, `{"detectorIds":["`+strings.Join(s.detector, `","`)+`"]}`)(w, r)
		case r.Method == http.MethodGet && strings.HasSuffix(path, "/publishingDestination"):
			serveJSON(t, `{"destinations":[]}`)(w, r)
		case r.Method == http.MethodGet && strings.HasPrefix(path, "/detector/"):
			serveJSON(t, `{"status":"ENABLED"}`)(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/findings/statistics"):
			serveJSON(t, `{"findingStatistics":{"groupedByFindingType":[]}}`)(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/findings/get"):
			var body struct {
				FindingIds []string `json:"findingIds"`
			}
			mustDecodeJSON(t, r, &body)
			detector := strings.Split(strings.TrimPrefix(path, "/detector/"), "/")[0]
			s.mu.Lock()
			s.getN[detector]++
			s.mu.Unlock()
			items := make([]string, 0, len(body.FindingIds))
			for _, id := range body.FindingIds {
				items = append(items, gdFindingJSON(strings.HasPrefix(id, "f-sample") || strings.HasPrefix(id, "s-"), id))
			}
			serveJSON(t, `{"findings":[`+strings.Join(items, ",")+`]}`)(w, r)
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/findings"):
			var body struct {
				FindingCriteria struct {
					Criterion map[string]any `json:"criterion"`
				} `json:"findingCriteria"`
				NextToken string `json:"nextToken"`
			}
			mustDecodeJSON(t, r, &body)
			detector := strings.Split(strings.TrimPrefix(path, "/detector/"), "/")[0]
			s.mu.Lock()
			s.listN[detector]++
			s.mu.Unlock()
			_, hasSample := body.FindingCriteria.Criterion[sampleCriterionKey]
			s.list(w, detector, body.NextToken, hasSample)
		default:
			t.Errorf("unexpected request %s %s", r.Method, path)
			w.WriteHeader(http.StatusBadRequest)
		}
	})
}

func runGuardDutyStub(t *testing.T, stub *gdStub, cfg GuardDutyFindingsConfig) Outcome {
	t.Helper()
	awsCfg := stubAWSConfig(t, stub.handler(t))
	reader := Collector{
		LoadConfig: func(context.Context, string) (aws.Config, error) { return awsCfg, nil },
		VerifyIdentity: func(context.Context, aws.Config) (VerifiedIdentity, error) {
			return VerifiedIdentity{AccountID: "123456789012", Partition: "aws"}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 8, 18, 0, 0, 0, time.UTC) },
	}
	outcome, err := reader.CollectReport(context.Background(), Config{
		AccountID:         "123456789012",
		Regions:           []string{"us-east-1"},
		Services:          []string{"guardduty"},
		Limits:            collector.DefaultResourceUse(),
		GuardDutyFindings: cfg,
	})
	if err != nil {
		t.Fatalf("CollectReport() error = %v", err)
	}
	return outcome
}

func warningEffects(outcome Outcome) []string {
	var effects []string
	for _, w := range outcome.WarningObservations {
		if effect, ok := w.Attributes["effect"].(string); ok {
			effects = append(effects, effect)
		}
	}
	return effects
}

func findingIDs(outcome Outcome) []string {
	var ids []string
	for _, f := range outcome.SecurityFindings {
		ids = append(ids, f.FindingID)
	}
	return ids
}

func assertIDs(t *testing.T, got []string, want ...string) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("finding ids = %v, want %v", got, want)
	}
}

func assertNoEffect(t *testing.T, outcome Outcome, effect string) {
	t.Helper()
	for _, got := range warningEffects(outcome) {
		if got == effect {
			t.Fatalf("unexpected %s warning: %+v", effect, outcome.WarningObservations)
		}
	}
}

// TestGuardDutyBadRequestOnSampleCriterionFallsBackToClientSideDrop proves a
// ListFindings BadRequestException on the sample criterion does not fail the
// region: the collector retries without it and drops samples client-side.
func TestGuardDutyBadRequestOnSampleCriterionFallsBackToClientSideDrop(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var withSample, withoutSample int
	stub := &gdStub{detector: []string{"det-s"}}
	stub.list = func(w http.ResponseWriter, _, _ string, hasSample bool) {
		mu.Lock()
		defer mu.Unlock()
		if hasSample {
			withSample++
			serveJSONError(t, w, http.StatusBadRequest, "BadRequestException")
			return
		}
		withoutSample++
		serveJSON(t, `{"findingIds":["f-sample","f-real"]}`)(w, nil)
	}
	outcome := runGuardDutyStub(t, stub, GuardDutyFindingsConfig{MaxFindings: 10})

	assertIDs(t, findingIDs(outcome), "f-real")
	assertNoEffect(t, outcome, "guardduty-findings-cap-truncated")
	if withSample != 1 || withoutSample != 1 {
		t.Fatalf("ListFindings calls with/without sample criterion = %d/%d, want 1/1", withSample, withoutSample)
	}
}

// TestGuardDutySampleOnFirstPageDoesNotBurnSingleDetectorCap proves a sample
// that survives the server filter is dropped before it counts toward the
// per-detector cap, so the real finding on page two is collected without a
// false truncation warning.
func TestGuardDutySampleOnFirstPageDoesNotBurnSingleDetectorCap(t *testing.T) {
	t.Parallel()

	for name, reject := range map[string]bool{"server ignores filter": false, "server rejects filter": true} {
		reject := reject
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stub := &gdStub{detector: []string{"det-s"}}
			stub.list = func(w http.ResponseWriter, _, token string, hasSample bool) {
				switch {
				case reject && hasSample:
					serveJSONError(t, w, http.StatusBadRequest, "BadRequestException")
				case token == "":
					serveJSON(t, `{"findingIds":["f-sample"],"nextToken":"p2"}`)(w, nil)
				case token == "p2":
					serveJSON(t, `{"findingIds":["f-real"]}`)(w, nil)
				default:
					t.Errorf("unexpected token %q", token)
					w.WriteHeader(http.StatusBadRequest)
				}
			}
			outcome := runGuardDutyStub(t, stub, GuardDutyFindingsConfig{MaxFindings: 1})

			assertIDs(t, findingIDs(outcome), "f-real")
			assertNoEffect(t, outcome, "guardduty-findings-cap-truncated")
			if got := stub.getN["det-s"]; got != 2 {
				t.Fatalf("GetFindings calls = %d, want 2 (one per ListFindings page)", got)
			}
		})
	}
}

// TestGuardDutyRealFindingsStillTruncateAtDetectorCap keeps the cap honest: a
// second real finding past the cap still reports truncation.
func TestGuardDutyRealFindingsStillTruncateAtDetectorCap(t *testing.T) {
	t.Parallel()

	stub := &gdStub{detector: []string{"det-s"}}
	stub.list = func(w http.ResponseWriter, _, _ string, _ bool) {
		serveJSON(t, `{"findingIds":["f-sample","f-real","f-real-2"]}`)(w, nil)
	}
	outcome := runGuardDutyStub(t, stub, GuardDutyFindingsConfig{MaxFindings: 1})

	assertIDs(t, findingIDs(outcome), "f-real")
	if effects := warningEffects(outcome); len(effects) != 1 || effects[0] != "guardduty-findings-cap-truncated" {
		t.Fatalf("warning effects = %v, want one guardduty-findings-cap-truncated", effects)
	}
}

// TestGuardDutyExhaustedBudgetProbeIgnoresSamplesAfterFallback covers the
// probe a detector runs once the claim budget is spent: after the sample
// criterion is rejected, a detector holding only samples must not report a
// cap truncation, while one holding a real finding on a later page must.
func TestGuardDutyExhaustedBudgetProbeIgnoresSamplesAfterFallback(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		secondPage    string
		wantTruncated bool
	}{
		"only samples":         {secondPage: `{"findingIds":["f-sample-2"]}`, wantTruncated: false},
		"real behind a sample": {secondPage: `{"findingIds":["f-real-2"]}`, wantTruncated: true},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stub := &gdStub{detector: []string{"det-1", "det-2"}}
			stub.list = func(w http.ResponseWriter, detector, token string, hasSample bool) {
				switch {
				case detector == "det-1":
					serveJSON(t, `{"findingIds":["f-real"]}`)(w, nil)
				case hasSample:
					serveJSONError(t, w, http.StatusBadRequest, "BadRequestException")
				case token == "":
					serveJSON(t, `{"findingIds":["f-sample"],"nextToken":"p2"}`)(w, nil)
				default:
					serveJSON(t, tc.secondPage)(w, nil)
				}
			}
			outcome := runGuardDutyStub(t, stub, GuardDutyFindingsConfig{MaxFindings: 1})

			assertIDs(t, findingIDs(outcome), "f-real")
			truncated := false
			for _, effect := range warningEffects(outcome) {
				truncated = truncated || effect == "guardduty-findings-cap-truncated"
			}
			if truncated != tc.wantTruncated {
				t.Fatalf("cap-truncated = %v, want %v (effects %v)", truncated, tc.wantTruncated, warningEffects(outcome))
			}
		})
	}
}

// TestGuardDutyAllSampleDetectorStopsAtSkipBound proves a detector that only
// holds samples cannot spin: the read stops at the batch bound and says so.
func TestGuardDutyAllSampleDetectorStopsAtSkipBound(t *testing.T) {
	t.Parallel()

	stub := &gdStub{detector: []string{"det-s"}}
	stub.list = func(w http.ResponseWriter, detector, token string, _ bool) {
		next := 1
		if token != "" {
			if _, err := fmt.Sscanf(token, "t%d", &next); err != nil {
				t.Errorf("bad token %q", token)
			}
			next++
		}
		serveJSON(t, fmt.Sprintf(`{"findingIds":["s-%d"],"nextToken":"t%d"}`, next, next))(w, nil)
	}
	outcome := runGuardDutyStub(t, stub, GuardDutyFindingsConfig{MaxFindings: 5})

	if len(outcome.SecurityFindings) != 0 {
		t.Fatalf("findings = %v, want none", findingIDs(outcome))
	}
	effects := warningEffects(outcome)
	if len(effects) != 1 || effects[0] != "guardduty-sample-skip-truncated" {
		t.Fatalf("warning effects = %v, want one guardduty-sample-skip-truncated", effects)
	}
	if got := stub.listN["det-s"]; got != guardDutyMaxSampleSkipPages {
		t.Fatalf("ListFindings calls = %d, want %d", got, guardDutyMaxSampleSkipPages)
	}
}
