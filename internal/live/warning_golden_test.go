// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// warningGolden is the committed aws_warning fact a degraded service emits.
// Core pins the same JSON, so a drift in any contract field fails both sides.
type warningGolden struct {
	Input struct {
		AccountID           string `json:"account_id"`
		Region              string `json:"region"`
		Service             string `json:"service"`
		ScopeID             string `json:"scope_id"`
		GenerationID        string `json:"generation_id"`
		CollectorInstanceID string `json:"collector_instance_id"`
		ClaimToken          string `json:"claim_token"`
		ObservedAt          string `json:"observed_at"`
		SourceURI           string `json:"source_uri"`
	} `json:"input"`
	Expected struct {
		Kind           string         `json:"kind"`
		SchemaVersion  string         `json:"schema_version"`
		StableKey      string         `json:"stable_key"`
		SourceRecordID string         `json:"source_record_id"`
		SourceURI      string         `json:"source_uri"`
		Payload        map[string]any `json:"payload"`
	} `json:"expected"`
}

func loadWarningGolden(t *testing.T, file string) warningGolden {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var golden warningGolden
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	return golden
}

// assertWarningMatchesGolden turns the emitted observation into the aws_warning
// fact under the golden's claim boundary and compares every contract field
// byte for byte (payload compared as canonical JSON).
func assertWarningMatchesGolden(t *testing.T, got collector.WarningObservation, golden warningGolden) {
	t.Helper()
	observedAt, err := time.Parse(time.RFC3339, golden.Input.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	got.Boundary.AccountID = golden.Input.AccountID
	got.Boundary.ScopeID = golden.Input.ScopeID
	got.Boundary.GenerationID = golden.Input.GenerationID
	got.Boundary.CollectorInstanceID = golden.Input.CollectorInstanceID
	got.Boundary.ClaimToken = golden.Input.ClaimToken
	got.Boundary.ObservedAt = observedAt
	got.SourceURI = golden.Input.SourceURI
	fact, err := collector.NewWarningFact(got)
	if err != nil {
		t.Fatal(err)
	}
	gotPayload, err := json.Marshal(fact.Payload)
	if err != nil {
		t.Fatal(err)
	}
	wantPayload, err := json.Marshal(golden.Expected.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotPayload) != string(wantPayload) {
		t.Fatalf("warning payload drifted from golden\n got: %s\nwant: %s", gotPayload, wantPayload)
	}
	if fact.Kind != golden.Expected.Kind || fact.SchemaVersion != golden.Expected.SchemaVersion ||
		fact.StableKey != golden.Expected.StableKey || fact.SourceRef.RecordID != golden.Expected.SourceRecordID ||
		fact.SourceRef.URI != golden.Expected.SourceURI {
		t.Fatalf("warning identity = kind %s schema %s key %s record %s uri %s, golden %+v",
			fact.Kind, fact.SchemaVersion, fact.StableKey, fact.SourceRef.RecordID, fact.SourceRef.URI, golden.Expected)
	}
}

func onlyWarning(t *testing.T, outcome Outcome, service string) collector.WarningObservation {
	t.Helper()
	var matches []collector.WarningObservation
	for _, w := range outcome.WarningObservations {
		if w.Boundary.ServiceKind == service {
			matches = append(matches, w)
		}
	}
	if len(matches) != 1 {
		t.Fatalf("%s warnings = %+v, want exactly one", service, matches)
	}
	return matches[0]
}

// TestBudgetExhaustedWarningMatchesGolden pins the warning a service skipped
// for a spent claim budget emits.
func TestBudgetExhaustedWarningMatchesGolden(t *testing.T) {
	t.Parallel()

	golden := loadWarningGolden(t, "../../testdata/aws_warning_loader_failed_budget_exhausted.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The budget expires from inside the first read, so which service is
	// skipped never depends on a wall clock.
	slow := func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
		cancel()
		return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
	}
	outcome, err := retryPassCollector(map[string]Loader{
		"iam":        slow,
		"inspector2": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) { return nil, nil },
	}, nil).CollectReport(ctx, retryPassConfig("iam", "inspector2"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	assertWarningMatchesGolden(t, onlyWarning(t, outcome, golden.Input.Service), golden)
}

// TestThrottledWarningMatchesGolden pins the warning a service that stayed
// throttled through the end-of-pass retry emits.
func TestThrottledWarningMatchesGolden(t *testing.T) {
	t.Parallel()

	golden := loadWarningGolden(t, "../../testdata/aws_warning_loader_failed_throttled.json")
	insp := &flakyLoader{failures: []error{errThrottled, errThrottled}}
	outcome, err := retryPassCollector(map[string]Loader{
		"inspector2": insp.load,
		"iam": func(context.Context, aws.Config, VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{ID: "arn:role", Name: "role"}}, nil
		},
	}, nil).CollectReport(context.Background(), retryPassConfig("inspector2", "iam"))
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	assertWarningMatchesGolden(t, onlyWarning(t, outcome, golden.Input.Service), golden)
}

// TestPostureTruncatedWarningMatchesGolden pins the warning a posture read cut
// by the claim deadline emits. Core carries the region's prior posture rows on
// effect posture-truncated, so the shape is a cross-repo contract.
func TestPostureTruncatedWarningMatchesGolden(t *testing.T) {
	t.Parallel()

	golden := loadWarningGolden(t, "../../testdata/aws_warning_loader_failed_posture_truncated.json")
	ctx := newExpiringContext()
	defer ctx.expire()
	stub := newTailStub(t, func(w http.ResponseWriter, r *http.Request, call tailStubCall) bool {
		if call.kind != "posture" {
			return false
		}
		if call.n == 1 {
			serveJSON(t, findingsPage("p2", postureFindingJSON(t, "folded", "HIGH", "i-0folded")))(w, r)
			return true
		}
		ctx.expire()
		holdUntilClientGivesUp(r)
		return true
	})
	outcome, err := tailClaim{}.run(ctx, t, stub)
	if err != nil {
		t.Fatalf("CollectReport error = %v", err)
	}
	assertWarningMatchesGolden(t, onlyWarning(t, outcome, golden.Input.Service), golden)
}

// TestPostureCycleWarningMatchesGolden pins the warning one slice of a
// multi-claim posture cycle emits (#108). Core carries the region's
// unrefreshed posture on effect posture-truncated regardless of
// stop_reason, so the shape is a cross-repo contract.
func TestPostureCycleWarningMatchesGolden(t *testing.T) {
	t.Parallel()

	golden := loadWarningGolden(t, "../../testdata/aws_warning_loader_failed_posture_cycle.json")
	fleet := newCycleFleet()
	fleet.set("us-east-1", "AWS_EC2_INSTANCE", ec2IDs("i-", 9)...)
	limits := roomLimits(cycleBaseFacts(t, fleet, nil), 1, 3)
	outcome, _ := runCycleClaim(t, fleet, tailClaim{
		limits: limits, rotation: cycleRotation(t.TempDir(), "work-1"),
	})
	assertWarningMatchesGolden(t, onlyWarning(t, outcome, golden.Input.Service), golden)
}
