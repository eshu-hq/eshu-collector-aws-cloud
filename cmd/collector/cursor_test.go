// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

func cursorTestLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, nil))
}

func cursorTestResult(state sdk.ResultState, facts ...sdk.Fact) sdk.Result {
	return sdk.Result{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		State:           state,
		Claim:           demoClaim(),
		Generation:      sdk.Generation{ID: "generation-1", ObservedAt: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)},
		Facts:           facts,
		Statuses:        []sdk.Status{{Class: sdk.StatusComplete, FactCount: len(facts)}},
	}
}

func cursorTestFact(key, detail string) sdk.Fact {
	return sdk.Fact{
		Kind: collector.FactKindRecord, SchemaVersion: "1.0.0", StableKey: "record:" + key,
		SourceConfidence: sdk.SourceConfidenceObserved,
		SourceRef:        sdk.SourceRef{SourceSystem: collector.SourceSystem, ScopeID: "s", FactKey: "record:" + key, URI: "https://example.invalid/x#" + key},
		Payload:          map[string]any{"id": key, "detail": detail},
	}
}

func matchingCursor(t *testing.T, result sdk.Result, fingerprint string, fullAt time.Time) hostCursor {
	t.Helper()
	digest, err := collector.ScopeCursorDigest(result.Facts)
	if err != nil {
		t.Fatal(err)
	}
	return hostCursor{found: true, state: scopecursor.State{
		CursorValue: digest,
		Metadata:    scopecursor.NewMetadata(fingerprint, collector.ScopeCursorDigestVersion, fullAt, nil),
	}}
}

// A clean complete result whose digest equals a guarded fresh cursor is
// unchanged with zero facts and no cursor; anything else clean advances.
func TestApplyHostCursorCleanDecisions(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	clean := cursorTestResult(sdk.ResultComplete, cursorTestFact("a", "one"))
	digest, err := collector.ScopeCursorDigest(clean.Facts)
	if err != nil {
		t.Fatal(err)
	}
	fresh := matchingCursor(t, clean, "fp", now.Add(-time.Hour))

	var stderr bytes.Buffer
	out, update := applyHostCursor(context.Background(), clean, fresh, "fp", now, cursorTestLogger(&stderr))
	if out.State != sdk.ResultUnchanged || len(out.Facts) != 0 || update != nil {
		t.Fatalf("matching cursor = %s, %d facts, cursor %+v; want unchanged, 0 facts, no cursor", out.State, len(out.Facts), update)
	}
	if !strings.Contains(stderr.String(), `"cursor_decision":"unchanged"`) {
		t.Fatalf("stderr = %q, want unchanged decision", stderr.String())
	}

	stale := fresh
	stale.state.Metadata = scopecursor.NewMetadata("fp", collector.ScopeCursorDigestVersion, now.Add(-25*time.Hour), nil)
	oldVersion := fresh
	oldVersion.state.Metadata = scopecursor.NewMetadata("fp", "aws-cloud-cursor-v0", now.Add(-time.Hour), nil)
	moved := fresh
	moved.state.CursorValue = collector.ScopeCursorDigestVersion + ":other"
	cases := map[string]struct {
		cursor      hostCursor
		fingerprint string
		decision    string
	}{
		"miss":                {hostCursor{}, "fp", `"cursor_decision":"miss"`},
		"fingerprint changed": {fresh, "fp-2", `"cursor_decision":"miss","reason":"other"`},
		"digest version":      {oldVersion, "fp", `"cursor_decision":"miss","reason":"other"`},
		"backstop":            {stale, "fp", `"cursor_decision":"backstop_forced"`},
		"digest moved":        {moved, "fp", `"cursor_decision":"advanced"`},
	}
	for name, tc := range cases {
		stderr.Reset()
		out, update := applyHostCursor(context.Background(), clean, tc.cursor, tc.fingerprint, now, cursorTestLogger(&stderr))
		if out.State != sdk.ResultComplete || len(out.Facts) != 1 {
			t.Errorf("%s: result %s with %d facts, want full complete", name, out.State, len(out.Facts))
		}
		if update == nil || update.Hold || update.CursorValue != digest {
			t.Errorf("%s: cursor = %+v, want advance to %q", name, update, digest)
			continue
		}
		if !scopecursor.GuardMatch(scopecursor.State{Metadata: update.Metadata}, tc.fingerprint, collector.ScopeCursorDigestVersion) ||
			update.Metadata[scopecursor.MetaFullAt] != clean.Generation.ObservedAt.Format(time.RFC3339) {
			t.Errorf("%s: metadata = %v, want fresh guards with full_at at the observed generation", name, update.Metadata)
		}
		if !strings.Contains(stderr.String(), tc.decision) {
			t.Errorf("%s: stderr = %q, want %s", name, stderr.String(), tc.decision)
		}
	}
}

// Any result that commits but is not clean keeps every fact and advances
// the unconfirmed sentinel, never a hold and never unchanged, even when the
// stored cursor equals the digest of the degraded stream.
func TestApplyHostCursorDegradedAdvancesSentinel(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	fact := cursorTestFact("a", "one")
	partial := cursorTestResult(sdk.ResultPartial, fact)
	warningStatus := cursorTestResult(sdk.ResultComplete, fact)
	warningStatus.Statuses = append(warningStatus.Statuses, sdk.Status{Class: sdk.StatusWarning, WarningCount: 1})
	warningFact := cursorTestResult(sdk.ResultComplete, fact, sdk.Fact{Kind: collector.AWSKindWarning, StableKey: "w"})
	badPayload := cursorTestResult(sdk.ResultComplete, sdk.Fact{Kind: collector.AWSKindResource, StableKey: "r", Payload: map[string]any{"c": make(chan int)}})
	for name, result := range map[string]sdk.Result{
		"partial": partial, "warning status": warningStatus, "warning fact": warningFact, "unencodable": badPayload,
	} {
		cursor := hostCursor{found: true, state: scopecursor.State{
			CursorValue: "anything",
			Metadata:    scopecursor.NewMetadata("fp", collector.ScopeCursorDigestVersion, now, nil),
		}}
		if digest, err := collector.ScopeCursorDigest(result.Facts); err == nil {
			cursor.state.CursorValue = digest
		}
		var stderr bytes.Buffer
		out, update := applyHostCursor(context.Background(), result, cursor, "fp", now, cursorTestLogger(&stderr))
		if out.State == sdk.ResultUnchanged || len(out.Facts) != len(result.Facts) {
			t.Errorf("%s: result %s with %d facts, want the full degraded result", name, out.State, len(out.Facts))
		}
		if update == nil || update.Hold || update.CursorValue != collector.ScopeCursorUnconfirmed {
			t.Errorf("%s: cursor = %+v, want the unconfirmed sentinel advance", name, update)
		}
		if err := scopecursor.ValidateUpdate(update); err != nil {
			t.Errorf("%s: sentinel update invalid: %v", name, err)
		}
		if !strings.Contains(stderr.String(), `"cursor_decision":"advanced","reason":"other"`) {
			t.Errorf("%s: stderr = %q, want advanced with normalized reason", name, stderr.String())
		}
	}
}

// Retryable, terminal, and legacy previousDigest-unchanged results never
// carry a cursor; a malformed injection is logged and treated as a miss.
func TestApplyHostCursorNoCursorStates(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	for _, state := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal, sdk.ResultUnchanged} {
		var stderr bytes.Buffer
		out, update := applyHostCursor(context.Background(), cursorTestResult(state), hostCursor{}, "fp", now, cursorTestLogger(&stderr))
		if update != nil || out.State != state {
			t.Errorf("%s: cursor = %+v, state %s; want none and the state kept", state, update, out.State)
		}
	}
	var stderr bytes.Buffer
	_, update := applyHostCursor(context.Background(), cursorTestResult(sdk.ResultComplete), hostCursor{invalidReason: scopecursor.InvalidReasonNotObject}, "fp", now, cursorTestLogger(&stderr))
	if update == nil || update.Hold {
		t.Fatalf("malformed injection cursor = %+v, want a full-emit advance", update)
	}
	if !strings.Contains(stderr.String(), `"cursor_decision":"ignored_invalid","reason":"not_object"`) {
		t.Fatalf("stderr = %q, want ignored_invalid not_object", stderr.String())
	}
}

// The fingerprint is stable across allowlist order and per-claim identity,
// moves with evidence-shaping config, and never embeds secret material.
func TestCursorConfigFingerprint(t *testing.T) {
	t.Parallel()

	base := stdioPlan{liveMode: true, claim: demoClaim(), live: live.Config{
		AccountID: "111122223333", Regions: []string{"us-west-2", "us-east-1"}, Services: []string{"sqs", "iam"},
		SourceURI: "aws://111122223333", Limits: collector.DefaultResourceUse(),
		RoleARN: "arn:aws:iam::111122223333:role/eshu-reader", ExternalID: "external-secret-value",
		RedactionKeyEnv: "ESHU_AWS_REDACTION_KEY", PreviousDigest: "prev",
		ClaimRotation: live.ClaimRotationConfig{Scope: "s", Seed: "seed-1", WorkKey: "work-1"},
	}}
	fp := cursorConfigFingerprint(base)
	same := base
	same.live.Regions = []string{"us-east-1", "us-west-2", "us-east-1"}
	same.live.Services = []string{"iam", "sqs"}
	same.live.ExternalID = "rotated-external"
	same.live.PreviousDigest = "other"
	same.live.ClaimRotation = live.ClaimRotationConfig{Scope: "s", Seed: "seed-2", WorkKey: "work-2"}
	same.claim.GenerationID, same.claim.FencingToken, same.claim.Attempt = "generation-9", "fence-9", 3
	if got := cursorConfigFingerprint(same); got != fp {
		t.Fatalf("fingerprint moved with order/secret/per-claim identity: %q vs %q", got, fp)
	}
	for name, mutate := range map[string]func(*stdioPlan){
		"region":    func(p *stdioPlan) { p.live.Regions = []string{"us-east-1"} },
		"service":   func(p *stdioPlan) { p.live.Services = []string{"iam"} },
		"source":    func(p *stdioPlan) { p.live.SourceURI = "aws://111122223333/other" },
		"role":      func(p *stdioPlan) { p.live.RoleARN = "arn:aws:iam::111122223333:role/other" },
		"filter":    func(p *stdioPlan) { p.live.GuardDutyFindings.MaxFindings = 7 },
		"limits":    func(p *stdioPlan) { p.live.Limits.MaxRecordsPerClaim = 3 },
		"scope":     func(p *stdioPlan) { p.claim.Scope.ID = "other-scope" },
		"file mode": func(p *stdioPlan) { p.liveMode = false },
	} {
		changed := base
		changed.live.Regions = append([]string(nil), base.live.Regions...)
		mutate(&changed)
		if cursorConfigFingerprint(changed) == fp {
			t.Errorf("%s change left the fingerprint unchanged", name)
		}
	}
	encoded, err := json.Marshal(cursorFingerprintInputFor(base))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"external-secret-value", "eshu-reader", "seed-1", "work-1", "ESHU_AWS_REDACTION_KEY"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("fingerprint input carries %q", secret)
		}
	}
}

// Intermediate pages and retryable or terminal results never carry the
// cursor, whatever was computed before paging.
func TestFinalPageCursorGate(t *testing.T) {
	t.Parallel()

	update := &scopecursor.Update{CursorValue: "v"}
	complete := cursorTestResult(sdk.ResultComplete)
	if finalPageCursor(complete, &collector.ResultPage{More: true}, update) != nil {
		t.Fatal("intermediate page kept the cursor")
	}
	if finalPageCursor(complete, &collector.ResultPage{}, update) != update || finalPageCursor(complete, nil, update) != update {
		t.Fatal("final page dropped the cursor")
	}
	for _, state := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal} {
		if finalPageCursor(cursorTestResult(state), nil, update) != nil {
			t.Fatalf("%s result kept the cursor", state)
		}
	}
}
