// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

// cursorHost models the host's stored scope cursor row: a non-hold cursor
// advances it (CompareAndAdvance), and a result with no cursor leaves it
// (TouchUnchanged or no writer), exactly as extensionhost arms writers.
type cursorHost struct {
	stored *scopecursor.Update
}

func (h *cursorHost) inject(config map[string]any) map[string]any {
	if h.stored == nil {
		return config
	}
	metadata := map[string]any{}
	for k, v := range h.stored.Metadata {
		metadata[k] = v
	}
	config[scopecursor.HostConfigKey] = map[string]any{
		"cursor_value": h.stored.CursorValue, "metadata": metadata,
		"cas_version": 1, "updated_at": time.Now().UTC().Format(time.RFC3339Nano),
	}
	return config
}

func (h *cursorHost) commit(t *testing.T, decoded stdioPagedResult) {
	t.Helper()
	if decoded.Cursor == nil {
		return
	}
	if decoded.Cursor.Hold {
		t.Fatalf("satellite emitted hold on a committed %s result; ruling forbids it", decoded.State)
	}
	h.stored = decoded.Cursor
}

func cursorClaim() sdk.Claim {
	return sdk.Claim{Scope: sdk.Scope{ID: "component:aws-cloud-primary", Kind: "component"}, InstanceID: "aws-cloud-primary"}
}

// writeReport writes a source document for one file-mode claim.
func writeReport(t *testing.T, records ...map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"source": "dev.eshu.template.source", "records": records})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fileCursorClaim(t *testing.T, host *cursorHost, protocol, input string, extra map[string]any) (stdioPagedResult, string) {
	t.Helper()
	config := stdioFileConfig(t, extra)
	config["source"] = map[string]any{"input": input}
	decoded, stderr := runStdio(t, sdkRequest{ProtocolVersion: protocol, Claim: cursorClaim(), Config: host.inject(config)})
	host.commit(t, decoded)
	return decoded, stderr
}

var (
	recordA = map[string]any{"id": "rec-1", "name": "alpha", "detail": "first"}
	recordB = map[string]any{"id": "rec-2", "name": "beta", "detail": "second"}
)

// First clean claim arms the cursor; the second identical claim is
// unchanged with zero facts and no cursor; a content change on the same key,
// a deletion, a fingerprint change, a digest_version change, and an expired
// full_at each force a full emit.
func TestStdioCursorFileModeLifecycle(t *testing.T) {
	t.Parallel()

	for _, protocol := range []string{sdk.ProtocolVersionV1Alpha1, collector.ProtocolVersionV1Alpha3} {
		host := &cursorHost{}
		input := writeReport(t, recordA, recordB)
		first, stderr := fileCursorClaim(t, host, protocol, input, nil)
		if first.State != sdk.ResultComplete || len(first.Facts) == 0 || first.Cursor == nil {
			t.Fatalf("%s first claim = %s, %d facts, cursor %+v; want complete with cursor", protocol, first.State, len(first.Facts), first.Cursor)
		}
		if !strings.HasPrefix(first.Cursor.CursorValue, collector.ScopeCursorDigestVersion+":") ||
			first.Cursor.Metadata[scopecursor.MetaDigestVersion] != collector.ScopeCursorDigestVersion {
			t.Fatalf("%s first cursor = %+v, want a real digest with guards", protocol, first.Cursor)
		}
		if !strings.Contains(stderr, `"cursor_decision":"miss"`) {
			t.Fatalf("%s first stderr = %q, want miss", protocol, stderr)
		}
		armed := *first.Cursor

		second, stderr := fileCursorClaim(t, host, protocol, input, nil)
		if second.State != sdk.ResultUnchanged || len(second.Facts) != 0 || second.Cursor != nil {
			t.Fatalf("%s second claim = %s, %d facts, cursor %+v; want unchanged, 0 facts, no cursor", protocol, second.State, len(second.Facts), second.Cursor)
		}
		if !strings.Contains(stderr, `"cursor_decision":"unchanged"`) || host.stored.Metadata[scopecursor.MetaFullAt] != armed.Metadata[scopecursor.MetaFullAt] {
			t.Fatalf("%s unchanged must keep the stored full_at: stderr %q stored %+v", protocol, stderr, host.stored)
		}

		changed := map[string]any{"id": "rec-1", "name": "alpha", "detail": "first-edited"}
		for name, step := range map[string]struct {
			input string
			extra map[string]any
			edit  func(*scopecursor.Update)
		}{
			"same-key change": {input: writeReport(t, changed, recordB)},
			"deletion":        {input: writeReport(t, recordB)},
			"fingerprint":     {input: input, extra: map[string]any{"limits": map[string]any{"maxRecordsPerClaim": float64(50)}}},
			"digest version": {input: input, edit: func(u *scopecursor.Update) {
				u.Metadata = scopecursor.NewMetadata(u.Metadata[scopecursor.MetaConfigFingerprint], "aws-cloud-cursor-v0", time.Now(), nil)
			}},
			"backstop": {input: input, edit: func(u *scopecursor.Update) {
				u.Metadata = scopecursor.NewMetadata(u.Metadata[scopecursor.MetaConfigFingerprint], collector.ScopeCursorDigestVersion, time.Now().Add(-25*time.Hour), nil)
			}},
		} {
			stored := armed
			stored.Metadata = map[string]string{}
			for k, v := range armed.Metadata {
				stored.Metadata[k] = v
			}
			if step.edit != nil {
				step.edit(&stored)
			}
			host.stored = &stored
			out, _ := fileCursorClaim(t, host, protocol, step.input, step.extra)
			if out.State != sdk.ResultComplete || len(out.Facts) == 0 || out.Cursor == nil || out.Cursor.Hold {
				t.Errorf("%s %s: %s with %d facts, cursor %+v; want a full emit with an advance", protocol, name, out.State, len(out.Facts), out.Cursor)
			}
		}
	}
}

// A malformed or oversized injection never fails the claim: it is logged as
// ignored_invalid and the claim runs a full scan that re-arms the cursor.
func TestStdioCursorMalformedInjectionFailsOpen(t *testing.T) {
	t.Parallel()

	for reason, value := range map[string]any{
		scopecursor.InvalidReasonNotObject:       "not-an-object",
		scopecursor.InvalidReasonDecodeFailed:    map[string]any{"cursor_value": "v", "surprise": true},
		scopecursor.InvalidReasonBoundsExceeded:  map[string]any{"cursor_value": strings.Repeat("x", scopecursor.MaxCursorValueBytes+1)},
		scopecursor.InvalidReasonInvalidTime:     map[string]any{"cursor_value": "v", "updated_at": "yesterday"},
		scopecursor.InvalidReasonInvalidMetadata: map[string]any{"cursor_value": "v", "metadata": map[string]any{"": "empty-key"}},
	} {
		config := stdioFileConfig(t, map[string]any{scopecursor.HostConfigKey: value})
		decoded, stderr := runStdio(t, sdkRequest{ProtocolVersion: sdk.ProtocolVersionV1Alpha1, Claim: cursorClaim(), Config: config})
		if decoded.State != sdk.ResultComplete || len(decoded.Facts) == 0 || decoded.Cursor == nil {
			t.Errorf("%s: %s with %d facts, cursor %+v; want a full complete emit", reason, decoded.State, len(decoded.Facts), decoded.Cursor)
		}
		if !strings.Contains(stderr, `"cursor_decision":"ignored_invalid"`) || !strings.Contains(stderr, `"reason":"`+reason+`"`) {
			t.Errorf("%s: stderr = %q, want ignored_invalid with the reason", reason, stderr)
		}
	}
}

// freshness.previousDigest keeps working without a host cursor (unchanged,
// no cursor, legacy bytes); with a valid host cursor it is bypassed, so the
// cursor's fingerprint guard and backstop govern instead.
func TestStdioCursorPreviousDigestPrecedence(t *testing.T) {
	t.Parallel()

	previous := "snapshot:" + collector.Digest(collector.Report{
		Source: "dev.eshu.template.source",
		Records: []collector.Record{
			{ID: "rec-1", Name: "alpha", Detail: "first record"},
			{ID: "rec-2", Name: "beta", Detail: "second record"},
		},
	})
	hint := map[string]any{"freshness": map[string]any{"previousDigest": previous}}
	var stdin bytes.Buffer
	if err := json.NewEncoder(&stdin).Encode(sdkRequest{ProtocolVersion: sdk.ProtocolVersionV1Alpha1, Claim: cursorClaim(), Config: stdioFileConfig(t, hint)}); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--sdk-stdio"}, &stdin, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	var legacy sdk.Result
	if err := json.Unmarshal(stdout.Bytes(), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.State != sdk.ResultUnchanged || strings.Contains(stdout.String(), `"cursor"`) {
		t.Fatalf("previousDigest alone = %s, stdout %s; want legacy unchanged with no cursor", legacy.State, stdout.String())
	}
	want, err := json.MarshalIndent(legacy, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if stdout.String() != string(want)+"\n" {
		t.Fatalf("previousDigest stdout moved from the legacy indented shape:\n%s", stdout.String())
	}

	guarded := stdioFileConfig(t, hint)
	guarded[scopecursor.HostConfigKey] = map[string]any{"cursor_value": "stale", "metadata": map[string]any{
		scopecursor.MetaConfigFingerprint: "other", scopecursor.MetaDigestVersion: collector.ScopeCursorDigestVersion,
		scopecursor.MetaFullAt: time.Now().UTC().Format(time.RFC3339),
	}}
	decoded, _ := runStdio(t, sdkRequest{ProtocolVersion: sdk.ProtocolVersionV1Alpha1, Claim: cursorClaim(), Config: guarded})
	if decoded.State != sdk.ResultComplete || decoded.Cursor == nil {
		t.Fatalf("hint + valid cursor = %s, cursor %+v; want the hint bypassed and a full emit", decoded.State, decoded.Cursor)
	}
}

// A paged v1alpha3 walk carries the cursor on its final page only, and
// that cursor is the one a single-shot claim of the same input computes.
func TestStdioCursorPagedWalkFinalPageOnly(t *testing.T) {
	t.Parallel()

	single, _ := runStdio(t, sdkRequest{ProtocolVersion: sdk.ProtocolVersionV1Alpha1, Claim: cursorClaim(), Config: stdioFileConfig(t, nil)})
	maxSingle, total := 0, 0
	for _, fact := range single.Facts {
		size, err := collector.FactWireBytes(fact)
		if err != nil {
			t.Fatal(err)
		}
		total += size
		maxSingle = max(maxSingle, size)
	}
	dir := t.TempDir()
	walk := func(cursor string) stdioPagedResult {
		config := stdioFileConfig(t, map[string]any{
			"limits":   map[string]any{"maxPageBytes": float64(maxSingle + (total-maxSingle)/2)},
			"snapshot": map[string]any{"dir": dir},
		})
		request := sdkRequest{ProtocolVersion: collector.ProtocolVersionV1Alpha3, Claim: cursorClaim(), Config: config}
		if cursor != "" {
			request.Continuation = &collector.PageContinuation{Cursor: cursor}
		}
		decoded, _ := runStdio(t, request)
		return decoded
	}
	page := walk("")
	if page.Page == nil || !page.Page.More || page.Cursor != nil {
		t.Fatalf("page zero = %+v cursor %+v; want a continuation with no cursor", page.Page, page.Cursor)
	}
	for i := 0; page.Page.More; i++ {
		if i > 10 {
			t.Fatal("walk did not finish")
		}
		page = walk(page.Page.Cursor)
		if page.Page.More && page.Cursor != nil {
			t.Fatalf("intermediate page %d carries cursor %+v", page.Page.PageIndex, page.Cursor)
		}
	}
	if page.Cursor == nil || page.Cursor.CursorValue != single.Cursor.CursorValue {
		t.Fatalf("final page cursor = %+v, want the single-shot digest %q", page.Cursor, single.Cursor.CursorValue)
	}
}

// A budget-terminal claim and a page-budget terminal never carry a cursor.
func TestStdioCursorTerminalCarriesNone(t *testing.T) {
	t.Parallel()

	for name, extra := range map[string]map[string]any{
		"record budget": {"limits": map[string]any{"maxRecordsPerClaim": float64(1)}},
		"page budget":   {"limits": map[string]any{"maxPageBytes": float64(16)}},
	} {
		protocol := sdk.ProtocolVersionV1Alpha1
		if name == "page budget" {
			protocol = collector.ProtocolVersionV1Alpha3
		}
		decoded, _ := runStdio(t, sdkRequest{ProtocolVersion: protocol, Claim: cursorClaim(), Config: stdioFileConfig(t, extra)})
		if decoded.State != sdk.ResultTerminal || decoded.Cursor != nil {
			t.Errorf("%s: %s with cursor %+v; want terminal with no cursor", name, decoded.State, decoded.Cursor)
		}
	}
}
