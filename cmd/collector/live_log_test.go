// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// TestLiveCollectorLogsToProvidedStderrOnly proves the live collector's
// structured records go to the stderr writer run() hands down and never to
// the process stdout, which carries the single result document. It swaps
// os.Stdout, so it must not run in parallel.
func TestLiveCollectorLogsToProvidedStderrOnly(t *testing.T) {
	stdin := hostActivationRequest(map[string]any{
		"target_scopes":    map[string]any{"account_id": "111122223333"},
		"allowed_regions":  []any{"us-east-1"},
		"allowed_services": []any{"guardduty"},
		// Isolate the snapshot state (and the rotation cursor inside it) so
		// the test never writes to the host default snapshot directory.
		"snapshot": map[string]any{"dir": t.TempDir()},
	})
	plan, err := parseSDKStdio(&stdin)
	if err != nil {
		t.Fatalf("parseSDKStdio() error = %v", err)
	}

	plan.claim = sdk.Claim{
		ComponentID:   collector.ComponentID,
		InstanceID:    "aws-cloud-primary",
		CollectorKind: collector.CollectorKind,
		SourceSystem:  collector.SourceSystem,
		Scope:         sdk.Scope{ID: "component:aws-cloud-primary", Kind: "component"},
		SourceRunID:   "run-log",
		GenerationID:  "gen-log",
		WorkItemID:    "work-log",
		FencingToken:  "fence-log",
		Attempt:       1,
		Deadline:      time.Now().UTC().Add(time.Hour),
		ConfigHandle:  "component-config:aws-cloud",
	}

	realStdout := os.Stdout
	pipeRead, pipeWrite, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe() error = %v", err)
	}
	os.Stdout = pipeWrite
	t.Cleanup(func() { os.Stdout = realStdout })

	var stderr bytes.Buffer
	reader := liveCollector(&stderr)
	reader.LoadConfig = func(context.Context, string) (aws.Config, error) { return aws.Config{}, nil }
	reader.VerifyIdentity = func(context.Context, aws.Config) (live.VerifiedIdentity, error) {
		return live.VerifiedIdentity{AccountID: "111122223333", Partition: "aws"}, nil
	}
	reader.Loaders = map[string]live.Loader{
		"guardduty": func(context.Context, aws.Config, live.VerifiedIdentity) ([]collector.Record, error) {
			return []collector.Record{{
				ID: "det-1", Name: "det-1", Detail: "service=guardduty", TypedOnly: true,
				SecurityFindings: []collector.SecurityFindingObservation{
					{FindingID: "member", Boundary: collector.Boundary{AccountID: "999999999999"}},
				},
			}}, nil
		},
	}
	if _, _, err := collectLiveWith(context.Background(), plan, func(string) (string, bool) { return "", false }, reader); err != nil {
		t.Fatalf("collectLiveWith() error = %v", err)
	}

	os.Stdout = realStdout
	if err := pipeWrite.Close(); err != nil {
		t.Fatalf("close stdout pipe: %v", err)
	}
	leaked, err := io.ReadAll(pipeRead)
	if err != nil {
		t.Fatalf("read stdout pipe: %v", err)
	}
	if len(leaked) != 0 {
		t.Fatalf("stdout = %q, want empty: log records belong on stderr", leaked)
	}

	var record map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(stderr.Bytes()), []byte("\n")) {
		var candidate map[string]any
		if err := json.Unmarshal(line, &candidate); err != nil {
			t.Fatalf("stderr line = %q, want a JSON log record: %v", line, err)
		}
		if msg, ok := candidate["msg"].(string); ok && strings.Contains(msg, "foreign-account") {
			record = candidate
		}
	}
	if record == nil {
		t.Fatalf("stderr = %q, want a foreign-account skip record", stderr.String())
	}
	if record["service"] != "guardduty" || record["skipped_foreign_account"] != float64(1) {
		t.Fatalf("stderr record = %v, want the guardduty fan-out skip record", record)
	}
}
