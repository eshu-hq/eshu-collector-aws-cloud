// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// packageSlogCall matches a package-level slog record call
// (slog.Info, slog.WarnContext, slog.LogAttrs, ...), which routes through
// the process-default logger instead of the injected canonical one.
var packageSlogCall = regexp.MustCompile(`slog\.(Info|Warn|Error|Debug|Log)[A-Za-z]*\(`)

// TestNoSlogDefaultLeaks is the durable gate behind the canonical-logger
// migration: no non-test Go file in the repository may call slog.Default
// or a package-level slog record function, whose plain-text handler
// breaks host JSON log scanners.
func TestNoSlogDefaultLeaks(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if entry.Name() == ".git" || entry.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("os.ReadFile(%s) error = %v", path, err)
		}
		if strings.Contains(string(raw), "slog.Default(") {
			t.Errorf("%s calls slog.Default(); use the injected or context logger", path)
		}
		if match := packageSlogCall.FindString(string(raw)); match != "" {
			t.Errorf("%s calls %s; use the injected or context logger", path, match)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("filepath.WalkDir error = %v", err)
	}
}

// TestLoggerFromContextDiscardsWithoutAttachedLogger proves the fallback
// writes nowhere even when the process default logger would capture it.
// It swaps the process default, so it must not run in parallel.
func TestLoggerFromContextDiscardsWithoutAttachedLogger(t *testing.T) {
	var captured bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&captured, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	loggerFromContext(context.Background()).Info("guardduty sample findings dropped client-side", "dropped", 2)
	Collector{}.logger().Warn("posture rows dropped for the payload budget", "dropped_rows", 1)
	if captured.Len() != 0 {
		t.Fatalf("default logger captured %q, want discard fallback", captured.String())
	}

	var attached bytes.Buffer
	ctx := ContextWithLogger(context.Background(), slog.New(slog.NewJSONHandler(&attached, nil)))
	LoggerFromContext(ctx).Info("attached")
	if !strings.Contains(attached.String(), `"msg":"attached"`) {
		t.Fatalf("attached logger wrote %q, want the record", attached.String())
	}
}

// TestRecordTelemetryHelpersAreNoopsWithoutBootstrap proves the read-path
// instrumentation records safely through the OTEL no-op providers when no
// command bootstrap installed real ones.
func TestRecordTelemetryHelpersAreNoopsWithoutBootstrap(t *testing.T) {
	t.Parallel()

	ctx, span := startServiceReadSpan(context.Background(), "ec2", "us-east-1", readRoundInitial)
	recordServiceReadTelemetry(ctx, "ec2", "throttled", 25*time.Millisecond, span)
	span.End()
	recordServiceReadTelemetry(ctx, "iam", readOutcomeOK, time.Millisecond, nil)
	recordSDKRetriesTelemetry(ctx, []SDKRetryCount{{Service: "ec2", Region: "us-east-1", ErrorClass: "throttled", Count: 3}})
	recordSDKRetriesTelemetry(ctx, nil)
	recordPostureTelemetry(ctx, "truncated", 2, 5, time.Second)
	recordPostureTelemetry(ctx, readOutcomeOK, 0, 0, time.Second)
	if _, ok := currentInstruments(); !ok {
		t.Fatal("currentInstruments() = not ok, want constructible instruments")
	}
}
