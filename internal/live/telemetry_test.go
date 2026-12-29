// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"
)

// TestNoSlogDefaultLeaks is the durable gate behind the canonical-logger
// migration: no production file in this package may call slog.Default,
// whose plain-text handler breaks host JSON log scanners.
func TestNoSlogDefaultLeaks(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("os.ReadDir error = %v", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("os.ReadFile(%s) error = %v", name, err)
		}
		if strings.Contains(string(raw), "slog.Default(") {
			t.Errorf("%s calls slog.Default(); use the injected or context logger", name)
		}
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
	recordServiceReadTelemetry(ctx, "ec2", "us-east-1", "throttled", 3, 25*time.Millisecond, span)
	recordServiceReadTelemetry(ctx, "iam", "us-east-1", readOutcomeOK, 0, time.Millisecond, nil)
	recordPostureTelemetry(ctx, "us-east-1", "truncated", 2, 5, time.Second)
	recordPostureTelemetry(ctx, "us-east-1", readOutcomeOK, 0, 0, time.Second)
	if _, ok := instrumentsOnce(); !ok {
		t.Fatal("instrumentsOnce() = not ok, want constructible instruments")
	}
}
