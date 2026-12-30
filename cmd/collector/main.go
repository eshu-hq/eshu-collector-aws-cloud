// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/health"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
	"github.com/eshu-hq/eshu-sdk/collector/stdio"
)

type sdkRequest struct {
	ProtocolVersion string         `json:"protocol_version"`
	Claim           sdk.Claim      `json:"claim"`
	Contract        sdk.Contract   `json:"contract"`
	Config          map[string]any `json:"config,omitempty"`
	// Continuation carries the resume cursor on collector-sdk/v1alpha3
	// continuation calls. It is absent on the first call, so legacy hosts
	// never observe it.
	Continuation *collector.PageContinuation `json:"continuation,omitempty"`
	// TraceContext carries the host's W3C trace context for this claim.
	// Hosts on legacy protocols that cannot send it use the
	// TRACEPARENT/TRACESTATE environment fallback instead.
	TraceContext *sdk.TraceContext `json:"trace_context,omitempty"`
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "collector: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "seed" {
		return runSeed(args[1:], stdout, os.Getenv)
	}
	flags := flag.NewFlagSet("collector", flag.ContinueOnError)
	flags.SetOutput(stderr)
	inputPath := flags.String("input", "testdata/complete.json", "source JSON input file")
	sourceURI := flags.String("source-uri", "https://example.invalid/source/aws-cloud", "credential-free source URI")
	previousDigest := flags.String("previous-digest", "", "previous report digest for unchanged detection")
	maxRecords := flags.Int("max-records", 0, "max records per claim (0 selects the default bound)")
	maxPayloadBytes := flags.Int("max-payload-bytes", 0, "max payload bytes per fact (0 selects the default bound)")
	claimTimeoutSeconds := flags.Int("claim-timeout-seconds", 0, "claim timeout in seconds (0 selects the default bound)")
	maxPageBytes := flags.Int("max-page-bytes", 0, "max result page bytes on v1alpha3 output (0 selects the default bound)")
	sdkStdio := flags.Bool("sdk-stdio", false, "read one collector SDK host request from stdin")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *maxRecords < 0 || *maxPayloadBytes < 0 || *claimTimeoutSeconds < 0 || *maxPageBytes < 0 {
		return fmt.Errorf("limits must be non-negative (0 selects defaults)")
	}
	limits := collector.DefaultResourceUse()
	if *maxRecords > 0 {
		limits.MaxRecordsPerClaim = *maxRecords
	}
	if *maxPayloadBytes > 0 {
		limits.MaxPayloadBytes = *maxPayloadBytes
	}
	if *claimTimeoutSeconds > 0 {
		limits.ClaimTimeoutSeconds = *claimTimeoutSeconds
	}
	if *maxPageBytes > 0 {
		limits.MaxPageBytes = *maxPageBytes
	}
	// The health monitor is the operator signal behind the SDK health monitor: every
	// outcome below is observed, and the snapshot line on stderr carries
	// liveness, freshness, failure, and retry state. Adopters graduate this
	// to their logs/metrics/status endpoint; the shape stays the same.
	// The monitor reports the effective limits for the mode in use, and
	// collection runs under a wall-time bound in both modes: breaching it
	// fails the run instead of emitting late evidence.
	monitor := health.NewMonitor(collector.DefaultResourceUse())
	var result sdk.Result
	var outcomeDigest string
	var err error
	// emitProtocol selects the wire output: file mode keeps the legacy
	// v1alpha1 single-shot shape, while --sdk-stdio emits whatever the
	// host negotiated (v1alpha1 passthrough, v1alpha3 paged). A resumed
	// v1alpha3 call serves its page from the committed walk snapshot.
	emitProtocol := sdk.ProtocolVersionV1Alpha1
	var emitContinuation *collector.PageContinuation
	var snapshotCfg collector.SnapshotConfig
	var snapshotWalk, snapshotResume bool
	var cursorUpdate *scopecursor.Update
	var tel *claimTelemetry
	var collectStarted time.Time
	var collectedPlan stdioPlan
	var collectedResult sdk.Result
	if *sdkStdio {
		var plan stdioPlan
		plan, err = parseSDKStdio(stdin)
		if err == nil {
			limits = plan.limits
			emitProtocol = plan.protocol
			emitContinuation = plan.continuation
			snapshotCfg = plan.snapshot
			snapshotWalk, snapshotResume = snapshotMode(plan.protocol, plan.continuation)
			var tracedCtx context.Context
			tracedCtx, tel, err = bootstrapClaimTelemetry(context.Background(), plan, stderr)
			if err == nil {
				defer tel.shutdown(context.Background())
				plan.telemetry = tel
				plan.logger = tel.logger
			}
			if err == nil && !snapshotResume {
				collectedPlan = plan
				collectStarted = time.Now()
				result, outcomeDigest, err = runCollectWithTimeoutContext(tracedCtx, func(ctx context.Context) (sdk.Result, string, error) {
					mode := "file"
					if plan.liveMode {
						mode = "live"
					}
					spanCtx, span := tel.startCollectSpan(ctx, mode)
					defer span.End()
					return collectStdioPlan(spanCtx, plan, stderr)
				}, limits)
				// The host cursor decides on the whole collected stream,
				// before paging splits it; a resume call reads the update
				// persisted at page zero instead.
				if err == nil {
					result, cursorUpdate = applyHostCursor(tracedCtx, result, plan.cursor, plan.cursorFingerprint, time.Now().UTC(), plan.logger)
				}
			}
		}
	} else {
		result, err = collectWithTimeout(*inputPath, *sourceURI, *previousDigest, limits)
	}
	// Paging selects the one page this call emits. On legacy requests it
	// returns the result untouched, preserving the exact single-shot
	// shape. On v1alpha3 a page-zero call commits one snapshot and serves
	// page zero from it, while a resume call serves its cursor's page
	// from that snapshot with no new collection. A resume failure (dead
	// snapshot, bad cursor) fails the run so the host retries the claim
	// from page zero instead of committing torn evidence.
	if err == nil && tel != nil && !collectStarted.IsZero() {
		collectedResult = snapshotCollectedResult(result)
	}
	var page *collector.ResultPage
	if err == nil {
		if snapshotResume || snapshotWalk {
			result, page, cursorUpdate, err = serveSnapshotPage(snapshotCfg, snapshotResume, emitContinuation, result, int64(limits.MaxPageBytes), cursorUpdate)
		} else {
			result, page, err = collector.PaginateResult(result, emitProtocol, emitContinuation, int64(limits.MaxPageBytes))
		}
	}
	// Telemetry deltas stamp the emitted page only when this process
	// collected; a snapshot-resume page must not replay page-zero deltas.
	if err == nil && tel != nil && !collectStarted.IsZero() {
		tel.recordClaim(context.Background(), collectedPlan, claimTelemetryResult(collectedResult, result), time.Since(collectStarted))
		result = tel.stampResultTelemetry(context.Background(), result, int64(limits.MaxPageBytes))
	}
	monitor.SetResource(limits)
	if err != nil {
		monitor.ObserveFailure(stdio.FirstLine(err.Error()))
		snapshot, resource := monitor.Snapshot()
		logHealth(stderr, snapshot, resource)
		return err
	}
	// Only Complete/Partial with a recorded digest move LastSuccessAt.
	// Terminal outcomes observe as failures (propagating the failure
	// class), and Unchanged outcomes leave the last good digest alone. A
	// non-final page records nothing. The digest comes from the live
	// typed-evidence path when one ran; file mode keeps the exact legacy
	// snapshot-fact scan.
	digest := healthDigest(outcomeDigest, result, page)
	if result.State == sdk.ResultTerminal {
		monitor.ObserveFailure(stdio.TerminalCause(result))
	} else if digest != "" {
		monitor.ObserveSuccess(digest, time.Now().UTC())
	}
	snapshot, resource := monitor.Snapshot()
	logHealth(stderr, snapshot, resource)
	return encodeOutput(stdout, result, page, finalPageCursor(result, page, cursorUpdate))
}

func logHealth(stderr io.Writer, snapshot health.Health, resource collector.ResourceUse) {
	// Error and digest strings here never carry credentials: collection
	// errors never echo URIs or payloads, and digests are opaque hashes.
	line, err := json.Marshal(map[string]any{"health": snapshot, "resource": resource})
	if err != nil {
		return
	}
	// Best-effort health line: a write failure carries no recovery action.
	if _, err := fmt.Fprintf(stderr, "collector health: %s\n", line); err != nil {
		return
	}
}

func collectLocalFlags(inputPath, sourceURI, previousDigest string, limits collector.ResourceUse) (sdk.Result, error) {
	file, err := os.Open(inputPath) // #nosec G304 -- inputPath is the operator's own --input flag value, never request-derived
	if err != nil {
		return sdk.Result{}, err
	}
	defer func() {
		// The input is consumed end-to-end before Close; a close error
		// on a read-only file carries no recovery action, so it is
		// checked here and dropped.
		if cerr := file.Close(); cerr != nil {
			return
		}
	}()
	report, err := collector.LoadReport(file)
	if err != nil {
		return sdk.Result{}, err
	}
	return collector.Collect(demoClaim(), report, collector.CollectOptions{
		ObservedAt:     time.Now().UTC(),
		SourceURI:      sourceURI,
		PreviousDigest: previousDigest,
		Limits:         limits,
	})
}

// collectWithTimeout bounds one local-flags claim's wall time: a
// collection that outruns ClaimTimeoutSeconds fails the run instead of
// emitting late evidence. Single-shot mode performs no retries; adopters
// adding a retry loop bound it with Monitor.ObserveRetryAttempt.
func collectWithTimeout(inputPath, sourceURI, previousDigest string, limits collector.ResourceUse) (sdk.Result, error) {
	return runWithTimeout(func() (sdk.Result, error) {
		return collectLocalFlags(inputPath, sourceURI, previousDigest, limits)
	}, limits)
}

// stdioPlan is a parsed SDK host request: everything parseSDKStdio learns
// from stdin before the wall-time bound starts covering the collection. A
// request with source.input runs the local file mode; a host activation
// request without it runs the config-driven live mode instead. The protocol
// and continuation select the wire output: v1alpha1 stays single-shot,
// v1alpha3 pages bounded results and resumes at the cursor.
type stdioPlan struct {
	inputPath      string
	sourceURI      string
	previousDigest string
	limits         collector.ResourceUse
	claim          sdk.Claim
	protocol       string
	continuation   *collector.PageContinuation
	snapshot       collector.SnapshotConfig
	liveMode       bool
	live           live.Config
	// cursor is the host-injected scope cursor, stripped from the config
	// before any parser runs; cursorFingerprint guards it (cursor.go).
	cursor            hostCursor
	cursorFingerprint string
	// traceContext is the request's W3C carrier; telemetry and logger are
	// installed by run() after parsing so every collect path shares the
	// one bootstrap runtime.
	traceContext *sdk.TraceContext
	telemetry    *claimTelemetry
	logger       *slog.Logger
}

// parseSDKStdio decodes and validates one collector SDK host request. It
// performs no collection itself so run() can report the effective limits
// and enforce their wall-time bound around the collect step.
func parseSDKStdio(stdin io.Reader) (stdioPlan, error) {
	plan := stdioPlan{limits: collector.DefaultResourceUse()}
	var request sdkRequest
	if err := stdio.DecodeRequest(stdin, &request); err != nil {
		return stdioPlan{}, err
	}
	// The host cursor is stripped before the config readers run, and a
	// malformed one fails open to a full scan. A valid cursor governs
	// unchanged detection, so the freshness.previousDigest short-circuit is
	// bypassed: it would otherwise skip the fingerprint guard and the 24h
	// backstop. Without a valid cursor the previousDigest path is unchanged.
	cursor, config := extractHostCursor(request.Config)
	plan.cursor = cursor
	protocol := strings.TrimSpace(request.ProtocolVersion)
	if err := stdio.RequireProtocol(request.ProtocolVersion, sdk.ProtocolVersionV1Alpha1, collector.ProtocolVersionV1Alpha3); err != nil {
		return stdioPlan{}, err
	}
	// A resume cursor travels only on v1alpha3 continuation calls; a
	// cursor on any other protocol is a version skew and fails closed at
	// the boundary instead of resuming at an untrusted offset.
	if request.Continuation != nil && strings.TrimSpace(request.Continuation.Cursor) != "" &&
		protocol != collector.ProtocolVersionV1Alpha3 {
		return stdioPlan{}, fmt.Errorf("continuation requires protocol_version %q", collector.ProtocolVersionV1Alpha3)
	}
	// source.input selects the local file mode; its absence selects the
	// config-driven live mode, where the host activation config names the
	// target account and the region/service allowlists. A present-but-empty
	// input behaves as absent so hosts can send the key unset.
	inputPath, inputPresent, err := nestedOptionalString(config, "source", "input")
	if err != nil {
		return stdioPlan{}, err
	}
	// Rotation seeds from the claim as sent, before the placeholder
	// generation below: an omitted claim identity must seed nothing (the
	// canonical start), not pin every such claim to one synthetic seed.
	rotationClaim := request.Claim
	claim := request.Claim
	if strings.TrimSpace(claim.GenerationID) == "" {
		claim.GenerationID = "generation-1"
	}
	plan.claim = claim
	plan.protocol = protocol
	plan.traceContext = request.TraceContext
	plan.continuation = request.Continuation
	snapshot, err := collector.ParseSnapshotConfig(config)
	if err != nil {
		return stdioPlan{}, err
	}
	plan.snapshot = snapshot
	if inputPresent && strings.TrimSpace(inputPath) != "" {
		// A missing key falls back to the placeholder; a present-but-malformed
		// value fails closed instead of silently emitting against the placeholder.
		sourceURI, present, err := nestedOptionalString(config, "source", "sourceURI")
		if err != nil {
			return stdioPlan{}, err
		}
		if !present || strings.TrimSpace(sourceURI) == "" {
			sourceURI = "https://example.invalid/source/aws-cloud"
		}
		previousDigest, _, err := nestedOptionalString(config, "freshness", "previousDigest")
		if err != nil {
			return stdioPlan{}, err
		}
		limits, err := nestedLimits(config)
		if err != nil {
			return stdioPlan{}, err
		}
		plan.inputPath = inputPath
		plan.sourceURI = sourceURI
		plan.previousDigest = previousDigest
		plan.limits = limits
		if cursor.found {
			plan.previousDigest = ""
		}
		plan.cursorFingerprint = cursorConfigFingerprint(plan)
		return plan, nil
	}
	liveConfig, err := live.ParseConfig(config)
	if err != nil {
		return stdioPlan{}, err
	}
	liveConfig.ClaimRotation = claimRotation(rotationClaim, snapshot)
	if cursor.found {
		liveConfig.PreviousDigest = ""
	}
	plan.liveMode = true
	plan.live = liveConfig
	plan.sourceURI = liveConfig.SourceURI
	plan.previousDigest = liveConfig.PreviousDigest
	plan.limits = liveConfig.Limits
	plan.cursorFingerprint = cursorConfigFingerprint(plan)
	return plan, nil
}

// collectStdioPlan runs the file read and Collect for a parsed request
// under the caller's wall-time bound. Live-mode plans list live AWS
// resources and Collect the built report instead.
func collectStdioPlan(ctx context.Context, plan stdioPlan, stderr io.Writer) (sdk.Result, string, error) {
	if plan.liveMode {
		return collectLivePlan(ctx, plan, stderr)
	}
	file, err := os.Open(plan.inputPath)
	if err != nil {
		return sdk.Result{}, "", err
	}
	defer func() {
		// The input is consumed end-to-end before Close; a close error
		// on a read-only file carries no recovery action, so it is
		// checked here and dropped.
		if cerr := file.Close(); cerr != nil {
			return
		}
	}()
	report, err := collector.LoadReport(file)
	if err != nil {
		return sdk.Result{}, "", err
	}
	result, err := collector.Collect(plan.claim, report, collector.CollectOptions{
		ObservedAt:     time.Now().UTC(),
		SourceURI:      plan.sourceURI,
		PreviousDigest: plan.previousDigest,
		Limits:         plan.limits,
	})
	if err != nil {
		return sdk.Result{}, "", err
	}
	return result, "", nil
}

func demoClaim() sdk.Claim {
	now := time.Now().UTC()
	return sdk.Claim{
		ComponentID:   collector.ComponentID,
		InstanceID:    "aws-cloud-primary",
		CollectorKind: collector.CollectorKind,
		SourceSystem:  collector.SourceSystem,
		Scope:         sdk.Scope{ID: "component:aws-cloud-primary", Kind: "component"},
		SourceRunID:   "run-1",
		GenerationID:  "generation-1",
		WorkItemID:    "work-1",
		FencingToken:  "fence-1",
		Attempt:       1,
		Deadline:      now.Add(time.Hour),
		ConfigHandle:  "component-config:aws-cloud",
	}
}

// nestedOptionalString separates "missing" (present=false, err=nil, caller
// may default) from "malformed" (err non-nil, caller must fail closed).
func nestedOptionalString(config map[string]any, keys ...string) (string, bool, error) {
	var current any = config
	for _, key := range keys {
		m, ok := current.(map[string]any)
		if !ok {
			// A present-but-wrong-typed intermediate node fails closed;
			// only a genuinely absent (nil) node selects the default.
			if current != nil {
				return "", true, fmt.Errorf("config %q must be an object", strings.Join(keys, "."))
			}
			return "", false, nil
		}
		current, ok = m[key]
		if !ok {
			return "", false, nil
		}
	}
	s, ok := current.(string)
	if !ok {
		return "", true, fmt.Errorf("config %q must be a string", strings.Join(keys, "."))
	}
	return s, true, nil
}

// nestedLimits reads the optional limits block from config.example.yaml's
// shape (limits.maxRecordsPerClaim, limits.maxPayloadBytes,
// limits.claimTimeoutSeconds, limits.maxPageBytes). Absent or partial blocks
// select DefaultResourceUse for the missing fields; malformed values fail
// closed.
func nestedLimits(config map[string]any) (collector.ResourceUse, error) {
	limits := collector.DefaultResourceUse()
	for _, field := range []struct {
		key    string
		target *int
	}{
		{"maxRecordsPerClaim", &limits.MaxRecordsPerClaim},
		{"maxPayloadBytes", &limits.MaxPayloadBytes},
		{"claimTimeoutSeconds", &limits.ClaimTimeoutSeconds},
		{"maxPageBytes", &limits.MaxPageBytes},
	} {
		raw, present, err := nestedOptionalNumber(config, "limits", field.key)
		if err != nil {
			return collector.ResourceUse{}, err
		}
		if present {
			*field.target = raw
		}
	}
	return limits, nil
}

func nestedOptionalNumber(config map[string]any, keys ...string) (int, bool, error) {
	var current any = config
	for _, key := range keys {
		m, ok := current.(map[string]any)
		if !ok {
			if current != nil {
				return 0, true, fmt.Errorf("config %q must be an object", strings.Join(keys, "."))
			}
			return 0, false, nil
		}
		current, ok = m[key]
		if !ok {
			return 0, false, nil
		}
	}
	switch number := current.(type) {
	case float64:
		if number != float64(int(number)) || number <= 0 {
			return 0, true, fmt.Errorf("config %q must be a positive integer", strings.Join(keys, "."))
		}
		return int(number), true, nil
	default:
		return 0, true, fmt.Errorf("config %q must be a number", strings.Join(keys, "."))
	}
}
