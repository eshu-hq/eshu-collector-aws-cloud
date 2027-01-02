// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	"github.com/eshu-hq/eshu-collector-aws-cloud/internal/live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/marker"
)

// claimRotation derives the claim-budget start-order rotation from the SDK
// claim: the scope and instance key it per activation, the generation,
// source run, work item, and attempt seed it per claim, and the snapshot
// directory (the one satellite-local directory that already survives
// between invocations) holds its resume cursor. The seed is hashed in the
// live package and never logged.
func claimRotation(claim sdk.Claim, snapshot collector.SnapshotConfig) live.ClaimRotationConfig {
	seedParts := make([]string, 0, 4)
	workParts := make([]string, 0, 2)
	for _, part := range []string{claim.GenerationID, claim.SourceRunID, claim.WorkItemID} {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			seedParts = append(seedParts, trimmed)
		}
	}
	// The work key names the work item across its attempts, so a retry is
	// not mistaken for the next claim: generation and work item only.
	for _, part := range []string{claim.GenerationID, claim.WorkItemID} {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			workParts = append(workParts, trimmed)
		}
	}
	if claim.Attempt > 0 {
		seedParts = append(seedParts, fmt.Sprintf("attempt-%d", claim.Attempt))
	}
	// No scope identity at all stays empty, so the live package falls back
	// to the source URI instead of keying every such claim to "\x00".
	scope := ""
	if id, inst := strings.TrimSpace(claim.Scope.ID), strings.TrimSpace(claim.InstanceID); id != "" || inst != "" {
		scope = id + "\x00" + inst
	}
	return live.ClaimRotationConfig{
		Scope:    scope,
		Seed:     strings.Join(seedParts, "\x00"),
		WorkKey:  strings.Join(workParts, "\x00"),
		StateDir: snapshot.Dir,
	}
}

// collectLivePlan runs a bounded AWS claim and appends typed resource evidence
// from successful service reads. Failed services leave the claim partial.
// It also reports the typed-evidence digest so freshness keys off typed
// facts instead of the transitional snapshot fact; a previous digest that
// matches short-circuits to unchanged with no facts.
func collectLivePlan(ctx context.Context, plan stdioPlan, stderr io.Writer) (sdk.Result, string, error) {
	if plan.logger != nil {
		return collectLiveWith(ctx, plan, os.LookupEnv, liveCollectorWithLogger(plan.logger))
	}
	return collectLiveWith(ctx, plan, os.LookupEnv, liveCollector(stderr))
}

// liveCollector builds the production live collector. Its structured log
// records go to stderr, the stream the health line already uses, so stdout
// stays the single result document.
func liveCollector(stderr io.Writer) live.Collector {
	return liveCollectorWithLogger(canonicalLogger(stderr))
}

// liveCollectorWithLogger wires the canonical bootstrap logger into the
// live collector; every service-read record carries its canonical schema.
func liveCollectorWithLogger(logger *slog.Logger) live.Collector {
	return live.Collector{
		AssumeRole: live.AssumeScopeRole,
		Logger:     logger,
	}
}

// liveCollectionDeadline bounds AWS reads so fact building and emission
// still fit inside the claim. It is the earlier of the wall-time bound (hard)
// and the host claim deadline (zero means none), minus a reserve of
// max(10s, 10% of the claim timeout). Reads that outlast it degrade into
// partial-result warnings instead of failing the whole claim at the hard
// bound.
func liveCollectionDeadline(hard, claimDeadline time.Time, claimTimeoutSeconds int) time.Time {
	deadline := hard
	if !claimDeadline.IsZero() && claimDeadline.Before(deadline) {
		deadline = claimDeadline
	}
	reserve := max(10*time.Second, time.Duration(claimTimeoutSeconds)*time.Second/10)
	return deadline.Add(-reserve)
}

// collectLiveWith runs one live claim with the given collector under the
// collection deadline derived from ctx (the wall-time bound) and the claim.
func collectLiveWith(ctx context.Context, plan stdioPlan, lookup func(string) (string, bool), reader live.Collector) (sdk.Result, string, error) {
	key, err := resolveLiveRedactionKey(plan.live, lookup)
	if err != nil {
		return sdk.Result{}, "", err
	}
	plan.live.RedactionKey = key
	hard, bounded := ctx.Deadline()
	if !bounded {
		hard = time.Now().Add(time.Duration(plan.live.Limits.ClaimTimeoutSeconds) * time.Second)
	}
	collectCtx, cancel := context.WithDeadline(ctx, liveCollectionDeadline(hard, plan.claim.Deadline, plan.live.Limits.ClaimTimeoutSeconds))
	defer cancel()
	outcome, err := reader.CollectReport(collectCtx, plan.live)
	if err != nil {
		return sdk.Result{}, "", err
	}
	opts := liveCollectOptions(plan)
	var result sdk.Result
	if len(outcome.Warnings) == 0 {
		result, err = collector.Collect(plan.claim, outcome.Report, opts)
	} else {
		result, err = collector.CollectPartial(plan.claim, outcome.Report, opts, strings.Join(outcome.Warnings, "; "))
	}
	if err != nil {
		return sdk.Result{}, "", err
	}
	result, outcomeDigest, err := live.AppendOutcomeFactsContext(live.ContextWithLogger(collectCtx, reader.Logger), result, outcome, plan.live.SourceURI, plan.live.Limits)
	if err != nil {
		return sdk.Result{}, "", err
	}
	if unchanged, done := unchangedOutcome(plan.claim, plan.live.PreviousDigest, outcomeDigest); done {
		return unchanged, "", nil
	}
	return result, outcomeDigest, nil
}

// resolveLiveRedactionKey obtains deployment key material only at the command
// boundary, and only when a selected service redacts scanner-side (currently
// ECS). The activation names the fixed environment variable, never its value.
func resolveLiveRedactionKey(config live.Config, lookup func(string) (string, bool)) (marker.Key, error) {
	needsKey := false
	for _, service := range config.Services {
		if service == "ecs" {
			needsKey = true
		}
	}
	if !needsKey {
		return marker.Key{}, nil
	}
	if config.RedactionKeyEnv != "ESHU_AWS_REDACTION_KEY" {
		return marker.Key{}, fmt.Errorf("live ecs requires source.redactionKeyEnv reference")
	}
	raw, present := lookup(config.RedactionKeyEnv)
	if !present {
		return marker.Key{}, fmt.Errorf("live ecs requires ESHU_AWS_REDACTION_KEY")
	}
	key, err := marker.NewKey([]byte(raw))
	if err != nil || key.IsZero() {
		return marker.Key{}, fmt.Errorf("live ecs requires nonblank ESHU_AWS_REDACTION_KEY")
	}
	return key, nil
}

// liveCollectOptions drops the placeholder previous digest and suppresses
// transitional placeholder facts: live freshness compares the typed-evidence
// digest at the plan level instead (see unchangedOutcome), and live claims
// emit only registered typed and canonical fact kinds. File mode keeps its
// existing unchanged behavior.
func liveCollectOptions(plan stdioPlan) collector.CollectOptions {
	return collector.CollectOptions{
		ObservedAt: time.Now().UTC(),
		SourceURI:  plan.live.SourceURI,
		TypedOnly:  true,
		Limits:     plan.live.Limits,
	}
}
