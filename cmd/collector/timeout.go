// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"fmt"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

// runWithTimeout bounds one claim's wall time whatever the entry mode: a
// collection that outruns limits.ClaimTimeoutSeconds fails the run instead
// of emitting late evidence. Limits reaching here always carry a positive
// timeout (flag parsing and nestedLimits default per field), so the bound
// is never accidentally zero.
func runWithTimeout(work func() (sdk.Result, error), limits collector.ResourceUse) (sdk.Result, error) {
	type outcome struct {
		result sdk.Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := work()
		done <- outcome{result: result, err: err}
	}()
	timeout := time.Duration(limits.ClaimTimeoutSeconds) * time.Second
	select {
	case finished := <-done:
		return finished.result, finished.err
	case <-time.After(timeout):
		return sdk.Result{}, fmt.Errorf("claim wall-time bound of %d seconds exceeded", limits.ClaimTimeoutSeconds)
	}
}

// runCollectWithTimeout is the digest-carrying form of runWithTimeout for
// the SDK stdio path: the typed-evidence digest travels back through the
// channel alongside the result, so no shared variable crosses the timeout
// goroutine boundary. The work receives a context that expires at the
// wall-time bound and is canceled on every return, so a breached bound stops
// in-flight AWS reads instead of leaving them running behind the failure.
func runCollectWithTimeout(work func(context.Context) (sdk.Result, string, error), limits collector.ResourceUse) (sdk.Result, string, error) {
	return runCollectWithTimeoutContext(context.Background(), work, limits)
}

// runCollectWithTimeoutContext is runCollectWithTimeout under a parent
// context, so the bootstrap trace context reaches the collection goroutine.
func runCollectWithTimeoutContext(parent context.Context, work func(context.Context) (sdk.Result, string, error), limits collector.ResourceUse) (sdk.Result, string, error) {
	type outcome struct {
		result sdk.Result
		digest string
		err    error
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(limits.ClaimTimeoutSeconds)*time.Second)
	defer cancel()
	done := make(chan outcome, 1)
	go func() {
		result, digest, err := work(ctx)
		done <- outcome{result: result, digest: digest, err: err}
	}()
	select {
	case finished := <-done:
		return finished.result, finished.digest, finished.err
	case <-ctx.Done():
		return sdk.Result{}, "", fmt.Errorf("claim wall-time bound of %d seconds exceeded", limits.ClaimTimeoutSeconds)
	}
}
