// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
)

// Read passes, recorded as the "pass" field on each service read log line.
const (
	readRoundInitial          = "initial"
	readRoundEndRetry         = "end_of_pass_retry"
	readOutcomeOK             = "ok"
	readOutcomeOptionalDenial = "optional_denial"
)

// readService runs one service-region read and leaves exactly one structured
// log line for it: account_id, service, region, pass, duration_ms, the outcome class
// (ok, optional_denial, or the bounded loader error class), error_code, and
// sdk_retries (retried AWS SDK attempts during this read, 0 when none).
// When the claim deadline expired while the read was in flight it also logs
// that service by name, so an operator can tell which read the budget died
// in. It reports whether the deadline hit during this read.
//
// Each read gets its own foreign-account tally, attached to the loader's
// context. The caller folds the tally into the Outcome only for the read whose
// result it records, so a throttled read that is retried never counts twice.
func (c Collector) readService(ctx context.Context, accountID string, reader regionReader, service, region, pass string, load Loader) (listed []collector.Record, tally *foreignAccountTally, deadlineHit bool, err error) {
	start := time.Now()
	spanCtx, span := startServiceReadSpan(ctx, service, region, pass)
	tally = &foreignAccountTally{}
	var readRetries atomic.Int64
	readCtx := contextWithReadRetryCounter(contextWithForeignAccountTally(spanCtx, tally), &readRetries)
	listed, err = load(readCtx, reader.cfg, reader.identity)
	outcome, code := readOutcome(err)
	recordServiceReadTelemetry(spanCtx, service, outcome, time.Since(start), span)
	log := c.logger().With("account_id", accountID, "service", service, "region", region, "pass", pass)
	attrs := []any{
		"duration_ms", time.Since(start).Milliseconds(),
		"outcome", outcome, "error_code", code,
		"sdk_retries", int(readRetries.Load()),
	}
	// The log records carry spanCtx so the canonical handler stamps the
	// read span's trace_id/span_id, and the span ends only after they are
	// written.
	if err != nil && outcome != readOutcomeOptionalDenial {
		log.WarnContext(spanCtx, "service read", attrs...)
	} else {
		log.InfoContext(spanCtx, "service read", attrs...)
	}
	if ctx.Err() != nil {
		log.WarnContext(spanCtx, "claim budget exhausted during service read", "service_in_flight", service)
		deadlineHit = true
	}
	span.End()
	return listed, tally, deadlineHit, err
}

// readOutcome bounds one read result to a log outcome class and error code.
func readOutcome(err error) (outcome, code string) {
	if err == nil {
		return readOutcomeOK, ""
	}
	var denied *optionalReadDenied
	if errors.As(err, &denied) && len(denied.denials) > 0 {
		return readOutcomeOptionalDenial, ""
	}
	return loaderErrorClass(err)
}
