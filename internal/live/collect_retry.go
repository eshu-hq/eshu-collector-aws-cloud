// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	collector "github.com/eshu-hq/eshu-collector-aws-cloud"
	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

// deferredService is one service-region pair whose first read failed with
// the throttled class. It waits for the end of the region's pass, then gets
// exactly one more read when the claim budget allows it.
type deferredService struct {
	service string
	load    Loader
	err     error
	// tally is the foreign-account count of the throttled read. It is only
	// recorded when the end-of-pass retry is skipped and this read's failure
	// is the pair's final result.
	tally *foreignAccountTally
}

// regionReader is everything one region's service pass needs: the verified
// region config, the identity that read it, and the resolved retry policy.
type regionReader struct {
	cfg      aws.Config
	identity VerifiedIdentity
	retry    retrySettings
}

func (c Collector) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return discardLogger()
}

// openRegion resolves, retry-configures, optionally assumes into, and
// verifies one region's AWS config. The retry policy is installed before
// the assume exchange, so the STS client and every config derived from the
// assumed one retry the same way.
func (c Collector) openRegion(ctx context.Context, config Config, region string) (regionReader, error) {
	cfg, settings, err := c.loadRegionConfig(ctx, config, region)
	if err != nil {
		return regionReader{}, fmt.Errorf("live %s: %w", region, err)
	}
	assumed := config.RoleARN != ""
	if assumed {
		if c.AssumeRole == nil {
			return regionReader{}, fmt.Errorf("live %s: scope carries a role but no assume-role implementation is wired", region)
		}
		cfg, err = c.AssumeRole(ctx, cfg, config.RoleARN, config.ExternalID)
		if err != nil {
			return regionReader{}, fmt.Errorf("live %s: assume scope role: %w", region, err)
		}
	}
	cfg.Region = region
	verify := c.VerifyIdentity
	if verify == nil {
		verify = callerIdentity
	}
	identity, err := verify(ctx, cfg)
	if err != nil || identity.AccountID == "" || identity.Partition == "" {
		return regionReader{}, verifyError(region, assumed, config.RoleARN, fmt.Errorf("live AWS account verification failed"))
	}
	if identity.AccountID != config.AccountID {
		return regionReader{}, verifyError(region, assumed, config.RoleARN, fmt.Errorf("live AWS credentials do not match configured account"))
	}
	if identity.Partition != partitionForRegion(region) {
		return regionReader{}, fmt.Errorf("live AWS caller partition does not match configured region %s", region)
	}
	return regionReader{cfg: cfg, identity: identity, retry: settings}, nil
}

// recordServiceResult folds one service read into the outcome and reports
// whether it was an ordinary failure (no usable records). Optional denials
// keep the surviving records beside their warnings. It is the single place a
// service-region result is recorded, so it is also where the loader's
// foreign-account skips are counted and logged: once per service-region, from
// the read whose result is kept, never from a throttled read that is retried.
func (o *Outcome) recordServiceResult(ctx context.Context, accountID, service, region string, listed []collector.Record, tally *foreignAccountTally, err error) (failed bool) {
	if tally != nil && tally.postureDisabled {
		if o.disabledPostureRegions == nil {
			o.disabledPostureRegions = make(map[string]struct{})
		}
		o.disabledPostureRegions[region] = struct{}{}
	}
	var denied *optionalReadDenied
	partial := errors.As(err, &denied) && len(denied.denials) > 0
	if err != nil && !partial {
		o.recordServiceAttempt(accountID, service, region, awsv1.AttemptOutcomeFailed)
		o.recordForeignAccountSkips(ctx, accountID, service, region, tally)
		o.Warnings = append(o.Warnings, fmt.Sprintf("%s/%s: %s", service, region, firstLine(err.Error())))
		observation := loaderFailedObservation(service, region, err)
		observation.Boundary.AccountID = accountID
		o.stampLoaderFailedObservation(&observation)
		o.WarningObservations = append(o.WarningObservations, observation)
		return true
	}
	// A read that left a posture to read keeps its tally open: the posture
	// read adds to it and records it (inspector2_posture_tail.go).
	if tally != nil && tally.posturePending {
		o.postureTails = append(o.postureTails, postureTail{region: region, tally: tally})
	} else {
		o.recordForeignAccountSkips(ctx, accountID, service, region, tally)
	}
	if partial {
		o.recordServiceAttempt(accountID, service, region, awsv1.AttemptOutcomeDegraded)
		o.recordDenials(accountID, service, region, denied)
	} else if tally != nil && tally.findingsDisabled {
		// Finding reads disabled by configuration: the service ran,
		// but its finding coverage did not, so it is never succeeded.
		o.recordServiceAttempt(accountID, service, region, awsv1.AttemptOutcomeDegraded)
	} else {
		o.recordServiceAttempt(accountID, service, region, awsv1.AttemptOutcomeSucceeded)
	}
	skippedBefore := o.SkippedForeignAccount
	for _, item := range listed {
		o.appendRecordObservations(item, accountID)
	}
	if n := o.SkippedForeignAccount - skippedBefore; n > 0 {
		logFanOutForeignAccountSkips(ctx, service, region, accountID, n)
	}
	return false
}

// recordDenials adds one warning per optional denial beside the surviving
// records of a service-region.
func (o *Outcome) recordDenials(accountID, service, region string, denied *optionalReadDenied) {
	o.Warnings = append(o.Warnings, fmt.Sprintf("%s/%s: %s", service, region, denied.Error()))
	for _, entry := range denied.denials {
		observation := collector.WarningObservation{
			Boundary:    collector.Boundary{AccountID: accountID, Region: region, ServiceKind: service},
			WarningKind: optionalDenialWarningKind(entry), ErrorClass: optionalDenialErrorClass(entry),
			Message:        optionalDenialMessage(entry),
			SourceRecordID: entry.operation + ":" + entry.resource,
			Attributes:     optionalDenialAttributes(entry),
		}
		o.stampLoaderFailedObservation(&observation)
		o.WarningObservations = append(o.WarningObservations, observation)
	}
}

// recordBudgetExhausted degrades one service-region pair that was never read
// because the claim budget was spent. The pair is an ordinary failure, so an
// all-exhausted claim still fails instead of retiring evidence.
func (o *Outcome) recordBudgetExhausted(accountID, service, region string) {
	// Never read is never succeeded: the attempt records failed beside
	// the loader_failed warning so the attempt stream stays fail-closed.
	o.recordServiceAttempt(accountID, service, region, awsv1.AttemptOutcomeFailed)
	o.Warnings = append(o.Warnings, fmt.Sprintf("%s/%s: claim budget exhausted before the service was read", service, region))
	observation := collector.WarningObservation{
		Boundary:    collector.Boundary{AccountID: accountID, Region: region, ServiceKind: service},
		WarningKind: awsv1.WarningKindLoaderFailed, ErrorClass: awsv1.ErrorClassNetworkTimeout,
		Message:        service + "/" + region + " loader skipped (claim budget exhausted)",
		SourceRecordID: service + ":" + region,
		Attributes: map[string]any{
			"operation": "Load", "resource": "region:" + region,
			"effect": "loader-failed", "error_code": errorCodeClaimBudgetExhausted,
		},
	}
	o.stampLoaderFailedObservation(&observation)
	o.WarningObservations = append(o.WarningObservations, observation)
}

// isThrottledFailure reports an ordinary failure the end-of-pass retry may
// re-read: the throttled class and nothing else. Optional denials carry
// usable records and are never retried.
func isThrottledFailure(err error) bool {
	var denied *optionalReadDenied
	if errors.As(err, &denied) && len(denied.denials) > 0 {
		return false
	}
	class, _ := loaderErrorClass(err)
	return class == awsv1.ErrorClassThrottled
}

// remainingBudget reports the wall time left before the collection context
// expires. bounded is false when the context carries no deadline. It reads
// the real clock, never Collector.Now: that field stamps the report and may be
// fixed or skewed, while the context deadline is an absolute wall-clock time.
func (c Collector) remainingBudget(ctx context.Context) (remaining time.Duration, bounded bool) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return 0, false
	}
	return time.Until(deadline), true
}

// retryThrottled gives each throttled service-region pair one more read, in
// the order the pairs first failed. A retry runs only while the remaining
// claim budget covers twice the max backoff, so a retry that itself backs off
// cannot push the claim past its deadline. A recovered pair contributes its
// facts and no warning; otherwise exactly one loader_failed warning reports
// the last failure. inFlight names the first retried service whose read the
// claim deadline cut off, empty when none was.
func (c Collector) retryThrottled(ctx context.Context, outcome *Outcome, accountID, region string, reader regionReader, deferred []deferredService) (ordinaryFailure bool, inFlight string) {
	for _, d := range deferred {
		log := c.logger().With("account_id", accountID, "service", d.service, "region", region)
		remaining, bounded := c.remainingBudget(ctx)
		if ctx.Err() != nil || (bounded && remaining < 2*reader.retry.maxBackoff) {
			log.Warn("throttled service retry skipped: claim budget too small",
				append(remainingBudgetAttrs(remaining, bounded), "required_budget_ms", (2*reader.retry.maxBackoff).Milliseconds())...)
			ordinaryFailure = outcome.recordServiceResult(ctx, accountID, d.service, region, nil, d.tally, d.err) || ordinaryFailure
			continue
		}
		log.Info("throttled service retry attempted", remainingBudgetAttrs(remaining, bounded)...)
		listed, tally, deadlineHit, err := c.readService(ctx, accountID, reader, d.service, region, readRoundEndRetry, d.load)
		if deadlineHit && inFlight == "" {
			inFlight = d.service
		}
		if outcome.recordServiceResult(ctx, accountID, d.service, region, listed, tally, err) {
			_, code := loaderErrorClass(err)
			log.Warn("throttled service retry exhausted", "error_code", code)
			ordinaryFailure = true
			continue
		}
		log.Info("throttled service retry recovered")
	}
	return ordinaryFailure, inFlight
}

// remainingBudgetAttrs renders the remaining claim budget as a log attribute.
// An unbounded context has no budget to report, so the attribute is omitted
// instead of logging a misleading zero.
func remainingBudgetAttrs(remaining time.Duration, bounded bool) []any {
	if !bounded {
		return nil
	}
	return []any{"remaining_budget_ms", remaining.Milliseconds()}
}
