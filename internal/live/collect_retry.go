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
	return slog.Default()
}

// openRegion resolves, retry-configures, optionally assumes into, and
// verifies one region's AWS config. The retry policy is installed before
// the assume exchange, so the STS client and every config derived from the
// assumed one retry the same way.
func (c Collector) openRegion(ctx context.Context, config Config, region string) (regionReader, error) {
	cfg, err := c.loadConfig(ctx, region)
	if err != nil {
		return regionReader{}, fmt.Errorf("live %s: %w", region, err)
	}
	cfg, settings, err := applyRetry(cfg, config.Retry, c.Backoff)
	if err != nil {
		return regionReader{}, fmt.Errorf("live %s: retry settings: %w", region, err)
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
// keep the surviving records beside their warnings.
func (o *Outcome) recordServiceResult(accountID, service, region string, listed []collector.Record, err error) (failed bool) {
	if err != nil {
		var denied *optionalReadDenied
		if errors.As(err, &denied) && len(denied.denials) > 0 {
			o.Warnings = append(o.Warnings, fmt.Sprintf("%s/%s: %s", service, region, denied.Error()))
			for _, entry := range denied.denials {
				o.WarningObservations = append(o.WarningObservations, collector.WarningObservation{
					Boundary:    collector.Boundary{AccountID: accountID, Region: region, ServiceKind: service},
					WarningKind: optionalDenialWarningKind(entry), ErrorClass: optionalDenialErrorClass(entry),
					Message:        optionalDenialMessage(entry),
					SourceRecordID: entry.operation + ":" + entry.resource,
					Attributes:     optionalDenialAttributes(entry),
				})
			}
		} else {
			o.Warnings = append(o.Warnings, fmt.Sprintf("%s/%s: %s", service, region, firstLine(err.Error())))
			observation := loaderFailedObservation(service, region, err)
			observation.Boundary.AccountID = accountID
			o.WarningObservations = append(o.WarningObservations, observation)
			return true
		}
	}
	for _, item := range listed {
		o.appendRecordObservations(item, accountID)
	}
	return false
}

// recordBudgetExhausted degrades one service-region pair that was never read
// because the claim budget was spent. The pair is an ordinary failure, so an
// all-exhausted claim still fails instead of retiring evidence.
func (o *Outcome) recordBudgetExhausted(accountID, service, region string) {
	o.Warnings = append(o.Warnings, fmt.Sprintf("%s/%s: claim budget exhausted before the service was read", service, region))
	o.WarningObservations = append(o.WarningObservations, collector.WarningObservation{
		Boundary:    collector.Boundary{AccountID: accountID, Region: region, ServiceKind: service},
		WarningKind: awsv1.WarningKindLoaderFailed, ErrorClass: awsv1.ErrorClassNetworkTimeout,
		Message:        service + "/" + region + " loader skipped (claim budget exhausted)",
		SourceRecordID: service + ":" + region,
		Attributes: map[string]any{
			"operation": "Load", "resource": "region:" + region,
			"effect": "loader-failed", "error_code": errorCodeClaimBudgetExhausted,
		},
	})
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
// the last failure.
func (c Collector) retryThrottled(ctx context.Context, outcome *Outcome, accountID, region string, reader regionReader, deferred []deferredService) (ordinaryFailure bool) {
	for _, d := range deferred {
		log := c.logger().With("service", d.service, "region", region)
		remaining, bounded := c.remainingBudget(ctx)
		if ctx.Err() != nil || (bounded && remaining < 2*reader.retry.maxBackoff) {
			log.Warn("throttled service retry skipped: claim budget too small",
				"remaining_budget_ms", remaining.Milliseconds(), "required_budget_ms", (2 * reader.retry.maxBackoff).Milliseconds())
			ordinaryFailure = outcome.recordServiceResult(accountID, d.service, region, nil, d.err) || ordinaryFailure
			continue
		}
		log.Info("throttled service retry attempted", "remaining_budget_ms", remaining.Milliseconds())
		listed, err := d.load(ctx, reader.cfg, reader.identity)
		if outcome.recordServiceResult(accountID, d.service, region, listed, err) {
			_, code := loaderErrorClass(err)
			log.Warn("throttled service retry exhausted", "error_code", code)
			ordinaryFailure = true
			continue
		}
		log.Info("throttled service retry recovered")
	}
	return ordinaryFailure
}
