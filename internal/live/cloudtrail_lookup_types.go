// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"errors"
	"time"

	awsv1 "github.com/eshu-hq/eshu-sdk/factschema/aws/v1"
)

var (
	// ErrLookupPermissionDenied indicates cloudtrail:LookupEvents was rejected
	// by AWS IAM or SCP policy (AccessDenied / Unauthorized).
	ErrLookupPermissionDenied = errors.New("cloudtrail lookup permission denied")
	// ErrLookupThrottled indicates cloudtrail:LookupEvents was throttled by AWS.
	ErrLookupThrottled = errors.New("cloudtrail lookup throttled")
)

// ActivityLookupClient is the dedicated, opt-in CloudTrail LookupEvents read
// surface used only by the bounded finding-anchored enricher. It exposes no
// Lake query or mutation APIs. Adapters must parse raw CloudTrailEvent JSON in
// memory, drop it, and return only strictly redacted event tuples.
type ActivityLookupClient interface {
	LookupActivity(ctx context.Context, req ActivityLookupRequest) (ActivityLookupResult, error)
}

// ActivityLookupRequest names one bounded finding-anchored LookupEvents query.
type ActivityLookupRequest struct {
	AnchorKind  string
	AnchorValue string
	WindowStart time.Time
	WindowEnd   time.Time
	MaxEvents   int
}

// ActivityLookupResult carries bounded, redacted event tuples for one query.
type ActivityLookupResult struct {
	Events    []awsv1.CloudTrailActivityEvent
	Truncated bool
}

// LookupRateLimiter paces LookupEvents calls below AWS's 2 TPS quota.
type LookupRateLimiter interface {
	Wait(ctx context.Context) error
}

// CloudTrailLookupConfig is the per-target opt-in for bounded enrichment.
type CloudTrailLookupConfig struct {
	Enabled bool `json:"enabled"`
}
