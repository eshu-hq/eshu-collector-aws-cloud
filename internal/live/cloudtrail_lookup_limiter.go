// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"fmt"
	"sync"
	"time"
)

const (
	// DefaultLookupRatePerSecond paces LookupEvents below AWS's 2 TPS quota.
	DefaultLookupRatePerSecond = 1.0
	// DefaultLookupBurst caps burst to 1.
	DefaultLookupBurst        = 1
	defaultLookupMinInterval  = time.Second
	lookupLimiterKeySeparator = "\x00"
	_                         = DefaultLookupBurst
	_                         = DefaultLookupRatePerSecond
)

// PacedLookupLimiter enforces at most 1 req/s with burst 1.
type PacedLookupLimiter struct {
	mu          sync.Mutex
	minInterval time.Duration
	now         func() time.Time
	sleep       func(context.Context, time.Duration) error
	hasLast     bool
	nextAllowed time.Time
}

// NewPacedLookupLimiter constructs a burst-1 limiter; nil now/sleep default.
func NewPacedLookupLimiter(minInterval time.Duration, now func() time.Time, sleep func(context.Context, time.Duration) error) *PacedLookupLimiter {
	if minInterval <= 0 {
		minInterval = defaultLookupMinInterval
	}
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = sleepWithContext
	}
	return &PacedLookupLimiter{minInterval: minInterval, now: now, sleep: sleep}
}

// Wait blocks until the next slot is permitted or ctx is canceled.
func (l *PacedLookupLimiter) Wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("cloudtrail lookup limiter wait: %w", err)
	}
	l.mu.Lock()
	current := l.now()
	var waitDur time.Duration
	if !l.hasLast || !current.Before(l.nextAllowed) {
		l.hasLast = true
		l.nextAllowed = current.Add(l.minInterval)
	} else {
		waitDur = l.nextAllowed.Sub(current)
		l.nextAllowed = l.nextAllowed.Add(l.minInterval)
	}
	l.mu.Unlock()
	if waitDur <= 0 {
		return nil
	}
	return l.sleep(ctx, waitDur)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("cloudtrail lookup limiter sleep: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// sharedLookupLimiters is the process-shared registry keyed by
// (account, region) so concurrent claims in this process share one limiter.
var sharedLookupLimiters struct {
	mu sync.Mutex
	m  map[string]*PacedLookupLimiter
}

func sharedLookupLimiter(accountID, region string) *PacedLookupLimiter {
	key := accountID + lookupLimiterKeySeparator + region
	sharedLookupLimiters.mu.Lock()
	defer sharedLookupLimiters.mu.Unlock()
	if sharedLookupLimiters.m == nil {
		sharedLookupLimiters.m = make(map[string]*PacedLookupLimiter)
	}
	if lim, ok := sharedLookupLimiters.m[key]; ok {
		return lim
	}
	lim := NewPacedLookupLimiter(defaultLookupMinInterval, nil, nil)
	sharedLookupLimiters.m[key] = lim
	return lim
}
