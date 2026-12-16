// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package live

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestSharedLimiterRegistryAndConcurrency(t *testing.T) {
	t.Parallel()
	a1 := sharedLookupLimiter("999988887777", "eu-west-1")
	a2 := sharedLookupLimiter("999988887777", "eu-west-1")
	b := sharedLookupLimiter("999988887777", "eu-central-1")
	if a1 != a2 || a1 == b {
		t.Fatal("registry must share per (account,region) and split by region")
	}
	// Same (account, region): N concurrent callers on a fixed clock must
	// record cumulative pacing sleeps of at least (N-1)*1s, proving strict
	// 1 req/s burst-1 serialization (sleeps are 0,1s,2s,...,N-1s).
	type sleepRecorder struct {
		mu     sync.Mutex
		sleeps []time.Duration
	}
	newRecorder := func() (*sleepRecorder, func(context.Context, time.Duration) error) {
		rec := &sleepRecorder{}
		return rec, func(_ context.Context, d time.Duration) error {
			rec.mu.Lock()
			defer rec.mu.Unlock()
			rec.sleeps = append(rec.sleeps, d)
			return nil
		}
	}
	totalSleep := func(rec *sleepRecorder) time.Duration {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		var total time.Duration
		for _, d := range rec.sleeps {
			total += d
		}
		return total
	}
	fixedClock := func() time.Time { return time.Unix(0, 0) }
	const callers = 20
	rec, sleep := newRecorder()
	lim := NewPacedLookupLimiter(time.Second, fixedClock, sleep)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := lim.Wait(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got, want := totalSleep(rec), (callers-1)*time.Second; got < want {
		t.Fatalf("same-key cumulative pacing sleep = %v, want >= %v (sleeps=%v)", got, want, rec.sleeps)
	}
	// Distinct (account, region) keys do not block each other: the first
	// caller on each independent limiter records no pacing sleep.
	recA, sleepA := newRecorder()
	recB, sleepB := newRecorder()
	limA := NewPacedLookupLimiter(time.Second, fixedClock, sleepA)
	limB := NewPacedLookupLimiter(time.Second, fixedClock, sleepB)
	var wgDistinct sync.WaitGroup
	for _, lim := range []*PacedLookupLimiter{limA, limB} {
		wgDistinct.Add(1)
		go func(l *PacedLookupLimiter) {
			defer wgDistinct.Done()
			if err := l.Wait(context.Background()); err != nil {
				t.Error(err)
			}
		}(lim)
	}
	wgDistinct.Wait()
	if got := totalSleep(recA) + totalSleep(recB); got != 0 {
		t.Fatalf("distinct-key pacing sleep = %v, want 0 (keys must not block each other)", got)
	}
}
