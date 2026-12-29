package resilience_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"dynatrace-account-mcp/internal/resilience"
)

func TestCircuitBreakerStateTransitionsInVirtualTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var trips atomic.Int32
		cb := resilience.NewBreaker(3, 10*time.Second, func() {
			trips.Add(1)
		})

		// 2 failures + 1 success resets failure count -> stays Closed.
		for range 2 {
			done, err := cb.Allow()
			if err != nil {
				t.Fatalf("Allow closed: %v", err)
			}
			done(false)
		}
		done, _ := cb.Allow()
		done(true)
		if cb.State() != resilience.StateClosed || trips.Load() != 0 {
			t.Fatalf("unexpected trip after healthy reset: state=%s trips=%d", cb.State(), trips.Load())
		}

		// 3 consecutive failures -> trips Open!
		for range 3 {
			d, err := cb.Allow()
			if err != nil {
				t.Fatalf("Allow before trip: %v", err)
			}
			d(false)
		}
		if cb.State() != resilience.StateOpen || trips.Load() != 1 {
			t.Fatalf("state=%s trips=%d, want Open & 1", cb.State(), trips.Load())
		}

		// Calls while Open fail fast with ErrCircuitOpen.
		if _, err := cb.Allow(); !errors.Is(err, resilience.ErrCircuitOpen) {
			t.Fatalf("Allow while Open err = %v, want ErrCircuitOpen", err)
		}

		// Advance 10s cooldown -> single Half-Open probe allowed while second concurrent caller rejected!
		time.Sleep(10 * time.Second)
		probeDone, err := cb.Allow()
		if err != nil {
			t.Fatalf("probe Allow after cooldown failed: %v", err)
		}
		if _, err2 := cb.Allow(); !errors.Is(err2, resilience.ErrCircuitOpen) {
			t.Fatalf("concurrent caller during Half-Open probe should fail fast, got %v", err2)
		}

		// Failed probe -> re-opens for another 10s!
		probeDone(false)
		if cb.State() != resilience.StateOpen || trips.Load() != 2 {
			t.Fatalf("after failed probe: state=%s trips=%d, want Open & 2", cb.State(), trips.Load())
		}

		// Advance another 10s -> probe succeeds -> resets to Closed!
		time.Sleep(10 * time.Second)
		probeDone2, err := cb.Allow()
		if err != nil {
			t.Fatalf("second probe Allow failed: %v", err)
		}
		probeDone2(true)
		if cb.State() != resilience.StateClosed {
			t.Fatalf("after healthy probe state = %s, want Closed", cb.State())
		}

		// Trip again, advance cooldown, and verify a CANCELED Half-Open probe
		// neither closes nor re-trips the circuit, allowing the next caller to probe!
		for range 3 {
			d, _ := cb.AllowCancelable()
			d(false, false)
		}
		time.Sleep(10 * time.Second)
		canceledProbe, err := cb.AllowCancelable()
		if err != nil {
			t.Fatalf("AllowCancelable probe: %v", err)
		}
		canceledProbe(false, true) // caller canceled mid-probe!
		if cb.State() != resilience.StateHalfOpen {
			t.Fatalf("after canceled probe state = %s, want HalfOpen", cb.State())
		}
		nextProbe, err := cb.AllowCancelable()
		if err != nil {
			t.Fatalf("next caller after canceled probe should immediately acquire probe slot: %v", err)
		}
		nextProbe(true, false)
		if cb.State() != resilience.StateClosed {
			t.Fatalf("after healthy follow-up probe state = %s, want Closed", cb.State())
		}
	})
}

func TestTokenBucketLimiterInVirtualTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 2 RPS with burst 2.
		lim := resilience.NewLimiter(2.0, 2)

		start := time.Now()
		for range 4 {
			if err := lim.Wait(t.Context()); err != nil {
				t.Fatalf("Wait failed: %v", err)
			}
		}
		elapsed := time.Since(start)
		// First 2 consume burst immediately (0s); 3rd waits 0.5s; 4th waits 0.5s -> ~1.0s virtual time!
		if elapsed < 900*time.Millisecond || elapsed > 1100*time.Millisecond {
			t.Fatalf("virtual elapsed for 4 calls @ 2 RPS (burst 2) = %v, want ~1s", elapsed)
		}

		// Caller whose deadline is shorter than required token wait fails fast!
		shortCtx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		if err := lim.Wait(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("short deadline err = %v, want DeadlineExceeded", err)
		}
	})
}
