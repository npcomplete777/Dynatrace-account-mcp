package flight_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"dynatrace-account-mcp/internal/flight"
)

func TestGroupCoalescesAndSurvivesPartialCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g flight.Group[string, string]
		var calls atomic.Int32

		const n = 10
		var wg sync.WaitGroup
		vals := make([]string, n)
		errs := make([]error, n)

		for i := range n {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ctx := t.Context()
				if idx < 3 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, 25*time.Millisecond)
					defer cancel()
				}
				vals[idx], errs[idx], _ = g.Do(ctx, "jwks", func(fctx context.Context) (string, error) {
					calls.Add(1)
					select {
					case <-time.After(200 * time.Millisecond):
						return "keyset-v1", nil
					case <-fctx.Done():
						return "", fctx.Err()
					}
				})
			}(i)
		}
		wg.Wait()

		for i := range 3 {
			if !errors.Is(errs[i], context.DeadlineExceeded) {
				t.Fatalf("caller %d err = %v, want DeadlineExceeded", i, errs[i])
			}
		}
		for i := 3; i < n; i++ {
			if errs[i] != nil || vals[i] != "keyset-v1" {
				t.Fatalf("caller %d = (%q, %v), want (keyset-v1, nil)", i, vals[i], errs[i])
			}
		}
		if calls.Load() != 1 {
			t.Fatalf("underlying fn calls = %d, want 1", calls.Load())
		}
	})
}

func TestGroupAbortsWhenLastWaiterCancelsAndRecoversPanics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var g flight.Group[int, int]
		var canceled atomic.Bool

		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
				defer cancel()
				_, _, _ = g.Do(ctx, 1, func(fctx context.Context) (int, error) {
					<-fctx.Done()
					canceled.Store(true)
					return 0, fctx.Err()
				})
			}()
		}
		wg.Wait()
		synctest.Wait()

		if !canceled.Load() {
			t.Fatal("expected flightCtx to cancel when last waiter timed out")
		}

		// Panic recovery: must return an error rather than deadlocking waiters.
		_, err, _ := g.Do(t.Context(), 2, func(context.Context) (int, error) {
			panic("boom inside flight")
		})
		if err == nil || !strings.Contains(err.Error(), "boom inside flight") {
			t.Fatalf("panic recovery err = %v, want boom error", err)
		}
	})
}
