// Package resilience implements lock-free 3-state circuit breaking and
// context-aware token-bucket rate limiting for outbound Dynatrace API traffic.
package resilience

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// ErrCircuitOpen is returned immediately when the upstream circuit breaker is open.
var ErrCircuitOpen = errors.New("upstream Dynatrace circuit breaker is open due to consecutive 5xx/network failures")

// State represents one of the three standard circuit breaker states.
type State int32

const (
	StateClosed   State = 0
	StateOpen     State = 1
	StateHalfOpen State = 2
)

func (s State) String() string {
	switch s {
	case StateClosed:
		return "closed"
	case StateOpen:
		return "open"
	case StateHalfOpen:
		return "half-open"
	default:
		return "unknown"
	}
}

// Breaker is a lock-free atomic 3-state circuit breaker (Closed -> Open -> Half-Open).
//   - Closed: all requests proceed; consecutive 5xx/network failures increment a counter.
//     Reaching threshold atomically trips the breaker to Open for cooldown duration.
//   - Open: requests fail fast (<1us) with ErrCircuitOpen until cooldown elapses,
//     at which point exactly ONE caller CAS-transitions the state to Half-Open to probe.
//   - Half-Open: while the single probe is in flight, concurrent callers fail fast;
//     if the probe succeeds, the breaker resets to Closed; if it fails, it re-opens
//     for another full cooldown window.
type Breaker struct {
	threshold int32
	cooldown  time.Duration
	onTrip    func()

	state        atomic.Int32
	failures     atomic.Int32
	openUntilNs  atomic.Int64
	probeRunning atomic.Bool
}

// NewBreaker constructs a Breaker. If threshold <= 0, the breaker is disabled
// (Allow always succeeds).
func NewBreaker(threshold int, cooldown time.Duration, onTrip func()) *Breaker {
	if cooldown <= 0 {
		cooldown = 15 * time.Second
	}
	return &Breaker{
		threshold: int32(threshold),
		cooldown:  cooldown,
		onTrip:    onTrip,
	}
}

// State returns the current breaker state.
func (b *Breaker) State() State {
	if b == nil || b.threshold <= 0 {
		return StateClosed
	}
	s := State(b.state.Load())
	if s == StateOpen && time.Now().UnixNano() >= b.openUntilNs.Load() {
		return StateHalfOpen
	}
	return s
}

// Allow checks whether an outbound request may proceed. It returns a done(healthy)
// callback that MUST be invoked once when the attempt finishes. For transport code
// that also distinguishes caller-side context cancellation from upstream health,
// prefer AllowCancelable.
func (b *Breaker) Allow() (done func(healthy bool), err error) {
	cb, err := b.AllowCancelable()
	if err != nil {
		return nil, err
	}
	return func(healthy bool) { cb(healthy, false) }, nil
}

// AllowCancelable checks whether an outbound request may proceed and returns a
// done(healthy, canceled) callback:
//   - canceled=true: caller's own context expired before upstream responded;
//     Closed failure counters are untouched and Half-Open releases its probe slot
//     neutrally without closing or re-tripping the breaker.
//   - healthy=true, canceled=false: upstream responded <500; resets failures / closes breaker.
//   - healthy=false, canceled=false: upstream >=500 or network transport error; counts toward trip.
func (b *Breaker) AllowCancelable() (done func(healthy, canceled bool), err error) {
	if b == nil || b.threshold <= 0 {
		return func(bool, bool) {}, nil
	}

	switch State(b.state.Load()) {
	case StateClosed:
		var once sync.Once
		return func(healthy, canceled bool) {
			once.Do(func() {
				if !canceled {
					b.recordClosedOutcome(healthy)
				}
			})
		}, nil

	case StateOpen:
		now := time.Now().UnixNano()
		until := b.openUntilNs.Load()
		if now < until {
			rem := time.Duration(until - now).Round(100 * time.Millisecond)
			return nil, fmt.Errorf("%w (retrying probe in %s)", ErrCircuitOpen, rem)
		}
		// Claim the single probe slot BEFORE transitioning Open -> HalfOpen so
		// no concurrent reader observing HalfOpen can ever claim a second probe.
		if !b.probeRunning.CompareAndSwap(false, true) {
			return nil, ErrCircuitOpen
		}
		b.state.CompareAndSwap(int32(StateOpen), int32(StateHalfOpen))
		return b.newProbeCallback(), nil

	case StateHalfOpen:
		if !b.probeRunning.CompareAndSwap(false, true) {
			return nil, ErrCircuitOpen
		}
		return b.newProbeCallback(), nil

	default:
		return func(bool, bool) {}, nil
	}
}

func (b *Breaker) recordClosedOutcome(healthy bool) {
	if healthy {
		if b.failures.Load() != 0 {
			b.failures.Store(0)
		}
		return
	}
	n := b.failures.Add(1)
	if n >= b.threshold {
		b.openUntilNs.Store(time.Now().Add(b.cooldown).UnixNano())
		if b.state.CompareAndSwap(int32(StateClosed), int32(StateOpen)) {
			if b.onTrip != nil {
				b.onTrip()
			}
		}
	}
}

func (b *Breaker) newProbeCallback() func(healthy, canceled bool) {
	var once sync.Once
	return func(healthy, canceled bool) {
		once.Do(func() {
			if canceled {
				// Release probe slot neutrally so the next live caller can probe.
				b.probeRunning.Store(false)
				return
			}
			if healthy {
				b.failures.Store(0)
				b.state.Store(int32(StateClosed))
				b.probeRunning.Store(false)
				return
			}
			b.openUntilNs.Store(time.Now().Add(b.cooldown).UnixNano())
			b.state.Store(int32(StateOpen))
			b.probeRunning.Store(false)
			if b.onTrip != nil {
				b.onTrip()
			}
		})
	}
}

// Limiter is a zero-dependency, context-aware token-bucket rate limiter.
type Limiter struct {
	rate  float64 // tokens per second (<= 0 means unlimited)
	burst float64

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// NewLimiter constructs a token-bucket rate limiter allowing rps sustained
// requests per second with the given burst capacity. If rps <= 0, Wait is a no-op.
func NewLimiter(rps float64, burst int) *Limiter {
	if rps <= 0 {
		return &Limiter{}
	}
	if burst < 1 {
		burst = max(1, int(rps*2))
	}
	return &Limiter{
		rate:   rps,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   time.Now(),
	}
}

// Wait blocks until one token is available or ctx expires.
func (l *Limiter) Wait(ctx context.Context) error {
	if l == nil || l.rate <= 0 {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.last).Seconds()
		if elapsed > 0 {
			l.tokens = min(l.burst, l.tokens+elapsed*l.rate)
			l.last = now
		}
		if l.tokens >= 1.0 {
			l.tokens -= 1.0
			l.mu.Unlock()
			return nil
		}
		deficit := 1.0 - l.tokens
		waitDur := time.Duration(deficit / l.rate * float64(time.Second))
		l.mu.Unlock()

		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < waitDur {
			return context.DeadlineExceeded
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
}
