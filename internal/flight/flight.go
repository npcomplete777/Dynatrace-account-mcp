// Package flight provides a generic, context-aware singleflight call
// coalescing group inspired by Tailscale's util/singleflight.
//
// Unlike golang.org/x/sync/singleflight:
//   - Keys and return values are strongly typed via Go generics (zero boxing).
//   - Work executes under a context detached from any single caller
//     (context.WithoutCancel) so Caller A disconnecting never aborts Caller B.
//   - Active waiters are reference-counted: if ALL waiting callers cancel or
//     time out, the shared execution context is canceled immediately so no
//     orphaned upstream HTTP/SSO/Grail work leaks.
//   - Panics inside fn are recovered and converted into errors so waiting
//     goroutines can never deadlock on an unclosed channel.
package flight

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
)

type call[V any] struct {
	done    chan struct{}
	val     V
	err     error
	waiters int
	cancel  context.CancelFunc
}

// Group coalesces concurrent executions for identical comparable keys K.
// The zero value is ready for concurrent use.
type Group[K comparable, V any] struct {
	mu    sync.Mutex
	calls map[K]*call[V]
}

// Do executes fn at most once for a given key while an execution is in flight,
// sharing the result (val, err, shared) among all concurrent callers whose ctx
// remains live. If a caller's ctx expires first, Do returns (zero, ctx.Err(), true)
// for that caller while keeping the underlying flight alive as long as at least
// one waiter remains.
func (g *Group[K, V]) Do(ctx context.Context, key K, fn func(flightCtx context.Context) (V, error)) (val V, err error, shared bool) {
	if err := ctx.Err(); err != nil {
		var zero V
		return zero, err, false
	}

	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[K]*call[V])
	}
	if c, ok := g.calls[key]; ok {
		c.waiters++
		g.mu.Unlock()
		v, werr := g.wait(ctx, key, c)
		return v, werr, true
	}

	flightCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	c := &call[V]{
		done:    make(chan struct{}),
		waiters: 1,
		cancel:  cancel,
	}
	g.calls[key] = c
	g.mu.Unlock()

	go g.run(flightCtx, key, c, fn)

	v, werr := g.wait(ctx, key, c)
	return v, werr, false
}

func (g *Group[K, V]) run(flightCtx context.Context, key K, c *call[V], fn func(context.Context) (V, error)) {
	defer func() {
		if rec := recover(); rec != nil {
			c.err = fmt.Errorf("singleflight panic: %v\n%s", rec, debug.Stack())
		}
		c.cancel()
		g.mu.Lock()
		if g.calls[key] == c {
			delete(g.calls, key)
		}
		g.mu.Unlock()
		close(c.done)
	}()

	c.val, c.err = fn(flightCtx)
}

func (g *Group[K, V]) wait(ctx context.Context, key K, c *call[V]) (V, error) {
	select {
	case <-c.done:
		return c.val, c.err
	case <-ctx.Done():
		g.mu.Lock()
		c.waiters--
		last := c.waiters <= 0
		if last && g.calls[key] == c {
			delete(g.calls, key)
		}
		g.mu.Unlock()
		if last {
			c.cancel()
		}
		var zero V
		return zero, ctx.Err()
	}
}
