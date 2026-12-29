// Package lru provides a concurrency-safe, generic O(1) bounded LRU cache
// with optional per-entry TTL expiration.
package lru

import (
	"container/list"
	"sync"
	"time"
)

type entry[K comparable, V any] struct {
	key       K
	val       V
	expiresAt time.Time // zero means no TTL expiration
}

// Cache is a thread-safe bounded Least-Recently-Used cache with O(1) Get, Put,
// GetOrCreate, and Delete operations.
type Cache[K comparable, V any] struct {
	mu       sync.Mutex
	capacity int
	ll       *list.List
	items    map[K]*list.Element
}

// New constructs a bounded Cache retaining at most capacity entries.
// Panics if capacity <= 0.
func New[K comparable, V any](capacity int) *Cache[K, V] {
	if capacity <= 0 {
		panic("lru.New: capacity must be > 0")
	}
	return &Cache[K, V]{
		capacity: capacity,
		ll:       list.New(),
		items:    make(map[K]*list.Element, min(capacity, 256)),
	}
}

// Get retrieves key if present and unexpired, promoting it to most-recently-used.
func (c *Cache[K, V]) Get(key K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		var zero V
		return zero, false
	}
	ent := el.Value.(*entry[K, V])
	if !ent.expiresAt.IsZero() && !time.Now().Before(ent.expiresAt) {
		c.removeElementLocked(el)
		var zero V
		return zero, false
	}
	c.ll.MoveToFront(el)
	return ent.val, true
}

// Put inserts or updates key with no TTL expiration, evicting the
// least-recently-used entry in O(1) if capacity is exceeded.
func (c *Cache[K, V]) Put(key K, val V) {
	c.PutWithExpiry(key, val, time.Time{})
}

// PutWithTTL inserts or updates key with the given positive TTL duration.
func (c *Cache[K, V]) PutWithTTL(key K, val V, ttl time.Duration) {
	var exp time.Time
	if ttl > 0 {
		exp = time.Now().Add(ttl)
	}
	c.PutWithExpiry(key, val, exp)
}

// PutWithExpiry inserts or updates key with an explicit expiration timestamp
// (zero time.Time means never expires).
func (c *Cache[K, V]) PutWithExpiry(key K, val V, expiresAt time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		ent := el.Value.(*entry[K, V])
		ent.val = val
		ent.expiresAt = expiresAt
		c.ll.MoveToFront(el)
		return
	}
	ent := &entry[K, V]{key: key, val: val, expiresAt: expiresAt}
	el := c.ll.PushFront(ent)
	c.items[key] = el
	if c.ll.Len() > c.capacity {
		c.evictOldestLocked()
	}
}

// GetOrCreate atomically returns the existing unexpired value for key (promoting
// it to MRU) or creates, stores, and returns makeVal() with optional ttl (<= 0
// means no TTL).
func (c *Cache[K, V]) GetOrCreate(key K, ttl time.Duration, makeVal func() V) (val V, existed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if el, ok := c.items[key]; ok {
		ent := el.Value.(*entry[K, V])
		if ent.expiresAt.IsZero() || now.Before(ent.expiresAt) {
			if ttl > 0 {
				ent.expiresAt = now.Add(ttl)
			}
			c.ll.MoveToFront(el)
			return ent.val, true
		}
		c.removeElementLocked(el)
	}
	v := makeVal()
	var exp time.Time
	if ttl > 0 {
		exp = now.Add(ttl)
	}
	el := c.ll.PushFront(&entry[K, V]{key: key, val: v, expiresAt: exp})
	c.items[key] = el
	if c.ll.Len() > c.capacity {
		c.evictOldestLocked()
	}
	return v, false
}

// TestAndSet inserts a struct{}-style marker or value and reports whether key
// was ALREADY present and unexpired (useful for exact-once idempotency ledgers).
func (c *Cache[K, V]) TestAndSet(key K, val V, ttl time.Duration) (alreadyPresent bool) {
	_, existed := c.GetOrCreate(key, ttl, func() V { return val })
	return existed
}

// Delete removes key from the cache if present.
func (c *Cache[K, V]) Delete(key K) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[key]; ok {
		c.removeElementLocked(el)
	}
}

// Len returns the current number of entries in the cache.
func (c *Cache[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

// Clear removes all entries from the cache in O(1).
func (c *Cache[K, V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ll.Init()
	c.items = make(map[K]*list.Element, min(c.capacity, 256))
}

func (c *Cache[K, V]) evictOldestLocked() {
	if back := c.ll.Back(); back != nil {
		c.removeElementLocked(back)
	}
}

func (c *Cache[K, V]) removeElementLocked(el *list.Element) {
	c.ll.Remove(el)
	ent := el.Value.(*entry[K, V])
	delete(c.items, ent.key)
}
