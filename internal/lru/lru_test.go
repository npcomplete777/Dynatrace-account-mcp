package lru_test

import (
	"testing"
	"testing/synctest"
	"time"

	"dynatrace-account-mcp/internal/lru"
)

func TestLRUEvictionOrderAndTTL(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := lru.New[string, int](3)
		c.Put("a", 1)
		c.Put("b", 2)
		c.Put("c", 3)

		// Promote "a" to MRU so "b" becomes LRU.
		if v, ok := c.Get("a"); !ok || v != 1 {
			t.Fatalf("Get(a) = (%d, %v), want (1, true)", v, ok)
		}

		// Inserting "d" must evict "b".
		c.Put("d", 4)
		if _, ok := c.Get("b"); ok {
			t.Fatal("expected 'b' to be evicted as LRU")
		}
		if c.Len() != 3 {
			t.Fatalf("Len() = %d, want 3", c.Len())
		}

		// TTL expiration in virtual time.
		c.PutWithTTL("ephemeral", 99, 5*time.Second)
		if v, ok := c.Get("ephemeral"); !ok || v != 99 {
			t.Fatalf("before TTL Get(ephemeral) = (%d, %v)", v, ok)
		}
		time.Sleep(6 * time.Second)
		if _, ok := c.Get("ephemeral"); ok {
			t.Fatal("expected 'ephemeral' to expire after 6s virtual time")
		}
	})
}
