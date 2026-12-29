package dnssec

import (
	"container/list"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type dsState uint8

const (
	dsSecure   dsState = iota + 1 // signed delegation with a usable DS
	dsNotCut                      // no zone cut at this name
	dsInsecure                    // unsigned (or unusably signed) delegation
)

type cacheKey struct {
	owner string
	rtype uint16 // dns.TypeDNSKEY or dns.TypeDS
}

// entry is a validated fact. It is immutable once stored.
type entry struct {
	keys  []*dns.DNSKEY
	ds    []*dns.DS
	state dsState
	// why an insecure delegation is one, and the key that signed a DNSKEY set.
	why       unsigned
	algorithm uint8
	keyTag    uint16
	// expires is the end of the entry's cache lifetime.
	expires time.Time
	// sigExpires is the earliest expiration of the signatures behind it.
	sigExpires time.Time
}

type cacheItem struct {
	key   cacheKey
	value *entry
}

// maxEntryLifetime caps how long a chain fact is kept, whatever its TTL.
const maxEntryLifetime = 24 * time.Hour

// cache is a bounded LRU.
type cache struct {
	mu    sync.Mutex
	max   int
	order *list.List
	items map[cacheKey]*list.Element
}

func newCache(limit int) *cache {
	return &cache{max: limit, order: list.New(), items: map[cacheKey]*list.Element{}}
}

func (c *cache) get(k cacheKey, now time.Time) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	el := c.items[k]
	if el == nil {
		return nil
	}
	e := el.Value.(*cacheItem).value
	if !now.Before(e.expires) {
		c.order.Remove(el)
		delete(c.items, k)
		return nil
	}
	c.order.MoveToFront(el)
	return e
}

func (c *cache) put(k cacheKey, e *entry, now time.Time) {
	if !now.Before(e.expires) {
		return
	}
	if limit := now.Add(maxEntryLifetime); e.expires.After(limit) {
		capped := *e
		capped.expires = limit
		e = &capped
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el := c.items[k]; el != nil {
		el.Value.(*cacheItem).value = e
		c.order.MoveToFront(el)
		return
	}
	c.items[k] = c.order.PushFront(&cacheItem{k, e})
	for c.order.Len() > c.max {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(*cacheItem).key)
	}
}
