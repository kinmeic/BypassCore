package dns

import (
	"container/list"
	"context"
	go_errors "errors"
	"sync"
	"time"

	"github.com/eugene/bypasscore/common"
	"github.com/eugene/bypasscore/common/errors"
	"github.com/eugene/bypasscore/common/signal/pubsub"
	"github.com/eugene/bypasscore/common/task"
	dns_feature "github.com/eugene/bypasscore/features/dns"

	"golang.org/x/net/dns/dnsmessage"
)

// Per upstream, including when stale answers are kept indefinitely.
// The byte budget estimates retained storage, not process RSS.
const (
	defaultCacheEntries = 16384
	defaultCacheBytes   = 16 << 20
)

type cacheEntry struct {
	record
	order *list.Element
	bytes int
}

type CacheController struct {
	name            string
	disableCache    bool
	serveStale      bool
	serveExpiredTTL int32

	ips                         map[string]*cacheEntry
	order                       list.List // oldest update first, reads remain lock-shared
	bytes, maxBytes, maxEntries int

	sync.RWMutex
	pub          *pubsub.Service
	cacheCleanup *task.Periodic

	inflightMu sync.Mutex
	inflight   map[string]*inflightCall
	closeOnce  sync.Once
	closeErr   error
	closed     bool
	done       chan struct{}
}

func (c *CacheController) Close() error {
	c.closeOnce.Do(func() {
		c.Lock()
		c.closed = true
		c.ips = nil
		c.order.Init()
		c.bytes = 0
		close(c.done)
		_ = c.cacheCleanup.Close()
		c.Unlock()
		c.closeErr = c.pub.Close()
	})
	return c.closeErr
}

func NewCacheController(name string, disableCache bool, serveStale bool, serveExpiredTTL uint32) *CacheController {
	c := &CacheController{
		name:            name,
		disableCache:    disableCache,
		serveStale:      serveStale,
		serveExpiredTTL: -int32(serveExpiredTTL),
		ips:             make(map[string]*cacheEntry),
		maxEntries:      defaultCacheEntries,
		maxBytes:        defaultCacheBytes,
		pub:             pubsub.NewService(),
		done:            make(chan struct{}),
	}

	c.cacheCleanup = &task.Periodic{
		Interval: 300 * time.Second,
		Execute:  c.CacheCleanup,
	}
	return c
}

// CacheCleanup removes expired families in the single authoritative map.
// A bounded map avoids background migration and stale copies of evicted keys.
func (c *CacheController) CacheCleanup() error {
	if c.serveStale && c.serveExpiredTTL == 0 {
		return nil
	}
	cutoff := time.Now()
	if c.serveStale {
		cutoff = cutoff.Add(time.Duration(c.serveExpiredTTL) * time.Second)
	}
	c.Lock()
	defer c.Unlock()
	for name, e := range c.ips {
		rec := e.record
		if rec.A != nil && rec.A.Expire.Before(cutoff) {
			rec.A = nil
		}
		if rec.AAAA != nil && rec.AAAA.Expire.Before(cutoff) {
			rec.AAAA = nil
		}
		if rec != e.record {
			c.replaceLocked(name, rec, false)
		}
	}
	return nil
}

func recordBytes(name string, rec record) int {
	// Entry, map/list overhead, then headers and address slice capacities.
	size := 192 + len(name)
	for _, r := range []*IPRecord{rec.A, rec.AAAA} {
		if r != nil {
			size += 128 + 24*cap(r.IP)
			for _, ip := range r.IP {
				size += cap(ip)
			}
		}
	}
	return size
}

func (c *CacheController) removeLocked(name string) {
	e := c.ips[name]
	c.bytes -= e.bytes
	c.order.Remove(e.order)
	delete(c.ips, name)
}

// replaceLocked accounts for both address families together. Invalidation
// and expiration never promote the remaining family in the eviction queue.
func (c *CacheController) replaceLocked(name string, rec record, refresh bool) {
	e := c.ips[name]
	size := recordBytes(name, rec)
	if rec == (record{}) || size > c.maxBytes {
		if e != nil {
			c.removeLocked(name)
		}
		return
	}
	if e == nil {
		e = &cacheEntry{order: c.order.PushBack(name)}
		c.ips[name] = e
	} else {
		c.bytes -= e.bytes
		if refresh {
			c.order.MoveToBack(e.order)
		}
	}
	e.record, e.bytes = rec, size
	c.bytes += size
	for len(c.ips) > c.maxEntries || c.bytes > c.maxBytes {
		c.removeLocked(c.order.Front().Value.(string))
	}
}

func (c *CacheController) updateRecord(req *dnsRequest, rep *IPRecord) {
	select {
	case <-c.done:
		return
	default:
	}
	// Publish only after the cache write or invalidation is visible. A
	// subscriber can immediately finish the flight and start another lookup.
	c.storeRecord(req, rep)
	switch req.reqType {
	case dnsmessage.TypeA:
		c.pub.Publish(req.domain+"4", rep)
	case dnsmessage.TypeAAAA:
		c.pub.Publish(req.domain+"6", rep)
	}
}

func (c *CacheController) storeRecord(req *dnsRequest, rep *IPRecord) {
	rtt := time.Since(req.start)
	if c.disableCache {
		errors.LogInfo(context.Background(), c.name, " got answer: ", req.domain, " ", req.reqType, " -> ", rep.IP, ", rtt: ", rtt)
		return
	}
	// Never cache transient or protocol errors (SERVFAIL, REFUSED, FORMERR,
	// BADVERS, etc.), and never let them overwrite existing cached entries.
	if rep.RCode != dnsmessage.RCodeSuccess && rep.RCode != dnsmessage.RCodeNameError {
		return
	}
	// An authoritative negative answer marked NoCache (e.g. SOA TTL=0) must
	// not be cached, but it should still evict any stale entry for that family.
	if rep.NoCache {
		c.evictFamily(req.domain, req.reqType)
		return
	}

	c.Lock()
	if c.closed {
		c.Unlock()
		return
	}
	lockWait := time.Since(req.start) - rtt

	newRec := record{}
	oldRec := c.ips[req.domain]
	var pubRecord *IPRecord
	var pubSuffix string

	switch req.reqType {
	case dnsmessage.TypeA:
		newRec.A = rep
		if oldRec != nil && oldRec.AAAA != nil {
			newRec.AAAA = oldRec.AAAA
			pubRecord = oldRec.AAAA
		}
		pubSuffix = "6"
	case dnsmessage.TypeAAAA:
		newRec.AAAA = rep
		if oldRec != nil && oldRec.A != nil {
			newRec.A = oldRec.A
			pubRecord = oldRec.A
		}
		pubSuffix = "4"
	}

	c.replaceLocked(req.domain, newRec, true)
	// Starting cleanup under the lifecycle lock prevents a late response from
	// restarting its timer after Close has stopped it.
	if !c.serveStale || c.serveExpiredTTL != 0 {
		common.Must(c.cacheCleanup.Start())
	}
	c.Unlock()

	if pubRecord != nil {
		_, ttl, err := pubRecord.getIPs()
		if ttl > 0 && !go_errors.Is(err, errRecordNotFound) {
			c.pub.Publish(req.domain+pubSuffix, pubRecord)
		}
	}

	errors.LogInfo(context.Background(), c.name, " got answer: ", req.domain, " ", req.reqType, " -> ", rep.IP, ", rtt: ", rtt, ", lock: ", lockWait)
}

func (c *CacheController) evictFamily(domain string, reqType dnsmessage.Type) {
	c.Lock()
	defer c.Unlock()
	if c.closed {
		return
	}
	oldRec := c.ips[domain]
	if oldRec == nil {
		return
	}
	newRec := record{}
	switch reqType {
	case dnsmessage.TypeA:
		newRec.AAAA = oldRec.AAAA
	case dnsmessage.TypeAAAA:
		newRec.A = oldRec.A
	default:
		return
	}
	c.replaceLocked(domain, newRec, false)
}

func (c *CacheController) findRecords(domain string) *record {
	c.RLock()
	defer c.RUnlock()
	if e := c.ips[domain]; e != nil {
		snapshot := e.record
		return &snapshot
	}
	return nil
}

func (c *CacheController) registerSubscribers(domain string, option dns_feature.IPOption) (sub4 *pubsub.Subscriber, sub6 *pubsub.Subscriber) {
	// ipv4 and ipv6 belong to different subscription groups
	if option.IPv4Enable {
		sub4 = c.pub.Subscribe(domain + "4")
	}
	if option.IPv6Enable {
		sub6 = c.pub.Subscribe(domain + "6")
	}
	return
}

func closeSubscribers(sub4 *pubsub.Subscriber, sub6 *pubsub.Subscriber) {
	if sub4 != nil {
		sub4.Close()
	}
	if sub6 != nil {
		sub6.Close()
	}
}
