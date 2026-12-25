package dns

import (
	"context"
	go_errors "errors"
	stdnet "net"
	"sync"
	"time"

	"github.com/eugene/bypasscore/common/errors"
	"github.com/eugene/bypasscore/common/log"
	"github.com/eugene/bypasscore/common/net"
	"github.com/eugene/bypasscore/features/dns"
)

type CachedNameserver interface {
	getCacheController() *CacheController

	sendQuery(ctx context.Context, noResponseErrCh chan<- error, fqdn string, option dns.IPOption)
}

// queryIP is called from dns.Server->queryIPTimeout
func queryIP(ctx context.Context, s CachedNameserver, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	fqdn := Fqdn(domain)

	cache := s.getCacheController()
	select {
	case <-cache.done:
		return nil, 0, stdnet.ErrClosed
	default:
	}
	if !cache.disableCache {
		if rec := cache.findRecords(fqdn); rec != nil {
			if option.IPv4Enable && rec.A == nil || option.IPv6Enable && rec.AAAA == nil {
				return fetch(ctx, s, fqdn, option)
			}
			ips, ttl, err := merge(option, rec.A, rec.AAAA)
			if !go_errors.Is(err, errRecordNotFound) {
				if ttl > 0 {
					errors.LogDebugInner(ctx, err, cache.name, " cache HIT ", fqdn, " -> ", ips)
					log.Record(&log.DNSLog{Server: cache.name, Domain: fqdn, Result: ips, Status: log.DNSCacheHit, Elapsed: 0, Error: err})
					return ips, uint32(ttl), err
				}
				if cache.serveStale && err == nil && len(ips) > 0 && (cache.serveExpiredTTL == 0 || cache.serveExpiredTTL < ttl) {
					errors.LogDebugInner(ctx, err, cache.name, " cache OPTIMISTE ", fqdn, " -> ", ips)
					log.Record(&log.DNSLog{Server: cache.name, Domain: fqdn, Result: ips, Status: log.DNSCacheOptimiste, Elapsed: 0, Error: err})
					startFetch(ctx, s, fqdn, option)
					return ips, 1, err
				}
			}
		}
	} else {
		errors.LogDebug(ctx, "DNS cache is disabled. Querying IP for ", fqdn, " at ", cache.name)
	}

	return fetch(ctx, s, fqdn, option)
}

type inflightCall struct {
	done chan struct{}
	res  result

	mu   sync.Mutex
	rec4 *IPRecord
	rec6 *IPRecord
}

func (c *inflightCall) setV4(rec *IPRecord) {
	c.mu.Lock()
	c.rec4 = rec
	c.mu.Unlock()
}

func (c *inflightCall) setV6(rec *IPRecord) {
	c.mu.Lock()
	c.rec6 = rec
	c.mu.Unlock()
}

func (c *inflightCall) partialResult(option dns.IPOption) ([]net.IP, uint32, bool) {
	c.mu.Lock()
	rec4, rec6 := c.rec4, c.rec6
	c.mu.Unlock()
	ips, ttl, err := merge(option, rec4, rec6)
	if err != nil || len(ips) == 0 {
		return nil, 0, false
	}
	var rTTL uint32 = 1
	if ttl > 0 {
		rTTL = uint32(ttl)
	}
	return ips, rTTL, true
}

// Stale hits only need to start or join the exchange. They never need a
// waiting goroutine or an additional timeout timer.
func startFetch(ctx context.Context, s CachedNameserver, fqdn string, option dns.IPOption) *inflightCall {
	key := fqdn
	switch {
	case option.IPv4Enable && option.IPv6Enable:
		key = key + "46"
	case option.IPv4Enable:
		key = key + "4"
	case option.IPv6Enable:
		key = key + "6"
	}

	cache := s.getCacheController()
	cache.inflightMu.Lock()
	if cache.inflight == nil {
		cache.inflight = make(map[string]*inflightCall)
	}
	call, exists := cache.inflight[key]
	if !exists {
		call = &inflightCall{done: make(chan struct{})}
		cache.inflight[key] = call
	}
	cache.inflightMu.Unlock()

	if !exists {
		// A shared lookup must not inherit the first waiter's cancellation or
		// deadline. Bound the actual exchange independently using the client
		// timeout budget; every waiter still observes its own context below.
		timeout := clientTimeoutFromContext(ctx)
		go func() {
			defer func() {
				cache.inflightMu.Lock()
				if cache.inflight[key] == call {
					delete(cache.inflight, key)
				}
				cache.inflightMu.Unlock()
				close(call.done)
			}()
			fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
			defer cancel()
			call.res = doFetchWithState(fetchCtx, s, fqdn, option, call)
		}()
	}
	return call
}

func fetch(ctx context.Context, s CachedNameserver, fqdn string, option dns.IPOption) ([]net.IP, uint32, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	call := startFetch(ctx, s, fqdn, option)

	select {
	case <-call.done:
		return call.res.ips, call.res.ttl, call.res.error
	case <-ctx.Done():
		// If the shared lookup completed just as our context expired, return it.
		select {
		case <-call.done:
			if call.res.error == nil && len(call.res.ips) > 0 {
				return call.res.ips, call.res.ttl, nil
			}
		default:
		}
		// On deadline expiry for dual-stack queries, preserve any address family
		// that already succeeded instead of discarding it.
		if go_errors.Is(ctx.Err(), context.DeadlineExceeded) && option.IPv4Enable && option.IPv6Enable {
			if ips, ttl, ok := call.partialResult(option); ok {
				return ips, ttl, nil
			}
		}
		return nil, 0, ctx.Err()
	}
}

type result struct {
	ips []net.IP
	ttl uint32
	error
}

func doFetch(ctx context.Context, s CachedNameserver, fqdn string, option dns.IPOption) result {
	return doFetchWithState(ctx, s, fqdn, option, nil)
}

func doFetchWithState(ctx context.Context, s CachedNameserver, fqdn string, option dns.IPOption, call *inflightCall) result {
	cache := s.getCacheController()
	sub4, sub6 := cache.registerSubscribers(fqdn, option)
	defer closeSubscribers(sub4, sub6)

	var ch4, ch6 <-chan any
	var e4Ch, e6Ch chan error
	remaining := 0

	start := time.Now()
	// Associate transport failures with their family. An AAAA failure must not
	// consume the A subscription and then leave us waiting for the failed AAAA.
	if sub4 != nil {
		ch4 = sub4.Wait()
		e4Ch = make(chan error, 1)
		remaining++
		v4 := option
		v4.IPv6Enable = false
		s.sendQuery(ctx, e4Ch, fqdn, v4)
	}
	if sub6 != nil {
		ch6 = sub6.Wait()
		e6Ch = make(chan error, 1)
		remaining++
		v6 := option
		v6.IPv4Enable = false
		s.sendQuery(ctx, e6Ch, fqdn, v6)
	}

	var rec4, rec6 *IPRecord
	var err4, err6 error
	for remaining > 0 {
		select {
		case <-ctx.Done():
			if ch4 != nil {
				err4 = ctx.Err()
			}
			if ch6 != nil {
				err6 = ctx.Err()
			}
			remaining = 0
		case <-cache.done:
			if ch4 != nil {
				err4 = stdnet.ErrClosed
			}
			if ch6 != nil {
				err6 = stdnet.ErrClosed
			}
			remaining = 0
		case err := <-e4Ch:
			err4 = err
			ch4, e4Ch = nil, nil
			remaining--
		case msg := <-ch4:
			sub4.Close()
			if rec, ok := msg.(*IPRecord); ok {
				rec4 = rec
				if call != nil {
					call.setV4(rec)
				}
			}
			ch4, e4Ch = nil, nil
			remaining--
		case err := <-e6Ch:
			err6 = err
			ch6, e6Ch = nil, nil
			remaining--
		case msg := <-ch6:
			sub6.Close()
			if rec, ok := msg.(*IPRecord); ok {
				rec6 = rec
				if call != nil {
					call.setV6(rec)
				}
			}
			ch6, e6Ch = nil, nil
			remaining--
		}
	}

	var errs []error
	if err4 != nil {
		errs = append(errs, err4)
	}
	if err6 != nil {
		errs = append(errs, err6)
	}

	ips, ttl, err := merge(option, rec4, rec6, errs...)
	var rTTL uint32
	if ttl > 0 {
		rTTL = uint32(ttl)
	} else if ttl == 0 && go_errors.Is(err, errRecordNotFound) {
		rTTL = 0
	} else { // edge case: where a fast rep's ttl expires during the rtt of a slower, parallel query
		rTTL = 1
	}

	log.Record(&log.DNSLog{Server: cache.name, Domain: fqdn, Result: ips, Status: log.DNSQueried, Elapsed: time.Since(start), Error: err})
	return result{ips, rTTL, err}
}

func merge(option dns.IPOption, rec4 *IPRecord, rec6 *IPRecord, errs ...error) ([]net.IP, int32, error) {
	var allIPs []net.IP
	var rTTL int32 = dns.DefaultTTL

	mergeReq := option.IPv4Enable && option.IPv6Enable

	if option.IPv4Enable {
		ips, ttl, err := rec4.getIPs() // it's safe
		if !mergeReq {
			if go_errors.Is(err, errRecordNotFound) && len(errs) > 0 {
				return nil, ttl, errors.Combine(errs...)
			}
			return ips, ttl, err
		}
		if rec4 != nil && ttl < rTTL {
			rTTL = ttl
		}
		if len(ips) > 0 {
			allIPs = append(allIPs, ips...)
		} else {
			errs = append(errs, err)
		}
	}

	if option.IPv6Enable {
		ips, ttl, err := rec6.getIPs() // it's safe
		if !mergeReq {
			if go_errors.Is(err, errRecordNotFound) && len(errs) > 0 {
				return nil, ttl, errors.Combine(errs...)
			}
			return ips, ttl, err
		}
		if rec6 != nil && ttl < rTTL {
			rTTL = ttl
		}
		if len(ips) > 0 {
			allIPs = append(allIPs, ips...)
		} else {
			errs = append(errs, err)
		}
	}

	if len(allIPs) > 0 {
		return allIPs, rTTL, nil
	}
	if len(errs) == 2 && go_errors.Is(errs[0], errs[1]) {
		return nil, rTTL, errs[0]
	}
	return nil, rTTL, errors.Combine(errs...)
}
