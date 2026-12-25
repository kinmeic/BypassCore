package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	bcnet "github.com/eugene/bypasscore/common/net"
	dns_feature "github.com/eugene/bypasscore/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

type delayedCachedNameserver struct {
	cache   *CacheController
	started chan struct{}
	once    sync.Once
}

func (s *delayedCachedNameserver) getCacheController() *CacheController { return s.cache }

func (s *delayedCachedNameserver) sendQuery(_ context.Context, _ chan<- error, fqdn string, option dns_feature.IPOption) {
	s.once.Do(func() { close(s.started) })
	go func() {
		time.Sleep(40 * time.Millisecond)
		if option.IPv4Enable {
			s.cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: fqdn, start: time.Now()},
				&IPRecord{IP: []bcnet.IP{{192, 0, 2, 1}}, Expire: time.Now().Add(time.Minute)})
		}
	}()
}

func TestFetchCancellationIsPerWaiter(t *testing.T) {
	server := &delayedCachedNameserver{
		cache:   NewCacheController("test", true, false, 0),
		started: make(chan struct{}),
	}
	defer server.cache.Close()

	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstDone := make(chan error, 1)
	go func() {
		_, _, err := fetch(firstCtx, server, "example.test.", dns_feature.IPOption{IPv4Enable: true})
		firstDone <- err
	}()
	<-server.started

	secondDone := make(chan result, 1)
	go func() {
		ips, ttl, err := fetch(context.Background(), server, "example.test.", dns_feature.IPOption{IPv4Enable: true})
		secondDone <- result{ips: ips, ttl: ttl, error: err}
	}()
	cancelFirst()

	if err := <-firstDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("first waiter error = %v, want context.Canceled", err)
	}
	second := <-secondDone
	if second.error != nil || len(second.ips) != 1 || second.ips[0].String() != "192.0.2.1" {
		t.Fatalf("second waiter = ips %v, ttl %d, err %v", second.ips, second.ttl, second.error)
	}
}

func TestCacheDoesNotStoreTransientErrors(t *testing.T) {
	tests := []struct {
		name  string
		rcode dnsmessage.RCode
	}{
		{name: "SERVFAIL", rcode: dnsmessage.RCodeServerFailure},
		{name: "REFUSED", rcode: dnsmessage.RCodeRefused},
		{name: "FORMERR", rcode: dnsmessage.RCodeFormatError},
		{name: "BADVERS", rcode: dnsmessage.RCode(16)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cache := NewCacheController("test", false, false, 0)
			defer cache.Close()
			domain := test.name + ".example.test."
			subscriber := cache.pub.Subscribe(domain + "4")
			defer subscriber.Close()

			// Transient error must not be cached when entry is absent.
			errRec := &IPRecord{
				RCode: test.rcode, Expire: time.Now().Add(time.Minute),
			}
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: domain, start: time.Now()}, errRec)

			select {
			case message := <-subscriber.Wait():
				if message != errRec {
					t.Fatalf("published record=%v, want %v", message, errRec)
				}
			case <-time.After(time.Second):
				t.Fatal("current lookup did not receive the upstream response")
			}
			if cached := cache.findRecords(domain); cached != nil {
				t.Fatalf("transient error was cached: %#v", cached)
			}

			// Transient error must also preserve an existing positive record.
			posRec := &IPRecord{
				RCode: dnsmessage.RCodeSuccess, IP: []bcnet.IP{{192, 0, 2, 1}}, Expire: time.Now().Add(time.Minute),
			}
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: domain, start: time.Now()}, posRec)
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: domain, start: time.Now()}, errRec)
			cached := cache.findRecords(domain)
			if cached == nil || cached.A != posRec {
				t.Fatalf("transient error overwrote existing positive record: %#v", cached)
			}
		})
	}
}

func TestCacheStoresNegativeAnswersAndEvictsStaleOnNoCache(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rcode dnsmessage.RCode
	}{
		{name: "NXDOMAIN", rcode: dnsmessage.RCodeNameError},
		{name: "NODATA", rcode: dnsmessage.RCodeSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cache := NewCacheController("test", false, true, 0)
			defer cache.Close()
			domain := tc.name + ".example.test."
			staleA := &IPRecord{RCode: dnsmessage.RCodeSuccess, IP: []bcnet.IP{{192, 0, 2, 1}}, Expire: time.Now().Add(-time.Second)}
			posAAAA := &IPRecord{RCode: dnsmessage.RCodeSuccess, IP: []bcnet.IP{bcnet.ParseAddress("2001:db8::1").IP()}, Expire: time.Now().Add(time.Minute)}
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: domain, start: time.Now()}, staleA)
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeAAAA, domain: domain, start: time.Now()}, posAAAA)

			// Cacheable negative answer stores itself and replaces stale A.
			neg := &IPRecord{RCode: tc.rcode, Expire: time.Now().Add(30 * time.Second)}
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: domain, start: time.Now()}, neg)
			got := cache.findRecords(domain)
			if got == nil || got.A != neg || got.AAAA != posAAAA {
				t.Fatalf("expected cacheable %s to replace A and preserve AAAA, got %#v", tc.name, got)
			}

			// NoCache negative answer is not cached, and evicts stale A without touching AAAA.
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: domain, start: time.Now()}, staleA)
			noCacheNeg := &IPRecord{RCode: tc.rcode, Expire: time.Now(), NoCache: true}
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: domain, start: time.Now()}, noCacheNeg)
			got = cache.findRecords(domain)
			if got == nil || got.A != nil || got.AAAA != posAAAA {
				t.Fatalf("expected NoCache %s to evict A and preserve AAAA, got %#v", tc.name, got)
			}

			// Evicting the last remaining family removes the domain entry entirely.
			cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeAAAA, domain: domain, start: time.Now()}, noCacheNeg)
			if got := cache.findRecords(domain); got != nil {
				t.Fatalf("expected domain entry to be deleted after evicting both families, got %#v", got)
			}
		})
	}
}

type countingIPv4OnlyServer struct {
	cache   *CacheController
	aCalls  int
	a6Calls int
	mu      sync.Mutex
}

func (s *countingIPv4OnlyServer) getCacheController() *CacheController { return s.cache }
func (s *countingIPv4OnlyServer) sendQuery(_ context.Context, _ chan<- error, fqdn string, option dns_feature.IPOption) {
	go func() {
		s.mu.Lock()
		if option.IPv4Enable {
			s.aCalls++
		}
		if option.IPv6Enable {
			s.a6Calls++
		}
		s.mu.Unlock()
		if option.IPv4Enable {
			s.cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: fqdn, start: time.Now()},
				&IPRecord{RCode: dnsmessage.RCodeSuccess, IP: []bcnet.IP{{192, 0, 2, 1}}, Expire: time.Now().Add(time.Minute)})
		}
		if option.IPv6Enable {
			s.cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeAAAA, domain: fqdn, start: time.Now()},
				&IPRecord{RCode: dnsmessage.RCodeSuccess, Expire: time.Now().Add(30 * time.Second)})
		}
	}()
}

func TestDualStackIPv4OnlyDomainHitsCache(t *testing.T) {
	server := &countingIPv4OnlyServer{cache: NewCacheController("v4only", false, false, 0)}
	defer server.cache.Close()
	opt := dns_feature.IPOption{IPv4Enable: true, IPv6Enable: true}

	ips1, ttl1, err1 := queryIP(t.Context(), server, "v4only.example.", opt)
	if err1 != nil || len(ips1) != 1 || ips1[0].String() != "192.0.2.1" || ttl1 == 0 {
		t.Fatalf("first lookup = ips:%v ttl:%d err:%v", ips1, ttl1, err1)
	}
	ips2, ttl2, err2 := queryIP(t.Context(), server, "v4only.example.", opt)
	if err2 != nil || len(ips2) != 1 || ips2[0].String() != "192.0.2.1" || ttl2 == 0 {
		t.Fatalf("second lookup = ips:%v ttl:%d err:%v", ips2, ttl2, err2)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if server.aCalls != 1 || server.a6Calls != 1 {
		t.Fatalf("expected second dual-stack query to hit cache; got aCalls=%d a6Calls=%d", server.aCalls, server.a6Calls)
	}
}

func TestServeStaleDoesNotServeExpiredNegativeCache(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rcode dnsmessage.RCode
	}{
		{name: "NXDOMAIN", rcode: dnsmessage.RCodeNameError},
		{name: "NODATA", rcode: dnsmessage.RCodeSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &countingIPv4OnlyServer{cache: NewCacheController("stale-neg", false, true, 0)}
			defer server.cache.Close()
			domain := tc.name + ".stale.example."
			server.cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: domain, start: time.Now()},
				&IPRecord{RCode: tc.rcode, Expire: time.Now().Add(-time.Second)})

			ips, _, err := queryIP(t.Context(), server, domain, dns_feature.IPOption{IPv4Enable: true})
			if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
				t.Fatalf("expected fresh fetch instead of expired %s, got ips:%v err:%v", tc.name, ips, err)
			}
			server.mu.Lock()
			calls := server.aCalls
			server.mu.Unlock()
			if calls != 1 {
				t.Fatalf("expected 1 fresh upstream fetch, got %d", calls)
			}
		})
	}
}

func TestFindRecordsReturnsSnapshot(t *testing.T) {
	cache := NewCacheController("test", false, false, 0)
	defer cache.Close()
	a := &IPRecord{IP: []bcnet.IP{{192, 0, 2, 1}}, Expire: time.Now().Add(-time.Second)}
	cache.replaceLocked("example.test.", record{A: a}, true)

	snapshot := cache.findRecords("example.test.")
	cache.CacheCleanup()
	if snapshot == nil || snapshot.A != a {
		t.Fatal("record snapshot was mutated by cache cleanup")
	}
	if cache.findRecords("example.test.") != nil {
		t.Fatal("expired cache entry was not removed")
	}
}

type partialCachedNameserver struct{ cache *CacheController }

func (s *partialCachedNameserver) getCacheController() *CacheController { return s.cache }
func (s *partialCachedNameserver) sendQuery(_ context.Context, failures chan<- error, fqdn string, option dns_feature.IPOption) {
	if option.IPv6Enable {
		failures <- errors.New("AAAA exchange failed")
	}
	if option.IPv4Enable {
		go func() {
			time.Sleep(10 * time.Millisecond) // Failure arrives before A succeeds.
			s.cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: fqdn, start: time.Now()},
				&IPRecord{IP: []bcnet.IP{{192, 0, 2, 1}}, Expire: time.Now().Add(time.Minute)})
		}()
	}
}

func TestFetchPreservesSuccessfulFamilyAfterOtherFamilyFails(t *testing.T) {
	server := &partialCachedNameserver{cache: NewCacheController("partial", true, false, 0)}
	defer server.cache.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	got := doFetch(ctx, server, "example.test.", dns_feature.IPOption{IPv4Enable: true, IPv6Enable: true})
	if got.error != nil || len(got.ips) != 1 || got.ips[0].String() != "192.0.2.1" || got.ttl < 50 {
		t.Fatalf("partial lookup = %+v", got)
	}
}

func TestCacheCloseRejectsLateResponsesAndNewQueries(t *testing.T) {
	cache := NewCacheController("closed", false, false, 0)
	_ = cache.Close()
	cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: "example.test.", start: time.Now()},
		&IPRecord{IP: []bcnet.IP{{192, 0, 2, 1}}, Expire: time.Now().Add(time.Minute)})
	if cache.findRecords("example.test.") != nil {
		t.Fatal("late response repopulated a closed cache")
	}
	server := &partialCachedNameserver{cache: cache}
	if _, _, err := queryIP(t.Context(), server, "example.test", dns_feature.IPOption{IPv4Enable: true}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("lookup after Close = %v", err)
	}
}

type slowOneFamilyServer struct {
	cache   *CacheController
	slowV6  bool
	fastIP  bcnet.IP
	release chan struct{}
}

func (s *slowOneFamilyServer) Name() string                         { return s.cache.name }
func (s *slowOneFamilyServer) IsDisableCache() bool                 { return s.cache.disableCache }
func (s *slowOneFamilyServer) getCacheController() *CacheController { return s.cache }
func (s *slowOneFamilyServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]bcnet.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}
func (s *slowOneFamilyServer) sendQuery(_ context.Context, _ chan<- error, fqdn string, option dns_feature.IPOption) {
	go func() {
		isFast := (s.slowV6 && option.IPv4Enable) || (!s.slowV6 && option.IPv6Enable)
		if !isFast {
			<-s.release
			return
		}
		time.Sleep(10 * time.Millisecond)
		reqType := dnsmessage.TypeA
		if option.IPv6Enable {
			reqType = dnsmessage.TypeAAAA
		}
		s.cache.updateRecord(&dnsRequest{reqType: reqType, domain: fqdn, start: time.Now()},
			&IPRecord{IP: []bcnet.IP{s.fastIP}, Expire: time.Now().Add(time.Minute)})
	}()
}

func TestDualStackTimeoutPreservesSucceededFamily(t *testing.T) {
	cases := []struct {
		name   string
		slowV6 bool
		fastIP bcnet.IP
		want   string
	}{
		{name: "IPv4Succeeded_IPv6Hung", slowV6: true, fastIP: bcnet.ParseAddress("192.0.2.1").IP(), want: "192.0.2.1"},
		{name: "IPv6Succeeded_IPv4Hung", slowV6: false, fastIP: bcnet.ParseAddress("2001:db8::1").IP(), want: "2001:db8::1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			server := &slowOneFamilyServer{
				cache:   NewCacheController(tc.name, true, false, 0),
				slowV6:  tc.slowV6,
				fastIP:  tc.fastIP,
				release: release,
			}
			defer server.cache.Close()
			opt := dns_feature.IPOption{IPv4Enable: true, IPv6Enable: true}
			client := &Client{
				server:   server,
				timeout:  80 * time.Millisecond,
				ipOption: &opt,
			}
			ips, ttl, err := client.QueryIP(t.Context(), "dual.example.", opt)
			if err != nil {
				t.Fatalf("expected succeeded family to be preserved on timeout, got err=%v", err)
			}
			if len(ips) != 1 || ips[0].String() != tc.want || ttl < 50 {
				t.Fatalf("got ips=%v ttl=%d, want %s with ttl>=50", ips, ttl, tc.want)
			}
		})
	}
}

func TestExpiredWaiterDoesNotStartExchange(t *testing.T) {
	server := &countingIPv4OnlyServer{cache: NewCacheController("expired", false, false, 0)}
	defer server.cache.Close()
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	_, _, err := queryIP(ctx, server, "expired.example.", dns_feature.IPOption{IPv4Enable: true})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	server.cache.inflightMu.Lock()
	defer server.cache.inflightMu.Unlock()
	if server.cache.inflight != nil {
		t.Fatal("expired waiter initiated a fetch")
	}
}
