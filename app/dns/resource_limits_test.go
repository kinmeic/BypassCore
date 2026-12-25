package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	bcnet "github.com/eugene/bypasscore/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

func TestCacheBudgetsAndInvalidation(t *testing.T) {
	c := NewCacheController("bounded", false, true, 0)
	defer c.Close()
	c.maxEntries = 2
	r := record{A: &IPRecord{IP: []bcnet.IP{{1, 2, 3, 4}}}}
	for _, name := range []string{"a.", "b.", "a.", "c."} {
		c.replaceLocked(name, r, true)
	}
	if c.findRecords("b.") != nil || c.order.Len() != 2 {
		t.Fatal("oldest update not evicted")
	}
	c.maxBytes = recordBytes("a.", r)
	c.replaceLocked("d.", r, true)
	if len(c.ips) != 1 || c.findRecords("d.") == nil || c.bytes != c.maxBytes {
		t.Fatal("byte budget not enforced")
	}
	c.updateRecord(&dnsRequest{domain: "d.", reqType: dnsmessage.TypeA, start: time.Now()}, &IPRecord{NoCache: true, RCode: dnsmessage.RCodeNameError})
	if c.findRecords("d.") != nil || c.bytes != 0 || c.order.Len() != 0 {
		t.Fatal("invalidated entry retained")
	}
	c.replaceLocked("oversized.", r, true)
	if c.bytes != 0 || len(c.ips) != 0 {
		t.Fatal("oversized entry accepted")
	}
}

func TestCacheConcurrentChurn(t *testing.T) {
	c := NewCacheController("churn", false, false, 0)
	defer c.Close()
	c.maxEntries = 128
	var wg sync.WaitGroup
	for worker := range 8 {
		wg.Go(func() {
			for i := range 2000 {
				name := strconv.Itoa((i+worker*41)%311) + ".test."
				c.Lock()
				c.replaceLocked(name, record{A: &IPRecord{Expire: time.Now().Add(time.Minute)}}, true)
				c.Unlock()
				c.findRecords(name)
				if i%3 == 0 {
					c.evictFamily(name, dnsmessage.TypeA)
				}
				if i%97 == 0 {
					c.CacheCleanup()
				}
			}
		})
	}
	wg.Wait()
	size := 0
	for name, e := range c.ips {
		size += recordBytes(name, e.record)
	}
	if len(c.ips) > c.maxEntries || len(c.ips) != c.order.Len() || size != c.bytes {
		t.Fatal("inconsistent cache accounting")
	}
}

func TestDirectRawTCPFallback(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	udp.SetDeadline(deadline)
	ln.SetDeadline(deadline)
	req, answer := validDNSExchange(t)
	query, err := req.msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		n, addr, err := udp.ReadFromUDP(buf)
		if err != nil || n < 12 {
			return
		}
		buf[2] |= 0x82
		_, _ = udp.WriteToUDP(buf[:n], addr)
	}()
	go func() {
		conn, err := ln.AcceptTCP()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(deadline)
		var length uint16
		if binary.Read(conn, binary.BigEndian, &length) != nil {
			return
		}
		request := make([]byte, length)
		if _, err := io.ReadFull(conn, request); err != nil || !bytes.Equal(request, query) {
			return
		}
		_ = binary.Write(conn, binary.BigEndian, uint16(len(answer)))
		_, _ = conn.Write(answer)
	}()
	s := NewClassicNameServer(bcnet.UDPDestination(bcnet.LocalHostIP, bcnet.Port(port)), true, false, 0, nil)
	defer s.Close()
	got, err := s.QueryRaw(ctx, query)
	if err != nil || !bytes.Equal(got, answer) {
		t.Fatalf("TCP fallback got %x err %v", got, err)
	}
}

type rawBenchConn struct{ net.Conn }

func (rawBenchConn) Read(b []byte) (int, error)  { clear(b[:64]); return 64, nil }
func (rawBenchConn) Write(b []byte) (int, error) { return len(b), nil }
func (rawBenchConn) SetDeadline(time.Time) error { return nil }
func (rawBenchConn) Close() error                { return nil }

func BenchmarkRawDNS(b *testing.B) {
	s := NewClassicNameServer(bcnet.UDPDestination(bcnet.LocalHostIP, 53), true, false, 0, nil)
	defer s.Close()
	s.SetDialer(func(context.Context, bcnet.Destination) (net.Conn, error) { return rawBenchConn{}, nil })
	q := make([]byte, 32)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := s.QueryRaw(context.Background(), q); err != nil {
				b.Error(err)
			}
		}
	})
}
