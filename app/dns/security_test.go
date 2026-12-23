package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	bcnet "github.com/eugene/bypasscore/common/net"
	dnsfeature "github.com/eugene/bypasscore/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

func validDNSExchange(t *testing.T) (*dnsRequest, []byte) {
	t.Helper()
	reqs, err := buildReqMsgs("example.com.", dnsfeature.IPOption{IPv4Enable: true}, func() uint16 { return 42 }, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := reqs[0]
	response := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42, Response: true, RecursionAvailable: true},
		Questions: append([]dnsmessage.Question(nil), req.msg.Questions...),
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: req.msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}},
		}},
	}
	payload, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return req, payload
}

func TestParseResponseForRequestValidatesAssociation(t *testing.T) {
	req, payload := validDNSExchange(t)
	record, err := parseResponseForRequest(payload, req)
	if err != nil || len(record.IP) != 1 {
		t.Fatalf("valid response rejected: record=%v err=%v", record, err)
	}

	badID := append([]byte(nil), payload...)
	badID[1]++
	if _, err := parseResponseForRequest(badID, req); err == nil {
		t.Fatal("mismatched transaction ID accepted")
	}

	notResponse := append([]byte(nil), payload...)
	notResponse[2] &^= 0x80
	if _, err := parseResponseForRequest(notResponse, req); err == nil {
		t.Fatal("query packet accepted as response")
	}

	wrongReq := *req
	wrongMsg := *req.msg
	wrongMsg.Questions = append([]dnsmessage.Question(nil), req.msg.Questions...)
	wrongMsg.Questions[0].Type = dnsmessage.TypeAAAA
	wrongReq.msg = &wrongMsg
	if _, err := parseResponseForRequest(payload, &wrongReq); err == nil {
		t.Fatal("mismatched question accepted")
	}
}

type dialTrackingServer struct{ calls int }

func (*dialTrackingServer) Name() string         { return "tracking" }
func (*dialTrackingServer) IsDisableCache() bool { return true }
func (*dialTrackingServer) QueryIP(context.Context, string, dnsfeature.IPOption) ([]bcnet.IP, uint32, error) {
	return nil, 0, nil
}
func (s *dialTrackingServer) SetDialer(Dialer) { s.calls++ }

func TestDNSSetDialerSkipsLocalServers(t *testing.T) {
	remote, local := new(dialTrackingServer), new(dialTrackingServer)
	server := &DNS{clients: []*Client{{server: remote}, {server: local, localDirect: true}}}
	server.SetDialer(func(context.Context, bcnet.Destination) (net.Conn, error) {
		return nil, errors.New("unused")
	})
	if remote.calls != 1 || local.calls != 0 {
		t.Fatalf("dialer calls remote=%d local=%d", remote.calls, local.calls)
	}
}

func TestDoHH2CUsesCleartextHTTP2(t *testing.T) {
	u, _ := url.Parse("h2c://127.0.0.1:8053/dns-query")
	server := NewDoHNameServer(u, true, false, false, 0, nil)
	defer server.Close()
	if server.dohURL != "http://127.0.0.1:8053/dns-query" {
		t.Fatalf("unexpected h2c URL %q", server.dohURL)
	}
	transport, ok := server.httpClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("h2c transport is %T", server.httpClient.Transport)
	}
	if transport.Protocols == nil || !transport.Protocols.UnencryptedHTTP2() {
		t.Fatal("h2c transport does not enable unencrypted HTTP/2")
	}
}

func TestUDPLocalURLParsesDestination(t *testing.T) {
	server, err := NewServer(bcnet.UDPDestination(bcnet.DomainAddress("udp+local://1.1.1.1:5353"), 0), false, false, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	classic := server.(*ClassicNameServer)
	if classic.address.NetAddr() != "1.1.1.1:5353" {
		t.Fatalf("destination = %s", classic.address.NetAddr())
	}
}

func TestParseResponseForRequestFiltersAnswers(t *testing.T) {
	req, payload := validDNSExchange(t)
	var response dnsmessage.Message
	if err := response.Unpack(payload); err != nil {
		t.Fatal(err)
	}
	response.Answers = append(response.Answers,
		dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("unrelated.example."), Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte{6, 6, 6, 6}}},
		dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: req.msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1}}},
		dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: req.msg.Questions[0].Name, Class: dnsmessage.ClassCHAOS, TTL: 1}, Body: &dnsmessage.AResource{A: [4]byte{7, 7, 7, 7}}})
	payload, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	record, err := parseResponseForRequest(payload, req)
	if err != nil || len(record.IP) != 1 || record.IP[0].String() != "1.2.3.4" {
		t.Fatalf("unrelated answers reached lookup: record=%v err=%v", record, err)
	}
	if time.Until(record.Expire) < 50*time.Second {
		t.Fatal("unrelated answer changed the cache TTL")
	}
}

func TestParseResponseForRequestFollowsUnorderedCNAMEChain(t *testing.T) {
	req, payload := validDNSExchange(t)
	var response dnsmessage.Message
	if err := response.Unpack(payload); err != nil {
		t.Fatal(err)
	}
	alias := dnsmessage.MustNewName("alias.example.")
	response.Answers[0].Header.Name = alias
	response.Answers = append(response.Answers, dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: req.msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 10},
		Body:   &dnsmessage.CNAMEResource{CNAME: alias},
	})
	payload, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	record, err := parseResponseForRequest(payload, req)
	if err != nil || len(record.IP) != 1 || record.IP[0].String() != "1.2.3.4" {
		t.Fatalf("CNAME chain rejected: record=%v err=%v", record, err)
	}
	if time.Until(record.Expire) > 11*time.Second {
		t.Fatal("CNAME TTL was ignored")
	}
}

func TestParseResponseForRequestBoundsTTL(t *testing.T) {
	req, payload := validDNSExchange(t)
	var response dnsmessage.Message
	if err := response.Unpack(payload); err != nil {
		t.Fatal(err)
	}
	response.Answers[0].Header.TTL = math.MaxUint32
	payload, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	record, err := parseResponseForRequest(payload, req)
	if err != nil {
		t.Fatal(err)
	}
	_, ttl, err := record.getIPs()
	if err != nil || ttl <= 0 {
		t.Fatalf("large TTL overflowed: %d, %v", ttl, err)
	}
}

func TestGenEDNS0OptionsZeroExtendedRCodeAndIPv4MappedECS(t *testing.T) {
	// Padding-only (DoH path)
	optPad := genEDNS0Options(nil, 128)
	if optPad == nil || optPad.Header.Type != dnsmessage.TypeOPT {
		t.Fatalf("expected OPT record for padding-only query, got %#v", optPad)
	}
	if ext := optPad.Header.TTL >> 24; ext != 0 {
		t.Fatalf("padding-only OPT has non-zero extended RCODE byte: 0x%02x", ext)
	}

	// IPv4-mapped IPv6 slice (as returned by net.ParseIP("198.51.100.7"))
	v4Mapped := net.ParseIP("198.51.100.7")
	if len(v4Mapped) != net.IPv6len {
		t.Fatalf("expected 16-byte net.IP from net.ParseIP, got %d", len(v4Mapped))
	}
	optECS := genEDNS0Options(bcnet.IP(v4Mapped), 0)
	if optECS == nil {
		t.Fatal("expected OPT record for ECS query")
	}
	if ext := optECS.Header.TTL >> 24; ext != 0 {
		t.Fatalf("ECS OPT has non-zero extended RCODE byte: 0x%02x", ext)
	}
	body := optECS.Body.(*dnsmessage.OPTResource)
	if len(body.Options) != 1 || body.Options[0].Code != 0x8 {
		t.Fatalf("unexpected OPT options: %#v", body.Options)
	}
	data := body.Options[0].Data
	if gotFamily := binary.BigEndian.Uint16(data[0:2]); gotFamily != 1 {
		t.Fatalf("ECS family = %d, want 1 (IPv4) for IPv4-mapped address", gotFamily)
	}
	if data[2] != 24 || data[3] != 0 {
		t.Fatalf("ECS prefix = %d/%d, want 24/0", data[2], data[3])
	}
	if len(data) != 7 || data[4] != 198 || data[5] != 51 || data[6] != 100 {
		t.Fatalf("unexpected ECS address bytes: %v", data[4:])
	}

	// IPv6 ECS
	optECS6 := genEDNS0Options(bcnet.IP(net.ParseIP("2001:db8::1")), 0)
	body6 := optECS6.Body.(*dnsmessage.OPTResource)
	data6 := body6.Options[0].Data
	if gotFamily := binary.BigEndian.Uint16(data6[0:2]); gotFamily != 2 || data6[2] != 96 {
		t.Fatalf("IPv6 ECS family=%d netmask=%d, want 2/96", gotFamily, data6[2])
	}
}

func TestParseResponseForRequestCombinesExtendedRCode(t *testing.T) {
	req, payload := validDNSExchange(t)
	var response dnsmessage.Message
	if err := response.Unpack(payload); err != nil {
		t.Fatal(err)
	}
	response.Answers = nil
	response.RCode = dnsmessage.RCodeSuccess // low 4 bits of BADVERS (16)
	var optHeader dnsmessage.ResourceHeader
	if err := optHeader.SetEDNS0(1232, dnsmessage.RCode(16), false); err != nil {
		t.Fatal(err)
	}
	response.Additionals = []dnsmessage.Resource{{Header: optHeader, Body: &dnsmessage.OPTResource{}}}
	badversPayload, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	record, err := parseResponseForRequest(badversPayload, req)
	if err != nil {
		t.Fatalf("parseResponseForRequest(BADVERS): %v", err)
	}
	if record.RCode != dnsmessage.RCode(16) {
		t.Fatalf("record.RCode = %d, want 16 (BADVERS)", record.RCode)
	}
	_, _, err = record.getIPs()
	var rcodeErr dnsfeature.RCodeError
	if !errors.As(err, &rcodeErr) || uint16(rcodeErr) != 16 {
		t.Fatalf("getIPs error = %v (%T), want RCodeError(16)", err, err)
	}
}

func TestClassicNameServerUDPTruncatedFallsBackToTCP(t *testing.T) {
	cases := []struct {
		name         string
		clientIP     bcnet.IP
		wantUDPCalls int32
		wantIP       [4]byte
	}{
		{name: "noOPT_EDNSRetryThenTCP", clientIP: nil, wantUDPCalls: 2, wantIP: [4]byte{198, 51, 100, 42}},
		{name: "withECS_DirectTCP", clientIP: bcnet.IP(net.ParseIP("203.0.113.5").To4()), wantUDPCalls: 1, wantIP: [4]byte{198, 51, 100, 43}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var udpCalls, tcpCalls atomic.Int32
			var badExtRCode atomic.Bool
			server := NewClassicNameServer(bcnet.UDPDestination(bcnet.IPAddress([]byte{192, 0, 2, 53}), 53), true, false, 0, tc.clientIP)
			defer server.Close()

			server.SetDialer(func(_ context.Context, dest bcnet.Destination) (net.Conn, error) {
				client, peer := net.Pipe()
				if dest.Network == bcnet.Network_UDP {
					udpCalls.Add(1)
					go func() {
						defer peer.Close()
						buf := make([]byte, 4096)
						n, err := peer.Read(buf)
						if err != nil {
							return
						}
						var q dnsmessage.Message
						if err := q.Unpack(buf[:n]); err != nil {
							return
						}
						for _, extra := range q.Additionals {
							if extra.Header.Type == dnsmessage.TypeOPT && extra.Header.TTL>>24 != 0 {
								badExtRCode.Store(true)
							}
						}
						resp := dnsmessage.Message{
							Header:    dnsmessage.Header{ID: q.ID, Response: true, Truncated: true, RecursionAvailable: true},
							Questions: q.Questions,
						}
						wire, err := resp.Pack()
						if err != nil {
							return
						}
						_, _ = peer.Write(wire)
					}()
					return client, nil
				}
				tcpCalls.Add(1)
				go func() {
					defer peer.Close()
					var length uint16
					if err := binary.Read(peer, binary.BigEndian, &length); err != nil {
						return
					}
					buf := make([]byte, int(length))
					if _, err := io.ReadFull(peer, buf); err != nil {
						return
					}
					var q dnsmessage.Message
					if err := q.Unpack(buf); err != nil {
						return
					}
					resp := dnsmessage.Message{
						Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
						Questions: q.Questions,
						Answers: []dnsmessage.Resource{{
							Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
							Body:   &dnsmessage.AResource{A: tc.wantIP},
						}},
					}
					wire, err := resp.Pack()
					if err != nil {
						return
					}
					_ = binary.Write(peer, binary.BigEndian, uint16(len(wire)))
					_, _ = peer.Write(wire)
				}()
				return client, nil
			})

			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			ips, _, err := server.QueryIP(ctx, "large.example.", dnsfeature.IPOption{IPv4Enable: true})
			if err != nil {
				t.Fatalf("QueryIP failed: %v", err)
			}
			if len(ips) != 1 || ips[0].String() != net.IP(tc.wantIP[:]).String() {
				t.Fatalf("got ips=%v, want %v", ips, net.IP(tc.wantIP[:]))
			}
			if got := udpCalls.Load(); got != tc.wantUDPCalls {
				t.Fatalf("udpCalls=%d, want %d", got, tc.wantUDPCalls)
			}
			if got := tcpCalls.Load(); got != 1 {
				t.Fatalf("tcpCalls=%d, want 1", got)
			}
			if badExtRCode.Load() {
				t.Fatal("outbound UDP query carried non-zero EDNS0 extended RCODE")
			}
		})
	}
}

type fakeLocalResolver struct {
	ip bcnet.IP
}

func (f fakeLocalResolver) LookupIP(ctx context.Context, _ string, _ dnsfeature.IPOption) ([]bcnet.IP, uint32, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	return []bcnet.IP{f.ip}, 30, nil
}

func TestNewLocalDNSClientHasPositiveTimeout(t *testing.T) {
	opt := dnsfeature.IPOption{IPv4Enable: true, IPv6Enable: true}
	client := NewLocalDNSClient(opt)
	if client.timeout <= 0 {
		t.Fatalf("NewLocalDNSClient timeout = %v, want > 0", client.timeout)
	}
	if !client.localDirect {
		t.Fatal("NewLocalDNSClient localDirect = false, want true")
	}
	client.server = &LocalNameServer{client: fakeLocalResolver{ip: bcnet.IP{192, 0, 2, 10}}}
	ips, ttl, err := client.QueryIP(t.Context(), "example.test", opt)
	if err != nil || ttl != 30 || len(ips) != 1 || ips[0].String() != "192.0.2.10" {
		t.Fatalf("local client QueryIP = ips:%v ttl:%d err:%v", ips, ttl, err)
	}
}

func TestParseResponseForRequestNegativeTTLFromSOA(t *testing.T) {
	req, payload := validDNSExchange(t)
	var base dnsmessage.Message
	if err := base.Unpack(payload); err != nil {
		t.Fatal(err)
	}
	makeSOA := func(headerTTL, minTTL uint32) dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: headerTTL},
			Body: &dnsmessage.SOAResource{
				NS:     dnsmessage.MustNewName("ns1.example.com."),
				MBox:   dnsmessage.MustNewName("hostmaster.example.com."),
				Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: minTTL,
			},
		}
	}
	pack := func(m dnsmessage.Message) []byte {
		w, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return w
	}

	t.Run("NXDOMAIN_SOAMinTTL", func(t *testing.T) {
		m := base
		m.Answers = nil
		m.RCode = dnsmessage.RCodeNameError
		m.Authorities = []dnsmessage.Resource{makeSOA(120, 25)}
		rec, err := parseResponseForRequest(pack(m), req)
		if err != nil || rec.NoCache {
			t.Fatalf("got rec=%+v err=%v", rec, err)
		}
		if rem := time.Until(rec.Expire); rem < 23*time.Second || rem > 26*time.Second {
			t.Fatalf("NXDOMAIN Expire=%v, want ~25s", rem)
		}
	})

	t.Run("NODATA_CappedToMaxNegativeTTL", func(t *testing.T) {
		m := base
		m.Answers = nil
		m.RCode = dnsmessage.RCodeSuccess
		m.Authorities = []dnsmessage.Resource{makeSOA(3600, 3600)}
		rec, err := parseResponseForRequest(pack(m), req)
		if err != nil || rec.NoCache {
			t.Fatalf("got rec=%+v err=%v", rec, err)
		}
		if rem := time.Until(rec.Expire); rem < 58*time.Second || rem > 61*time.Second {
			t.Fatalf("NODATA Expire=%v, want ~60s", rem)
		}
	})

	t.Run("NODATA_SOAZeroNoCache", func(t *testing.T) {
		m := base
		m.Answers = nil
		m.RCode = dnsmessage.RCodeSuccess
		m.Authorities = []dnsmessage.Resource{makeSOA(60, 0)}
		rec, err := parseResponseForRequest(pack(m), req)
		if err != nil || !rec.NoCache {
			t.Fatalf("expected NoCache=true for SOA MinTTL=0, got rec=%+v err=%v", rec, err)
		}
	})

	t.Run("NXDOMAIN_NoSOAFallback", func(t *testing.T) {
		m := base
		m.Answers = nil
		m.RCode = dnsmessage.RCodeNameError
		m.Authorities = nil
		rec, err := parseResponseForRequest(pack(m), req)
		if err != nil || rec.NoCache {
			t.Fatalf("got rec=%+v err=%v", rec, err)
		}
		if rem := time.Until(rec.Expire); rem < 28*time.Second || rem > 31*time.Second {
			t.Fatalf("NXDOMAIN fallback Expire=%v, want ~30s", rem)
		}
	})

	t.Run("NXDOMAIN_CappedByCNAMETTL", func(t *testing.T) {
		m := base
		m.RCode = dnsmessage.RCodeNameError
		m.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: req.msg.Questions[0].Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 10},
			Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.example.com.")},
		}}
		m.Authorities = []dnsmessage.Resource{makeSOA(60, 45)}
		rec, err := parseResponseForRequest(pack(m), req)
		if err != nil || rec.NoCache {
			t.Fatalf("got rec=%+v err=%v", rec, err)
		}
		if rem := time.Until(rec.Expire); rem < 8*time.Second || rem > 11*time.Second {
			t.Fatalf("NXDOMAIN with CNAME Expire=%v, want ~10s", rem)
		}
	})

	for _, tc := range []struct {
		name  string
		rcode dnsmessage.RCode
		ext   bool
	}{
		{"SERVFAIL", dnsmessage.RCodeServerFailure, false},
		{"REFUSED", dnsmessage.RCodeRefused, false},
		{"BADVERS", dnsmessage.RCode(16), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := base
			m.Answers = nil
			m.Authorities = []dnsmessage.Resource{makeSOA(60, 60)}
			if tc.ext {
				m.RCode = dnsmessage.RCodeSuccess
				var optHeader dnsmessage.ResourceHeader
				if err := optHeader.SetEDNS0(1232, tc.rcode, false); err != nil {
					t.Fatal(err)
				}
				m.Additionals = []dnsmessage.Resource{{Header: optHeader, Body: &dnsmessage.OPTResource{}}}
			} else {
				m.RCode = tc.rcode
			}
			rec, err := parseResponseForRequest(pack(m), req)
			if err != nil || !rec.NoCache {
				t.Fatalf("expected %s to set NoCache=true, got rec=%+v err=%v", tc.name, rec, err)
			}
		})
	}
}
