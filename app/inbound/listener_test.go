package inbound

import (
	"net"
	"net/netip"
	"testing"

	"github.com/eugene/bypasscore/app/dispatcher"
)

func TestParseInboundNetworks(t *testing.T) {
	for _, tc := range []struct {
		value    string
		tcp, udp bool
		valid    bool
	}{
		{"", true, false, true},
		{"tcp", true, false, true},
		{"udp", false, true, true},
		{"tcp, udp", true, true, true},
		{"notcp", false, false, false},
		{"tcp,quic", false, false, false},
	} {
		tcp, udp, err := parseInboundNetworks(tc.value)
		if (err == nil) != tc.valid || tcp != tc.tcp || udp != tc.udp {
			t.Errorf("parseInboundNetworks(%q) = %v,%v,%v", tc.value, tcp, udp, err)
		}
	}
}

func TestListenerLifecycleState(t *testing.T) {
	listener := New(nil, nil)
	if err := listener.Start(); err == nil {
		t.Fatal("nil listener configuration was accepted")
	}
	if listener.state != listenerNew {
		t.Fatalf("failed start state=%d, want new", listener.state)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := listener.Start(); err == nil {
		t.Fatal("closed listener restarted")
	}
}

func TestSameListenerBindingUsesEffectiveAddress(t *testing.T) {
	left := &Config{Type: "dns", Port: 53, Network: "tcp,udp"}
	right := &Config{Type: "DNS", Listen: "127.0.0.1", Port: 53, Network: "udp,tcp"}
	if !SameListenerBinding(left, right) {
		t.Fatal("equivalent DNS defaults were treated as a binding change")
	}
	left = &Config{Type: "tproxy", Listen: "[::1]", Port: 1234, Network: "tcp"}
	right = &Config{Type: "tproxy", Listen: "::1", Port: 1234, Network: "tcp"}
	if !SameListenerBinding(left, right) {
		t.Fatal("bracketed IPv6 address was treated as a binding change")
	}
	left = &Config{Type: "socks", Port: 1081, Network: "tcp"}
	right = &Config{Type: "SOCKS", Listen: "127.0.0.1", Port: 1081}
	if !SameListenerBinding(left, right) {
		t.Fatal("equivalent SOCKS5 defaults were treated as a binding change")
	}
}

func TestListenerReloadAdoptsNewConfig(t *testing.T) {
	initial := &Config{Tag: "old", Type: "redirect", Listen: "127.0.0.1", Port: 1234, Network: "tcp"}
	next := &Config{Tag: "old", Type: "redirect", Listen: "127.0.0.1", Port: 1234, Network: "tcp", Sniffing: true}
	listener := New(initial, dispatcher.New(nil, nil, nil))
	listener.state = listenerRunning
	if err := listener.Reload(next); err != nil {
		t.Fatal(err)
	}
	if listener.cfg != next || listener.inboundTag() != "old" {
		t.Fatal("listener retained its initial configuration after reload")
	}
}

func TestHealthTrackerAggregatesTransportStates(t *testing.T) {
	health := newHealthTracker("mixed")
	health.set("mixed", "running", nil, false)
	health.setComponent("mixed", "tcp", "degraded", assertError("tcp resource pressure"), false)
	health.setComponent("mixed", "udp", "running", nil, false)
	if status := health.snapshot(); status.State != "degraded" || status.LastError == "" {
		t.Fatalf("unexpected degraded status: %#v", status)
	}
	health.setComponent("mixed", "tcp", "running", nil, false)
	if status := health.snapshot(); status.State != "running" || status.LastError != "" {
		t.Fatalf("unexpected recovered status: %#v", status)
	}
}

type assertError string

func (e assertError) Error() string { return string(e) }

type admissionConn struct {
	net.Conn
	ip string
}

func (c *admissionConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.ParseIP(c.ip)} }

func TestProxyTCPAdmissionReload(t *testing.T) {
	cfg := &Config{Tag: "test", Type: "socks", Port: 1081, MaxTCPConnections: 2}
	l := New(cfg, new(dispatcher.Dispatcher))
	l.state = listenerRunning
	l.tcpSources = make(map[netip.Addr]int)
	if err := l.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	a, b, c := &admissionConn{ip: "192.0.2.1"}, &admissionConn{ip: "::ffff:192.0.2.1"}, &admissionConn{ip: "192.0.2.2"}
	if l.admitTCP(a) != "" {
		t.Fatal("first refused")
	}
	next := *cfg
	next.MaxTCPConnectionsPerSource = 1
	if err := l.Reload(&next); err != nil {
		t.Fatal(err)
	}
	if l.admitTCP(b) != "source" || l.admitTCP(c) != "" || l.admitTCP(b) != "total" {
		t.Fatal("limits not enforced")
	}
	l.releaseTCP(a)
	if l.admitTCP(b) != "" {
		t.Fatal("slot not returned")
	}
	l.releaseTCP(b)
	l.releaseTCP(c)
	if len(l.tcpSources)+len(l.activeConns) != 0 {
		t.Fatal("leaked admission state")
	}
	next.MaxTCPConnectionsPerSource = 3
	if err := l.Reload(&next); err == nil {
		t.Fatal("bad limit accepted")
	}
}
