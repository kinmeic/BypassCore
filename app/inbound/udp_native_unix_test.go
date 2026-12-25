//go:build linux || darwin

package inbound

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

type countedUDP struct {
	*net.UDPConn
	bytes int
}

func (c *countedUDP) DirectUDP() (*net.UDPConn, func(int)) {
	return c.UDPConn, func(n int) { c.bytes += n }
}

type packetSink struct {
	net.PacketConn
	packets chan []byte
}

func (s packetSink) WriteTo(b []byte, _ net.Addr) (int, error) {
	s.packets <- bytes.Clone(b)
	return len(b), nil
}

func TestNativeUDPRelay(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	socket, err := net.DialUDP("udp4", nil, peer.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	c := &countedUDP{UDPConn: socket}
	sink := packetSink{packets: make(chan []byte, 3)}
	done := make(chan error, 1)
	activity := 0
	go func() { done <- relayUDPReplies(c, sink, nil, func() { activity++ }) }()
	want := 0
	for _, p := range [][]byte{{}, bytes.Repeat([]byte{0xab}, 8192), {1, 2, 3}} {
		if _, err := peer.WriteToUDP(p, socket.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		want += len(p)
		select {
		case got := <-sink.packets:
			if !bytes.Equal(got, p) {
				t.Fatalf("got %d bytes, want %d", len(got), len(p))
			}
		case err := <-done:
			t.Fatal(err)
		case <-time.After(2 * time.Second):
			t.Fatal("packet missing")
		}
	}
	socket.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("relay blocked on close")
	}
	if activity != 3 || c.bytes != want {
		t.Fatalf("activity %d, bytes %d", activity, c.bytes)
	}
}
