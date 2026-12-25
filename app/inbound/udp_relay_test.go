package inbound

import (
	"bytes"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestUDPIdleTimerUnblocksWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		defer conn.Close()
		start := time.Now()
		idle := newUDPIdleTimer(time.Minute, func() { conn.Close() })
		defer idle.stop()
		time.Sleep(40 * time.Second)
		idle.touch(time.Minute)
		if _, err := conn.Write([]byte("blocked")); err == nil {
			t.Fatal("unexpected successful write")
		}
		if elapsed := time.Since(start); elapsed != 100*time.Second {
			t.Fatalf("closed after %v", elapsed)
		}
	})
}

func TestUDPIdleTimerStopAndReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fired := 0
		idle := newUDPIdleTimer(time.Minute, func() { fired++ })
		idle.touch(time.Second)
		stopped := newUDPIdleTimer(time.Second, func() { fired++ })
		stopped.stop()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if fired != 1 {
			t.Fatalf("callbacks = %d", fired)
		}
	})
}

type replySink struct {
	net.PacketConn
	packets [][]byte
}

func (s *replySink) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.packets = append(s.packets, bytes.Clone(p))
	return len(p), nil
}

func TestRelayUDPReplies(t *testing.T) {
	conn, peer := net.Pipe()
	defer conn.Close()
	defer peer.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
	sink := new(replySink)
	count := 0
	done := make(chan error, 1)
	go func() { done <- relayUDPReplies(conn, sink, nil, func() { count++ }) }()
	want := [][]byte{[]byte("abc"), {}, bytes.Repeat([]byte{0xab}, 65535)}
	for _, p := range want {
		if _, err := peer.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	peer.Close()
	if err := <-done; err == nil {
		t.Fatal("missing reader shutdown")
	}
	if count != len(want) || len(sink.packets) != count {
		t.Fatalf("activity=%d packets=%d", count, len(sink.packets))
	}
	for i, p := range want {
		if !bytes.Equal(sink.packets[i], p) {
			t.Fatalf("packet %d corrupted", i)
		}
	}
}
