package transport

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// TestBridge_DataTransfer verifies data flows bidirectionally through real
// TCP connections that support CloseWrite (half-close).
func TestBridge_DataTransfer(t *testing.T) {
	ln1, _ := net.Listen("tcp", "127.0.0.1:0")
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln1.Close()
	defer ln2.Close()

	// Dial client1 → inbound(ln1), client2 → outbound(ln2).
	client1, _ := net.Dial("tcp", ln1.Addr().String())
	client2, _ := net.Dial("tcp", ln2.Addr().String())
	defer client1.Close()
	defer client2.Close()

	inbound, _ := ln1.Accept()
	outbound, _ := ln2.Accept()
	defer inbound.Close()
	defer outbound.Close()

	// Start the bridge.
	done := make(chan error, 1)
	go func() {
		done <- Bridge(inbound, outbound)
	}()

	// Write to client1 → flows through inbound → bridge → outbound → client2.
	go func() {
		_, _ = client1.Write([]byte("hello"))
		client1.(*net.TCPConn).CloseWrite()
	}()

	buf := make([]byte, 5)
	_ = client2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := client2.Read(buf)
	if err != nil || n != 5 {
		t.Fatalf("client2 Read: n=%d err=%v", n, err)
	}
	if string(buf) != "hello" {
		t.Errorf("got %q, want hello", string(buf))
	}

	// Close both sides to let Bridge complete.
	client2.Close()
	outbound.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge did not complete")
	}
}

// TestBridge_BothClosedReturns verifies Bridge completes when both conns
// are closed.
func TestBridge_BothClosedReturns(t *testing.T) {
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() {
		_ = Bridge(a, b)
		close(done)
	}()
	_ = a.Close()
	_ = b.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge did not complete after both closed")
	}
}

func TestBridgeOneSidedEOFWithoutHalfCloseDrainsReverseData(t *testing.T) {
	a, peerA := net.Pipe()
	b, peerB := net.Pipe()
	done := make(chan error, 1)
	go func() { done <- Bridge(a, b) }()
	go func() {
		_, _ = peerB.Write([]byte("final"))
		_ = peerB.Close()
	}()
	buffer := make([]byte, 5)
	if _, err := io.ReadFull(peerA, buffer); err != nil {
		t.Fatal(err)
	}
	if string(buffer) != "final" {
		t.Fatalf("reverse data = %q, want final", buffer)
	}
	_ = peerA.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Bridge did not finish after both directions drained")
	}
}

// TestBridgeIdleTimeoutEvictsSilentTunnel verifies a tunnel with no traffic
// in either direction is closed after the idle timeout, and both bridge-side
// conns are closed so the peers observe the eviction.
func TestBridgeIdleTimeoutEvictsSilentTunnel(t *testing.T) {
	a, peerA := net.Pipe()
	b, peerB := net.Pipe()
	defer peerA.Close()
	defer peerB.Close()

	done := make(chan error, 1)
	go func() { done <- BridgeWithIdleTimeout(a, b, 50*time.Millisecond) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Bridge returned %v, want nil on idle eviction", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge did not evict a silent tunnel")
	}

	if _, err := a.Write([]byte("x")); err == nil {
		t.Error("bridge side a still writable after idle eviction")
	}
	if _, err := b.Write([]byte("x")); err == nil {
		t.Error("bridge side b still writable after idle eviction")
	}
}

// TestBridgeIdleTimeoutRefreshesOnActivity verifies traffic in one direction
// keeps the whole tunnel alive (a one-way stream must not be evicted), and
// eviction happens once traffic stops.
func TestBridgeIdleTimeoutRefreshesOnActivity(t *testing.T) {
	a, peerA := net.Pipe()
	b, peerB := net.Pipe()
	defer peerA.Close()
	defer peerB.Close()

	done := make(chan error, 1)
	go func() { done <- BridgeWithIdleTimeout(a, b, 100*time.Millisecond) }()

	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				if _, err := peerA.Write([]byte("k")); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		buf := make([]byte, 16)
		for {
			if _, err := peerB.Read(buf); err != nil {
				return
			}
		}
	}()

	select {
	case err := <-done:
		t.Fatalf("Bridge evicted an active tunnel: %v", err)
	case <-time.After(250 * time.Millisecond):
	}

	close(stop)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Bridge returned %v, want nil on idle eviction", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge did not evict after traffic stopped")
	}
}

// TestBridgeDisabledIdleTimeoutKeepsSilentTunnel verifies a non-positive
// timeout preserves the original wait-forever semantics.
func TestBridgeDisabledIdleTimeoutKeepsSilentTunnel(t *testing.T) {
	a, peerA := net.Pipe()
	b, peerB := net.Pipe()
	defer peerA.Close()
	defer peerB.Close()

	done := make(chan error, 1)
	go func() { done <- BridgeWithIdleTimeout(a, b, 0) }()

	select {
	case err := <-done:
		t.Fatalf("Bridge with disabled idle timeout returned early: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	_ = peerA.Close()
	_ = peerB.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Bridge did not finish after peers closed")
	}
}

func TestConnIdleTimeoutContext(t *testing.T) {
	if got := ConnIdleTimeoutFromContext(t.Context()); got != DefaultConnIdleTimeout {
		t.Fatalf("unset context: got %v, want default %v", got, DefaultConnIdleTimeout)
	}
	ctx := ContextWithConnIdleTimeout(t.Context(), 42*time.Second)
	if got := ConnIdleTimeoutFromContext(ctx); got != 42*time.Second {
		t.Fatalf("override context: got %v, want 42s", got)
	}
}

// TestNewConnLink verifies the Link wrapper reads through the conn.
func TestNewConnLink(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	link := NewConnLink(server)

	go func() {
		_, _ = client.Write([]byte("test"))
		client.Close()
	}()

	buf := make([]byte, 4)
	n, err := link.Reader.Read(buf)
	if err != nil && err != io.EOF {
		t.Fatalf("Read: %v", err)
	}
	if n != 4 || string(buf) != "test" {
		t.Errorf("Read = %q (n=%d), want 'test'", string(buf), n)
	}
}

// TestConnRWC_Close verifies Close propagates to the underlying conn.
func TestConnRWC_Close(t *testing.T) {
	server, client := net.Pipe()
	c := &connRWC{Conn: server}
	if err := c.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	_, err := client.Write([]byte("x"))
	if err == nil {
		t.Error("write after close should fail")
	}
}

var _ = sync.WaitGroup{}

func TestBridgeIdleTimeoutUnblocksWritesInBothDirections(t *testing.T) {
	a, peerA := net.Pipe()
	b, peerB := net.Pipe()
	defer a.Close()
	defer b.Close()
	defer peerA.Close()
	defer peerB.Close()
	done := make(chan error, 1)
	go func() { done <- BridgeWithIdleTimeout(a, b, 50*time.Millisecond) }()
	// Both copies read a byte and then block writing to peers that never read.
	if _, err := peerA.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := peerB.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("idle eviction returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("bridge retained two blocked writes beyond the idle timeout")
	}
}

type benchmarkConn struct {
	net.Conn
	remaining int
}

func (c *benchmarkConn) SetDeadline(time.Time) error { return nil }
func (c *benchmarkConn) Read(p []byte) (int, error) {
	n := min(c.remaining, len(p))
	c.remaining -= n
	if c.remaining == 0 {
		return n, io.EOF
	}
	return n, nil
}
func (c *benchmarkConn) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkBridgeCopy(b *testing.B) {
	for name, size := range map[string]int{"short": 1024, "stream": 1 << 20} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				src, dst := new(benchmarkConn), new(benchmarkConn)
				for pb.Next() {
					src.remaining = size
					if err := copyWithIdleTimeout(dst, src, newIdleGuard()); err != io.EOF {
						b.Error(err)
					}
				}
			})
		})
	}
}

func TestBridgeBufferGrowth(t *testing.T) {
	for _, timeout := range []time.Duration{0, time.Minute} {
		a, src := net.Pipe()
		dst, b := net.Pipe()
		payload := bytes.Repeat([]byte("0123456789abcdef"), 8193)
		done := make(chan error, 1)
		go func() {
			var guard *idleGuard
			if timeout > 0 {
				guard = newIdleGuard()
			}
			done <- copyWithIdleTimeout(dst, src, guard)
			dst.Close()
			src.Close()
		}()
		go func() { defer a.Close(); _, _ = a.Write(payload) }()
		_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
		data, err := io.ReadAll(b)
		b.Close()
		if err != nil || !bytes.Equal(data, payload) {
			t.Fatalf("received %d bytes, err=%v", len(data), err)
		}
		if err := <-done; err != io.EOF {
			t.Fatal(err)
		}
	}
}

func TestBridgeFullIdleInterval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, client := net.Pipe()
		b, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		done := make(chan error, 1)
		go func() { done <- Bridge(a, b) }()
		synctest.Wait()
		time.Sleep(149 * time.Second)
		go client.Write([]byte{1})
		var p [1]byte
		if _, err := server.Read(p[:]); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		last := time.Now()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := time.Since(last); got != DefaultConnIdleTimeout {
			t.Fatalf("idle duration %v", got)
		}
	})
}

type halfClosedReader struct{ net.Conn }

func (halfClosedReader) Read([]byte) (int, error) { return 0, io.EOF }

func TestBridgeActiveDrain(t *testing.T) {
	for _, timeout := range []time.Duration{0, 10 * time.Second} {
		synctest.Test(t, func(t *testing.T) {
			a, client := net.Pipe()
			b, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			done := make(chan error, 1)
			go func() { done <- BridgeWithIdleTimeout(halfClosedReader{a}, b, timeout) }()
			synctest.Wait()
			reader := make(chan int64, 1)
			go func() { n, _ := io.Copy(io.Discard, client); reader <- n }()
			for range 60 {
				time.Sleep(time.Second)
				if _, err := server.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
			}
			server.Close()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			a.Close()
			b.Close()
			if n := <-reader; n != 60 {
				t.Fatalf("received %d bytes", n)
			}
		})
	}
}
