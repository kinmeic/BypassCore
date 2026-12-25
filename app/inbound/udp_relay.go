package inbound

import (
	"net"
	"sync"
	"time"
)

// udpIdleTimer can close a session even when both forwarding loops are
// blocked in Write. Busy sessions only rearm the timer when it fires.
type udpIdleTimer struct {
	mu       sync.Mutex
	timer    *time.Timer
	deadline time.Time
}

func newUDPIdleTimer(timeout time.Duration, closeSession func()) *udpIdleTimer {
	t := &udpIdleTimer{deadline: time.Now().Add(timeout)}
	t.mu.Lock()
	t.timer = time.AfterFunc(timeout, func() {
		t.mu.Lock()
		if t.timer == nil {
			t.mu.Unlock()
			return
		}
		if remaining := time.Until(t.deadline); remaining > 0 {
			t.timer.Reset(remaining)
			t.mu.Unlock()
			return
		}
		t.timer = nil
		t.mu.Unlock()
		closeSession()
	})
	t.mu.Unlock()
	return t
}

func (t *udpIdleTimer) touch(timeout time.Duration) {
	t.mu.Lock()
	next := time.Now().Add(timeout)
	if t.timer != nil && next.Before(t.deadline) {
		// Hot reload may shorten the idle timeout.
		t.timer.Reset(timeout)
	}
	t.deadline = next
	t.mu.Unlock()
}

func (t *udpIdleTimer) stop() {
	t.mu.Lock()
	if t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	t.mu.Unlock()
}

var udpReplyBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

// The reader owns the buffer through WriteTo, including for empty datagrams.
func relayUDPReplies(conn net.Conn, reply net.PacketConn, client net.Addr, activity func()) error {
	if handled, err := nativeUDPRelay(conn, reply, client, activity); handled {
		return err
	}
	buf := udpReplyBuffers.Get().(*[65535]byte)
	defer udpReplyBuffers.Put(buf)
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			return err
		}
		activity()
		if _, err := reply.WriteTo(buf[:n], client); err != nil {
			return err
		}
	}
}
