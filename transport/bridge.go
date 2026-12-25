package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	bridgeDrainTimeout = 30 * time.Second
	bridgeBufferSize   = 32 * 1024
	initialBufferSize  = 4 * 1024

	// DefaultConnIdleTimeout bounds how long an established tunnel may carry no
	// traffic in either direction before Bridge closes it. It mirrors Xray's
	// connIdle policy default of 300 seconds.
	DefaultConnIdleTimeout = 300 * time.Second
)

// connIdleTimeoutKey carries a per-connection idle timeout override through
// the dispatch context.
type connIdleTimeoutKey struct{}

// ContextWithConnIdleTimeout attaches the TCP idle timeout that Bridge applies
// to the connection dispatched with this context.
func ContextWithConnIdleTimeout(ctx context.Context, timeout time.Duration) context.Context {
	return context.WithValue(ctx, connIdleTimeoutKey{}, timeout)
}

// ConnIdleTimeoutFromContext returns the configured idle timeout, or
// DefaultConnIdleTimeout when the context carries none.
func ConnIdleTimeoutFromContext(ctx context.Context) time.Duration {
	if ctx == nil {
		return DefaultConnIdleTimeout
	}
	if timeout, ok := ctx.Value(connIdleTimeoutKey{}).(time.Duration); ok {
		return timeout
	}
	return DefaultConnIdleTimeout
}

// ConnLink wraps a net.Conn into both sides of a Link. This is the simplest
// approach: the inbound connection's Read side becomes Link.Reader, its Write
// side becomes Link.Writer. The dispatcher bridges inbound.Conn ↔ outbound.Conn.
//
// For the dispatcher flow:
//
//	inboundConn → [Link.Reader] → outboundConn (client → remote)
//	outboundConn → [Link.Writer] ← inboundConn (remote → client)
//
// Bridge copies data bidirectionally between two net.Conns until either side
// closes or the connection stays idle for DefaultConnIdleTimeout.
func Bridge(a, b net.Conn) error {
	return BridgeWithIdleTimeout(a, b, DefaultConnIdleTimeout)
}

// BridgeWithIdleTimeout copies data bidirectionally between two net.Conns
// until either side closes. When both directions stay silent for idleTimeout
// the bridge closes both sides, so peers that hold idle tunnels open
// indefinitely (for example a fronting reverse proxy's keep-alive pool)
// cannot pin the bridge goroutines and buffers forever. Traffic in either
// direction counts as activity. A non-positive idleTimeout disables the
// eviction until half-close, when a silent peer gets a bounded drain period.
func BridgeWithIdleTimeout(a, b net.Conn, idleTimeout time.Duration) error {
	errCh := make(chan error, 2)
	guard := newIdleGuard()

	copyFn := func(dst net.Conn, src net.Conn) {
		err := copyWithIdleTimeout(dst, src, guard)
		// Close the write side of dst to signal EOF to the peer.
		if dc, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = dc.CloseWrite()
		}
		// If dst cannot half-close, leave it open while the reverse direction
		// drains. The bridge-wide timeout below still bounds peers that wait for
		// EOF, without truncating a final response already in flight.
		errCh <- err
	}

	go copyFn(b, a) // a→b (client → remote)
	go copyFn(a, b) // b→a (remote → client)

	// Only this goroutine owns the timer. Recheck the last successful I/O
	// when it fires so that coalescing timer updates never shortens the TTL.
	var timer *time.Timer
	var expiry <-chan time.Time
	if idleTimeout > 0 {
		timer = time.NewTimer(idleTimeout)
		expiry = timer.C
	}
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for remaining := 2; remaining > 0; {
		var failure error
		select {
		case err := <-errCh:
			remaining--
			if err == nil || err == io.EOF {
				// A clean EOF only closes one direction. Keep draining as
				// long as the reverse stream continues to make progress.
				if remaining > 0 {
					guard.ping()
					if timer == nil {
						idleTimeout = bridgeDrainTimeout
						timer = time.NewTimer(idleTimeout)
						expiry = timer.C
					}
				}
				continue
			}
			if !isBridgeCloseError(err) && !isIdleTimeoutError(err) {
				failure = err
			}
		case <-expiry:
			if delay := guard.remaining(idleTimeout); delay > 0 {
				timer.Reset(delay)
				continue
			}
		}
		// A local Close, fatal error or idle expiry must unblock both writers.
		_ = a.Close()
		_ = b.Close()
		for ; remaining > 0; remaining-- {
			<-errCh
		}
		return failure
	}
	return nil
}

// Keep idle directions small. Pool pointers so returning a buffer doesn't
// allocate a slice header on every connection.
var (
	smallBuffers  = sync.Pool{New: func() any { return new([initialBufferSize]byte) }}
	streamBuffers = sync.Pool{New: func() any { return new([bridgeBufferSize]byte) }}
)

// copyWithIdleTimeout copies src→dst. With an active guard it refreshes the
// shared session deadline. Preserve optimized io.Copy paths without a guard.
func copyWithIdleTimeout(dst, src net.Conn, guard *idleGuard) error {
	if guard == nil {
		_, writerTo := src.(io.WriterTo)
		_, readerFrom := dst.(io.ReaderFrom)
		if writerTo || readerFrom {
			_, err := io.Copy(dst, src)
			return err
		}
	}
	small := smallBuffers.Get().(*[initialBufferSize]byte)
	buf := small[:]
	var large *[bridgeBufferSize]byte
	defer func() {
		if large != nil {
			streamBuffers.Put(large)
		} else {
			smallBuffers.Put(small)
		}
	}()
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if guard != nil {
				guard.ping()
			}
			if writeErr := writeFullyWithActivity(dst, buf[:n], guard); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			return err
		}
		if large == nil && n == len(buf) {
			large = streamBuffers.Get().(*[bridgeBufferSize]byte)
			buf = large[:]
			smallBuffers.Put(small)
			small = nil
		}
	}
}

type idleGuard struct {
	mu   sync.Mutex
	last time.Time
}

func newIdleGuard() *idleGuard { return &idleGuard{last: time.Now()} }

func (g *idleGuard) ping() {
	g.mu.Lock()
	g.last = time.Now()
	g.mu.Unlock()
}

func (g *idleGuard) remaining(timeout time.Duration) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	return timeout - time.Since(g.last)
}

func writeFullyWithActivity(conn net.Conn, data []byte, guard *idleGuard) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if n > 0 && guard != nil {
			guard.ping()
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func isBridgeCloseError(err error) bool {
	return err == nil || err == io.EOF || errors.Is(err, net.ErrClosed)
}

func isIdleTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// NewConnLink creates a Link from a single net.Conn. This is used when the
// inbound already has a net.Conn and the dispatcher needs a Link to pass to
// the outbound handler.
//
// For our simplified data plane, we don't actually use Link's Reader/Writer
// as separate pipe endpoints. Instead, the dispatcher holds the inbound
// net.Conn directly and passes it to the outbound handler. Link is kept for
// interface compatibility.
func NewConnLink(conn net.Conn) *Link {
	return &Link{
		Reader: &connRWC{conn},
		Writer: &connRWC{conn},
	}
}

// connRWC wraps a net.Conn to satisfy io.ReadWriteCloser.
type connRWC struct {
	net.Conn
}

func (c *connRWC) Close() error { return c.Conn.Close() }
