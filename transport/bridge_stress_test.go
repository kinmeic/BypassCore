package transport

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestBridgeSoak is opt-in. Limit churn per worker to keep long runs useful
// on small development machines. Each iteration verifies both directions,
// alternates short and streaming transfers and waits for bridge teardown.
func TestBridgeSoak(t *testing.T) {
	raw := os.Getenv("BYPASSCORE_SOAK")
	if raw == "" {
		t.Skip("set BYPASSCORE_SOAK to a duration")
	}
	duration, err := time.ParseDuration(raw)
	if err != nil || duration <= 0 {
		t.Fatal("invalid BYPASSCORE_SOAK")
	}
	workers := 256
	if raw := os.Getenv("BYPASSCORE_WORKERS"); raw != "" {
		workers, err = strconv.Atoi(raw)
		if err != nil || workers < 1 || workers > 16384 {
			t.Fatal("BYPASSCORE_WORKERS must be 1..16384")
		}
	}
	var rounds atomic.Int64
	var wg sync.WaitGroup
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	for worker := range workers {
		wg.Go(func() {
			payload := bytes.Repeat([]byte{byte(worker), byte(worker >> 8), 0xaa, 0x55}, 4096)
			buf := make([]byte, len(payload))
			for i := 0; i == 0 || time.Since(start) < duration; i++ {
				n := 128
				if i%8 == 0 {
					n = len(payload)
				}
				if err := bridgeRoundTrip(payload[:n], buf[:n]); err != nil {
					t.Errorf("worker %d: %v", worker, err)
					return
				}
				rounds.Add(1)
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	wg.Wait()
	runtime.GC()
	runtime.GC() // also release unused sync.Pool victims
	runtime.ReadMemStats(&after)
	t.Logf("%d workers, %d completed tunnels in %v, GC cycles %d, heap before/after %d/%d bytes", workers, rounds.Load(), time.Since(start), after.NumGC-before.NumGC, before.HeapAlloc, after.HeapAlloc)
}

func bridgeRoundTrip(payload, buf []byte) error {
	a, left := net.Pipe()
	b, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	done := make(chan error, 1)
	go func() {
		err := BridgeWithIdleTimeout(a, b, 5*time.Second)
		a.Close()
		b.Close()
		done <- err
	}()
	deadline := time.Now().Add(8 * time.Second)
	left.SetDeadline(deadline)
	right.SetDeadline(deadline)
	// net.Pipe has no kernel buffering, so drain concurrently even for
	// payloads larger than the first bridge read.
	written := make(chan error, 1)
	for i := range 2 {
		go func(dst net.Conn) { _, err := dst.Write(payload); written <- err }(left)
		if _, err := io.ReadFull(right, buf); err != nil {
			return err
		}
		if err := <-written; err != nil {
			return err
		}
		if !bytes.Equal(payload, buf) {
			return fmt.Errorf("direction %d payload mismatch", i)
		}
		left, right = right, left
	}
	// net.Pipe.Close does not cancel the deadline callbacks. Clear them
	// before closing to avoid retaining the test pipes until their TTL.
	left.SetDeadline(time.Time{})
	right.SetDeadline(time.Time{})
	left.Close()
	right.Close()
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return fmt.Errorf("bridge shutdown stalled")
	}
}
