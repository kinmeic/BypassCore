//go:build linux || darwin

package inbound

import (
	"net"

	"golang.org/x/sys/unix"
)

// Only use raw datagrams for native sockets, never for protocol wrappers
// that decode packets or check relay addresses in their Read methods.
func nativeUDPRelay(conn net.Conn, reply net.PacketConn, client net.Addr, activity func()) (bool, error) {
	udp, _ := conn.(*net.UDPConn)
	var account func(int)
	if lease, ok := conn.(interface {
		DirectUDP() (*net.UDPConn, func(int))
	}); ok {
		udp, account = lease.DirectUDP()
	}
	if udp == nil {
		return false, nil
	}
	raw, err := udp.SyscallConn()
	if err != nil {
		return false, nil
	}

	// RawConn.Read runs receive only while the socket is usable. Return
	// the buffer before asking the runtime poller to park an idle flow.
	var buf *[65535]byte
	var n int
	var readErr error
	receive := func(fd uintptr) bool {
		buf = udpReplyBuffers.Get().(*[65535]byte)
		for {
			n, _, readErr = unix.Recvfrom(int(fd), buf[:], unix.MSG_DONTWAIT)
			if readErr != unix.EINTR {
				break
			}
		}
		if readErr == nil {
			return true
		}
		udpReplyBuffers.Put(buf)
		buf = nil
		return readErr != unix.EAGAIN && readErr != unix.EWOULDBLOCK
	}
	for {
		if err := raw.Read(receive); err != nil {
			return true, err
		}
		if readErr != nil {
			return true, readErr
		}
		if account != nil && n > 0 {
			account(n)
		}
		activity()
		_, err := reply.WriteTo(buf[:n], client)
		udpReplyBuffers.Put(buf)
		buf = nil
		if err != nil {
			return true, err
		}
	}
}
