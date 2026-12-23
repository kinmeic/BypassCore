//go:build linux

package inbound

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func listenTCP(cfg *Config, addr string) (net.Listener, error) {
	network := inboundListenNetwork("tcp", cfg)
	lc := net.ListenConfig{}
	if normalizedInboundType(cfg.Type) == "tproxy" {
		lc.Control = func(netName, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if netName == "tcp6" {
					if err := unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1); err != nil {
						sockErr = err
						return
					}
					_ = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
					return
				}
				if err := unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1); err != nil {
					sockErr = err
					return
				}
				_ = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
			}); err != nil {
				return err
			}
			return sockErr
		}
	}
	return lc.Listen(context.Background(), network, addr)
}
