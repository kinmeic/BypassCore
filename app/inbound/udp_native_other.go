//go:build !linux && !darwin

package inbound

import "net"

func nativeUDPRelay(net.Conn, net.PacketConn, net.Addr, func()) (bool, error) { return false, nil }
