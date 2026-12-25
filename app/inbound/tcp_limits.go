package inbound

import (
	"fmt"
	"net"
	"time"

	"github.com/eugene/bypasscore/transport"
)

const maximumTCPConfiguredIdleTimeout = 24 * time.Hour

// tcpIdleTimeoutFromConfig resolves the TCP tunnel idle timeout. Zero means
// the shared default; a negative value disables eviction and is represented
// as a zero duration, which BridgeWithIdleTimeout treats as "no deadline".
func tcpIdleTimeoutFromConfig(cfg *Config) (time.Duration, error) {
	if cfg == nil {
		return 0, fmt.Errorf("inbound: nil config")
	}
	if cfg.TCPIdleTimeoutSeconds == 0 {
		return transport.DefaultConnIdleTimeout, nil
	}
	if cfg.TCPIdleTimeoutSeconds < 0 {
		return 0, nil
	}
	if cfg.TCPIdleTimeoutSeconds > int(maximumTCPConfiguredIdleTimeout/time.Second) {
		return 0, fmt.Errorf("inbound: tcpIdleTimeoutSeconds must be between 1 and %d, or negative to disable", int(maximumTCPConfiguredIdleTimeout/time.Second))
	}
	return time.Duration(cfg.TCPIdleTimeoutSeconds) * time.Second, nil
}

type tcpAdmissionLimits struct{ total, perSource int }

func proxyTCPLimits(cfg *Config) (tcpAdmissionLimits, error) {
	total := cfg.MaxTCPConnections
	if total == 0 {
		total = 4096
	}
	perSource := cfg.MaxTCPConnectionsPerSource
	if total < 1 || perSource < 0 || perSource > total {
		return tcpAdmissionLimits{}, fmt.Errorf("invalid TCP limits: maxTCPConnections must be positive when set and maxTCPConnectionsPerSource must be between 0 and %d", total)
	}
	return tcpAdmissionLimits{total, perSource}, nil
}

func (l *Listener) admitTCP(conn net.Conn) string {
	ip, ok := clientIP(conn.RemoteAddr())
	l.connMu.Lock()
	defer l.connMu.Unlock()
	if l.activeConns == nil {
		return "closed"
	}
	if len(l.activeConns) >= l.tcpLimits.total {
		return "total"
	}
	if limit := l.tcpLimits.perSource; limit > 0 && (!ok || l.tcpSources[ip] >= limit) {
		return "source"
	}
	// Track sources even before a per-IP limit is enabled by reload.
	l.activeConns[conn] = struct{}{}
	l.tcpSources[ip]++
	return ""
}

func (l *Listener) releaseTCP(conn net.Conn) {
	ip, _ := clientIP(conn.RemoteAddr())
	l.connMu.Lock()
	defer l.connMu.Unlock()
	delete(l.activeConns, conn)
	if l.tcpSources[ip] <= 1 {
		delete(l.tcpSources, ip)
	} else {
		l.tcpSources[ip]--
	}
}
