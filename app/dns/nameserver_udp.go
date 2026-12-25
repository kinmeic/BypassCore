package dns

import (
	"context"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eugene/bypasscore/common"
	"github.com/eugene/bypasscore/common/errors"
	bcnet "github.com/eugene/bypasscore/common/net"
	dns_feature "github.com/eugene/bypasscore/features/dns"

	"golang.org/x/net/dns/dnsmessage"
)

// ClassicNameServer implements traditional UDP DNS using the standard library
// net package. Each QueryIP dials a UDP socket, sends the query, and reads the
// response synchronously with a deadline. This replaces the original routed-UDP
// dispatcher which required the proxy forwarding stack.
type ClassicNameServer struct {
	cacheController *CacheController
	address         bcnet.Destination
	clientIP        bcnet.IP
	reqID           uint32
	dial            Dialer
	dialMu          sync.RWMutex
}

// NewClassicNameServer creates a UDP DNS server.
func NewClassicNameServer(address bcnet.Destination, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP bcnet.IP) *ClassicNameServer {
	if address.Port == 0 {
		address.Port = bcnet.Port(53)
	}
	s := &ClassicNameServer{
		cacheController: NewCacheController(strings.ToUpper(address.String()), disableCache, serveStale, serveExpiredTTL),
		address:         address,
		clientIP:        clientIP,
		dial: func(ctx context.Context, dest bcnet.Destination) (net.Conn, error) {
			d := net.Dialer{}
			return d.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())
		},
	}
	errors.LogInfo(context.Background(), "DNS: created UDP client for ", address.NetAddr())
	return s
}

func (s *ClassicNameServer) SetDialer(dial Dialer) {
	if dial == nil {
		return
	}
	s.dialMu.Lock()
	s.dial = dial
	s.dialMu.Unlock()
}

func (s *ClassicNameServer) dialRaw(ctx context.Context, destination bcnet.Destination) (net.Conn, error) {
	s.dialMu.RLock()
	dial := s.dial
	s.dialMu.RUnlock()
	return dial(ctx, destination)
}

// Name implements Server.
func (s *ClassicNameServer) Name() string { return s.cacheController.name }

// IsDisableCache implements Server.
func (s *ClassicNameServer) IsDisableCache() bool { return s.cacheController.disableCache }

// getCacheController implements CachedNameserver.
func (s *ClassicNameServer) getCacheController() *CacheController { return s.cacheController }

func (s *ClassicNameServer) newReqID() uint16 {
	return uint16(atomic.AddUint32(&s.reqID, 1))
}

// packMessage serializes a dnsmessage.Message into bytes.
func packMessage(msg *dnsmessage.Message) ([]byte, error) {
	var b []byte
	var err error
	b, err = msg.AppendPack(b)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// sendQuery implements CachedNameserver. It sends A/AAAA queries and delivers
// responses to the noResponseErrCh / pubsub subscribers set up by doFetch.
func (s *ClassicNameServer) sendQuery(ctx context.Context, noResponseErrCh chan<- error, fqdn string, option dns_feature.IPOption) {
	errors.LogDebug(ctx, s.Name(), " querying DNS for: ", fqdn)

	reqs, err := buildReqMsgs(fqdn, option, s.newReqID, genEDNS0Options(s.clientIP, 0))
	if err != nil {
		errors.LogErrorInner(ctx, err, "failed to build dns query for ", fqdn)
		if noResponseErrCh != nil {
			if option.IPv4Enable {
				noResponseErrCh <- err
			}
			if option.IPv6Enable {
				noResponseErrCh <- err
			}
		}
		return
	}

	for _, req := range reqs {
		go s.sendOneQuery(ctx, noResponseErrCh, req)
	}
}

func hasOPTRecord(msg *dnsmessage.Message) bool {
	if msg == nil {
		return false
	}
	for _, extra := range msg.Additionals {
		if extra.Header.Type == dnsmessage.TypeOPT {
			return true
		}
	}
	return false
}

// sendOneQuery sends a single DNS message over UDP, retrying with EDNS0 or
// falling back to TCP when the upstream response is truncated.
func (s *ClassicNameServer) sendOneQuery(ctx context.Context, noResponseErrCh chan<- error, req *dnsRequest) {
	ipRec, err := s.exchangeUDP(ctx, req)
	if err != nil {
		if noResponseErrCh != nil {
			noResponseErrCh <- err
		}
		return
	}

	// If truncated and the query had no OPT record yet, retry once over UDP with EDNS0.
	if ipRec.RawHeader != nil && ipRec.RawHeader.Truncated && !hasOPTRecord(req.msg) {
		opt := new(dnsmessage.Resource)
		common.Must(opt.Header.SetEDNS0(1350, dnsmessage.RCodeSuccess, true))
		opt.Body = &dnsmessage.OPTResource{}
		newMsg := *req.msg
		additionals := make([]dnsmessage.Resource, len(req.msg.Additionals)+1)
		copy(additionals, req.msg.Additionals)
		additionals[len(req.msg.Additionals)] = *opt
		newMsg.Additionals = additionals
		newMsg.ID = s.newReqID()
		retryReq := *req
		retryReq.msg = &newMsg
		retryRec, retryErr := s.exchangeUDP(ctx, &retryReq)
		if retryErr == nil && retryRec.RCode != dnsmessage.RCodeFormatError && retryRec.RCode != dnsmessage.RCode(16) {
			ipRec = retryRec
			req = &retryReq
		}
	}

	// If still truncated (or already carried OPT/ECS, or EDNS0 retry failed/rejected),
	// fall back to TCP using a fresh query ID.
	if ipRec.RawHeader != nil && ipRec.RawHeader.Truncated {
		tcpMsg := *req.msg
		tcpMsg.ID = s.newReqID()
		tcpReq := *req
		tcpReq.msg = &tcpMsg
		tcpRec, tcpErr := s.exchangeTCPFallback(ctx, &tcpReq)
		if tcpErr != nil {
			errors.LogErrorInner(ctx, tcpErr, s.Name(), " TCP fallback failed for dns query")
			if noResponseErrCh != nil {
				noResponseErrCh <- tcpErr
			}
			return
		}
		if tcpRec.RawHeader != nil && tcpRec.RawHeader.Truncated {
			err := errors.New("DNS TCP fallback response remains truncated")
			if noResponseErrCh != nil {
				noResponseErrCh <- err
			}
			return
		}
		ipRec = tcpRec
		req = &tcpReq
	}

	s.cacheController.updateRecord(req, ipRec)
}

func (s *ClassicNameServer) exchangeUDP(ctx context.Context, req *dnsRequest) (*IPRecord, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultClientTimeout)
	}
	conn, err := s.dialRaw(ctx, s.address)
	if err != nil {
		errors.LogErrorInner(ctx, err, s.Name(), " failed to dial UDP")
		return nil, err
	}
	defer conn.Close()
	stopCancellation := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancellation()
	_ = conn.SetDeadline(deadline)

	b, err := packMessage(req.msg)
	if err != nil {
		errors.LogErrorInner(ctx, err, s.Name(), " failed to pack dns query")
		return nil, err
	}
	if _, err := conn.Write(b); err != nil {
		errors.LogErrorInner(ctx, err, s.Name(), " failed to send dns query")
		return nil, err
	}

	respBuf := make([]byte, 4096)
	n, err := conn.Read(respBuf)
	if err != nil {
		errors.LogErrorInner(ctx, err, s.Name(), " failed to read dns response")
		return nil, err
	}

	ipRec, err := parseResponseForRequest(respBuf[:n], req)
	if err != nil {
		errors.LogErrorInner(ctx, err, s.Name(), " failed to parse dns response")
		return nil, err
	}
	return ipRec, nil
}

func (s *ClassicNameServer) exchangeTCPFallback(ctx context.Context, req *dnsRequest) (*IPRecord, error) {
	b, err := packMessage(req.msg)
	if err != nil {
		return nil, err
	}
	tcpDestination := bcnet.TCPDestination(s.address.Address, s.address.Port)
	resp, err := exchangeRawTCP(ctx, b, func(dialCtx context.Context) (net.Conn, error) {
		return s.dialRaw(dialCtx, tcpDestination)
	})
	if err != nil {
		return nil, err
	}
	return parseResponseForRequest(resp, req)
}

func (s *ClassicNameServer) Close() error { return s.cacheController.Close() }

// QueryIP implements Server.
func (s *ClassicNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]bcnet.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}

var rawDNSBuffers = sync.Pool{New: func() any { return new([65535]byte) }}

// QueryRaw forwards an arbitrary DNS message over the configured UDP
// transport. The caller validates the response association and handles
// client-facing UDP truncation.
func (s *ClassicNameServer) QueryRaw(ctx context.Context, query []byte) ([]byte, error) {
	conn, err := s.dialRaw(ctx, s.address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stopCancellation := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancellation()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultClientTimeout)
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := rawDNSBuffers.Get().(*[65535]byte)
	n, err := conn.Read(buf[:])
	if err != nil {
		rawDNSBuffers.Put(buf)
		return nil, err
	}
	response := append([]byte(nil), buf[:n]...)
	rawDNSBuffers.Put(buf)

	if n >= 4 && response[2]&0x02 != 0 {
		tcpDestination := bcnet.TCPDestination(s.address.Address, s.address.Port)
		tcpResponse, tcpErr := exchangeRawTCP(ctx, query, func(ctx context.Context) (net.Conn, error) {
			return s.dialRaw(ctx, tcpDestination)
		})
		if tcpErr == nil {
			return tcpResponse, nil
		}
	}
	return response, nil
}
