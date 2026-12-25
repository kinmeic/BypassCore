# BypassCore

An independent Go transparent-proxy routing core. It can take the place of the
Xray-core routing component in passwall2: receive TPROXY traffic, recover the
domain through sniffing, match routing rules, and forward through an outbound.

## Features

- Transparent inbound: TCP REDIRECT (`SO_ORIGINAL_DST`) and UDP TPROXY
  (`IP_TRANSPARENT` + `IP_RECVORIGDSTADDR`)
- SOCKS5 inbound: a local no-authentication TCP CONNECT endpoint for Caddy
  `forward_proxy`, preserving the requested destination for routing
- TLS/HTTP/QUIC sniffing: recover TLS SNI, HTTP Host, or QUIC Initial SNI from
  IP-only connections so domain rules also work for transparent traffic
- Rule matching by domain, IP (CIDR + GeoIP), port, network, protocol,
  inboundTag, user, process, and attributes
- GeoData rules with `geosite:` and `geoip:`, loading `geoip.dat` and
  `geosite.dat`
- Outbounds: `freedom` direct connections with source-IP/interface binding,
  `blackhole`, SOCKS5 or HTTPS CONNECT `proxy`, and an in-process userspace
  WireGuard client
- DNS subsystem with multiple upstreams, caching, domain routing, IP filtering,
  UDP, TCP, DoT (RFC 7858), and DoH (RFC 8484)
- A local UDP/TCP DNS listening service with routed A/AAAA and raw
  MX/TXT/SRV/PTR/CAA forwarding through the same tagged outbound policy
- Native Linux netlink writer for placing selected DNS A/AAAA results into
  IPv4/IPv6 nftables sets, with bounded batching and DNS-TTL element timeouts
- Load balancing with random, round-robin, least-ping, and least-load policies,
  plus Observatory health checks
- Process matching on Linux, macOS, and Windows
- `domainStrategy`: `AsIs`, `IpIfNonMatch`, and `IpOnDemand`
- Unix-socket HTTP/JSON control plane for live status, readiness, validation,
  reload, route explanation, DNS resolution, Observatory, and metrics
- Native TCP connect latency probes through the control plane or a config-free
  one-shot CLI, plus outbound-aware TCP and URL probes for live tunnels,
  without an external `tcping` process
- Transactional runtime snapshots: routing, outbounds, DNS, Observatory, and
  non-binding inbound/metrics parameters reload without dropping old flows

## Quick start

```bash
# Build (outputs bin/bypasscore)
make build

# Show the version
./bin/bypasscore --version
./bin/bypasscore -V

# Machine-readable feature negotiation (config schema included)
./bin/bypasscore --capabilities --json

# Reduce hot-path log volume in production
./bin/bypasscore -run -config config.json -log-level warning

# Validate the complete configuration without opening listeners
./bin/bypasscore -check-config -config config.json

# Start the daemon (TPROXY listeners, routing, and outbounds)
make run

# Demonstrate a routing decision
make run-test DEST="tcp:www.baidu.com:443"

# Demonstrate DNS resolution
make run-resolve DOMAIN=example.com

# Measure TCP handshake latency without loading a configuration
./bin/bypasscore -tcp-probe example.com:443 -json

# Generate WireGuard key material without loading a configuration
./bin/bypasscore -wireguard-generate-keypair -json
./bin/bypasscore -wireguard-generate-psk -json

# Run Observatory probes
make observe
```

Run directly with the example configuration:

```bash
./bin/bypasscore -config examples/config.example.json -run
```

## Data path

```
iptables/nftables TPROXY/REDIRECT
  ↓
inbound listener (TCP: SO_ORIGINAL_DST / UDP: IP_RECVORIGDSTADDR)
  ↓ recover the original destination IP:port
sniffer (TLS SNI / HTTP Host / QUIC Initial → route-only domain)
  ↓
router.PickRoute → outboundTag
  ↓
outbound dialer:
  ├─ freedom:  direct net.Dial with source-IP/interface binding
  ├─ blackhole: drop
  ├─ proxy/socks: SOCKS5 client → 127.0.0.1:<naiveproxy_port>
  ├─ proxy/https: TLS + HTTP CONNECT → remote Caddy forward_proxy
  └─ wireguard: userspace WireGuard device + userspace TCP/IP stack
  ↓
transport.Bridge (bidirectional copy)
```

## SOCKS5 inbound and Caddy

BypassCore can expose a loopback-only SOCKS5 TCP CONNECT inbound. Caddy handles
public TLS, HTTP/2/3, and authentication, while BypassCore selects the outbound:

```json
{"tag":"caddy-forward","type":"socks","listen":"127.0.0.1","port":1081,"network":"tcp"}
```

Use it as the Caddy `forward_proxy` upstream:

```caddyfile
example.com:443 {
    forward_proxy {
        basic_auth user password
        upstream socks5://127.0.0.1:1081
    }
}
```

The SOCKS destination domain/IP and port are routed directly, so `domain`,
`ip`, `port`, and `inboundTag` rules work without payload sniffing. An omitted
`listen` safely defaults to `127.0.0.1`. The inbound currently implements
no-authentication TCP `CONNECT` only, not `BIND` or `UDP ASSOCIATE`; keep it on
a trusted local interface and authenticate public clients at Caddy.

Established tunnels are evicted after `tcpIdleTimeoutSeconds` without traffic
in either direction (default 300, negative disables). This reaps the idle
connections a fronting Caddy keeps pooled against the upstream instead of
letting them accumulate. The setting also applies to `redirect` and `tproxy`
TCP inbounds and can be changed by SIGHUP reload.

After a half-close, the reverse stream can continue while it makes progress.
With regular idle eviction disabled, a half-closed tunnel still closes after
30 consecutive seconds of inactivity.

Each SOCKS, redirect or TPROXY listener accepts up to `maxTCPConnections`
TCP connections (default 4096), including handshakes. Set
`maxTCPConnectionsPerSource` to apply a per-IP limit. Zero, the default,
shares the total budget. Clients behind one frontend share its source IP.
Lowering limits on reload preserves established connections and blocks new
admissions until usage drops below the limit. Monitor rejections with
`bypasscore_tcp_rejected_total`.

### Rule-selected remote Caddy HTTPS outbound

HTTPS CONNECT is a normal tagged outbound, not a global upstream. The ingress
Caddy hands destinations to the local SOCKS5 inbound, and only matching rules
select the second Caddy:

```json
{
  "outbounds": [
    {"tag":"direct","mode":"freedom"},
    {
      "tag":"caddy-exit",
      "mode":"proxy",
      "upstream":{
        "protocol":"https",
        "server":"exit.example.com:443",
        "settings":{
          "username":"upstream-user",
          "password":"upstream-password",
          "tlsServerName":"exit.example.com",
          "enableHTTP2":true
        }
      }
    }
  ],
  "routing":{
    "finalOutboundTag":"direct",
    "rules":[
      {
        "inboundTag":["caddy-forward"],
        "domain":["domain:example.com"],
        "outboundTag":"caddy-exit"
      }
    ]
  }
}
```

The exit Caddy uses matching credentials:

```caddyfile
exit.example.com:443 {
    forward_proxy {
        basic_auth upstream-user upstream-password
    }
}
```

The outbound verifies system roots and the certificate hostname by default,
requires TLS 1.2 or newer, and supports HTTP/1.1 CONNECT plus reusable HTTP/2
CONNECT via ALPN. `caFile` adds a private CA. `insecureSkipVerify` is an
explicit test-only escape hatch. HTTPS CONNECT is TCP-only; route UDP to
SOCKS5, WireGuard, freedom, or blackhole instead.

This is a standard Go TLS + HTTP CONNECT client, not a NaïveProxy client. It
does not reproduce Chromium's TLS fingerprint, Naïve payload/HEADERS/RST_STREAM
padding, HTTP/3, or CONNECT Fast Open. It remains interoperable with a
Naïve-capable forwardproxy fork, but without the `padding` negotiation header
that second hop operates as an ordinary unpadded CONNECT tunnel.

Likewise, merely configuring `upstream` on a Naïve-capable Caddy
`forward_proxy` does not carry client-to-Caddy padding into the
Caddy-to-upstream hop. The current Caddy decodes inbound padding, while its
HTTPS upstream dialer creates a new ordinary CONNECT request without a
`padding` header. Naïve padding is negotiated independently on every hop and
must be implemented by that hop's client.

## Outbound model

Each outbound is a descriptor with optional binding metadata:

| Mode | Bind | Upstream | Meaning |
|---|---|---|---|
| `freedom` | — | — | Direct connection |
| `freedom` | interface + localIP | — | Multi-WAN routing (wan1/wan2) |
| `blackhole` | — | — | Drop the connection |
| `proxy` | — | SOCKS5 server | SOCKS5 → local naiveproxy/sing-box |
| `proxy` | — | HTTPS proxy | TLS + HTTP/1.1 or HTTP/2 CONNECT → Caddy |
| `wireguard` | — | WireGuard settings | Client-only userspace WireGuard tunnel |

```json
{"tag":"wan1","mode":"freedom","bind":{"interface":"en0","localIP":"192.168.1.2"}}
{"tag":"proxy","mode":"proxy","upstream":{"protocol":"socks","server":"127.0.0.1:1080","settings":{"udpMaxPacketBytes":8192}}}
{"tag":"caddy-exit","mode":"proxy","upstream":{"protocol":"https","server":"exit.example.com:443","settings":{"username":"upstream-user","password":"upstream-password","tlsServerName":"exit.example.com","enableHTTP2":true}}}
{"tag":"wg","mode":"wireguard","wireguard":{"secretKey":"<base64>","publicKey":"<base64>","address":["10.0.0.2/32"],"peers":[{"publicKey":"<base64>","endpoint":"vpn.example.com:51820","allowedIPs":["0.0.0.0/0","::/0"],"preSharedKey":"<base64>","keepAlive":25}],"mtu":1420}}
```

WireGuard is outbound-only: BypassCore does not expose a WireGuard server or
create a kernel interface. The device and TCP/IP stack live in-process, support
both TCP and connected UDP flows, and are replaced transactionally during a
configuration reload. `allowedIPs` defaults to full IPv4/IPv6 routing and MTU
defaults to 1420. `publicKey` is required and must match `secretKey`; endpoint
hostnames are resolved before the device is brought up. Local tunnel addresses
should normally be supplied by the WireGuard provider.

## DNS subsystem

Multiple upstreams, domain routing, and caching are configured as follows:

```json
{
  "dns": {
    "servers": [
      {"address":"https://223.5.5.5/dns-query","domains":["domain:cn"],"tag":"cn"},
      {"address":"tls://1.1.1.1:853","tag":"cloudflare","outboundTag":"proxy"},
      "localhost"
    ],
    "queryStrategy":"UseIP"
  }
}
```

| Address | Transport | Port |
|---|---|---|
| `localhost` | System resolver | — |
| `1.2.3.4:53` | UDP | 53 |
| `tcp://1.2.3.4:53` | Plain TCP (RFC 7766) | 53 |
| `tls://1.2.3.4:853` | DoT (RFC 7858) | 853 |
| `https://dns/dns-query` | DoH (RFC 8484) | 443 |
| `h2c://dns/dns-query` | DoH over cleartext HTTP/2 | 80 |

By default, upstream DNS connections use Router/Outbound just like normal
traffic, so they can use a selected WAN or SOCKS5 proxy. Use
`udp+local://`, `tcp+local://`, `tls+local://`, or `https+local://` for direct
queries outside the routing core. `localhost` always uses the system resolver.
DNS routing carries `protocol: dns` and a recursion guard, allowing dedicated
protocol or inboundTag rules. A server-level `outboundTag` bypasses synthetic
DNS routing rules and forces that upstream through the named outbound; config
validation rejects unknown tags.

On Linux, BypassCore can write successful A/AAAA results from selected DNS
server tags directly into pre-created nftables sets over netlink. This removes
the helper process, loopback DNS port, and domain-list duplication otherwise
needed for helper-style ChinaDNS-NG integration:

```json
{
  "dnsResultNFTSets": {
    "queueSize": 256,
    "batchSize": 128,
    "flushIntervalMs": 25,
    "policies": [
      {
        "serverTags": ["cn"],
        "ipv4Set": "inet@bypass@direct_dns4",
        "ipv6Set": "inet@bypass@direct_dns6"
      }
    ]
  }
}
```

The writer only observes results accepted from the configured tagged upstream,
never blocks a DNS request, coalesces netlink updates, and gives each new set
element the DNS TTL. Like ChinaDNS-NG's safe default, it filters `0.0.0.0/8`,
`127.0.0.0/8`, `::`, and `::1` rather than turning them into routing
exemptions. Target sets must already exist, have the matching
`ipv4_addr`/`ipv6_addr` key type, and use the `timeout` flag; table families
`inet`, `ip`, and `ip6` are supported through `family@table@set` notation.
`POST /v1/dns/nftsets/probe` validates all targets after a supervisor creates
its ruleset. A configured writer remains unready until that full probe succeeds;
status/readiness then expose queue drops and write failures. Every successful
probe also refreshes kernel set metadata and invalidates writer-side TTL
deduplication, so supervisors should call it after flushing or recreating sets.
Reload probes a candidate writer before the runtime snapshot swap, so an
invalid replacement keeps the current revision active. The `applied` status
counter covers kernel-accepted inserts and TTL refreshes; `existing` means a
larger static interval/CIDR already contains the address. Permanent elements
remain permanent, and covered addresses are deduplicated for their DNS TTL to
avoid repeated conflict retries.

Successful A/AAAA results can also be emitted to an optional local Unix
datagram consumer. Delivery is bounded and non-blocking; events include a
monotonic `sequence`, `configRevision`, expiry time, and cumulative loss
counter. Delivery remains best-effort, but a consumer can resynchronize from
`GET /v1/dns/results`:

```json
{"dnsResultEvents":{"socket":"/run/bypasscore/dns-results.sock","queueSize":256,"maxDatagramBytes":8192,"maxQueueBytes":1048576}}
```

To expose the internal resolver to dnsmasq or LAN clients, add a DNS inbound:

```json
{
  "tag": "dns-in",
  "type": "dns",
  "listen": "127.0.0.1",
  "port": 1053,
  "network": "tcp,udp",
  "maxConcurrentQueries": 256,
  "maxTCPConnections": 128,
  "maxQueryBytes": 4096,
  "dnsAllowedClients": ["127.0.0.0/8", "192.168.0.0/16", "fd00::/8"],
  "dnsQueriesPerSecond": 200,
  "dnsQueryBurst": 400,
  "dnsGlobalQueriesPerSecond": 1000,
  "dnsGlobalQueryBurst": 2000,
  "dnsRawCacheEntries": 4096,
  "dnsRawCacheMaxTTLSeconds": 3600,
  "dnsRawCacheMaxBytes": 16777216,
  "dnsRules": [
    {"domain":["geosite:category-ads-all"],"action":"drop"},
    {"domain":["full:blocked.example"],"action":"return","rcode":3},
    {"qType":["TXT","MX"],"action":"direct"}
  ]
}
```

The listener implements standard UDP DNS and length-prefixed DNS over TCP. A
and AAAA records use the internal IP lookup/cache path. Other record types such
as MX, TXT, SRV, PTR and CAA are forwarded as validated DNS wire messages over
the selected UDP, TCP, DoT or DoH server, using the same tagged outbound and
domain policy. UDP replies honor the client's advertised EDNS size (capped at
4096 bytes) and set the truncation flag when a TCP retry is required. Binding
port 53 normally requires root privileges or `CAP_NET_BIND_SERVICE`.
`maxQueryBytes` limits memory used to parse one request and defaults to 4096.
If `listen` is omitted, a DNS inbound binds to `127.0.0.1` for safety.
For non-loopback listeners, use `dnsAllowedClients` to restrict IPv4/IPv6
CIDRs and configure the per-source `dnsQueriesPerSecond`/`dnsQueryBurst` token
bucket. Unauthorized or rate-limited UDP requests are dropped silently to
avoid creating a DNS reflection endpoint, and rate-limiter client state has a
hard memory bound. The global token bucket also limits spoofed-source floods.
DNS rules are ordered and support `direct`, `drop`, `return` and `hijack`;
`domain:`, `full:`, `regexp:` and `geosite:` matchers use the same parser as
routing rules. Validated non-A/AAAA wire responses are held in a bounded LRU
cache with TTL aging and query-ID restoration. A separate total-byte budget
(16 MiB by default) prevents large TCP/DoH answers from defeating the entry
count limit.

The same resolver can be exposed as encrypted DoT or HTTP/2 DoH. Both require
a PEM certificate and key; DoH defaults to `/dns-query`:

```json
{"tag":"dot-in","type":"dot","listen":"0.0.0.0","port":853,"network":"tcp","dnsCertificateFile":"server.crt","dnsKeyFile":"server.key","dnsAllowedClients":["192.168.0.0/16"]}
{"tag":"doh-in","type":"doh","listen":"0.0.0.0","port":8443,"network":"tcp","dnsCertificateFile":"server.crt","dnsKeyFile":"server.key","dnsDoHPath":"/dns-query","dnsAllowedClients":["192.168.0.0/16"]}
```

UDP TPROXY resource budgets can be tuned for the device:

```json
{
  "tag": "udp_tproxy",
  "type": "tproxy",
  "listen": "0.0.0.0",
  "port": 12345,
  "network": "udp",
  "udpMaxSessions": 1024,
  "udpMaxSessionsPerSource": 256,
  "udpSessionQueueBytes": 65536,
  "udpSessionQueuePackets": 64,
  "udpSessionIdleTimeoutSeconds": 120
}
```

The global and per-source limits work together so one client cannot consume
all sockets, goroutines, and queue memory. These are the defaults; memory-limited
OpenWrt devices can use smaller values.

TCP sniffing is bounded by `sniffingTimeoutMs` (default 500) and
`sniffingMaxBytes` (default 32768). QUIC/UDP sniffing is bounded by
`udpSniffWaitMs` (default 25) and `udpSniffMaxPackets` (default 4).

DNS, DoT and DoH listeners retain active query and connection leases across
reloads (defaults 256 and 128 respectively). Each caching upstream holds up
to 16,384 domain entries with an estimated 16 MiB storage budget. Crossing
either limit evicts the least recently updated entries. The raw message
cache has a separate budget.

Native direct UDP sockets release reply buffers while waiting for data.
Protocol wrappers such as SOCKS and WireGuard use their own read paths.
Allow about 64 KiB per active relay for the reply buffer on those paths.

## Operations and observability

Set `metrics` to expose Prometheus metrics and health status. Loopback is the
safe default; a non-loopback address requires `allowedClients`. Pprof is
disabled unless explicitly enabled.

```json
{"metrics":{"listen":"127.0.0.1:9090","allowedClients":["127.0.0.0/8"],"enablePprof":false}}
```

Endpoints are `/healthz`, `/readyz`, `/metrics`, and, when enabled,
`/debug/pprof/`. `/healthz` is liveness; `/readyz` is derived from every
inbound's live state. An unexpected TCP/UDP/DoH serving-loop failure marks that
inbound failed and terminates the daemon so the service manager can restart it.

Enable the local control plane (it never opens a TCP port):

```json
{"control":{"enabled":true,"socket":"/run/bypasscore/control.sock","mode":"0660","maxRequestBytes":524288,"maxInflightRequestBytes":2097152,"maxConcurrentRequests":16}}
```

It speaks HTTP/JSON over the Unix socket:

| Method and path | Purpose |
|---|---|
| `GET /v1/status` | Live revision/hash, listeners, DNS/outbound status, Observatory, last reload |
| `GET /v1/capabilities` | Version, config schema, feature list |
| `GET /v1/ready` | Structured readiness |
| `POST /v1/config/validate` | Validate a JSON config without activating it |
| `POST /v1/config/reload` | Transactionally activate a JSON config; empty body reloads `-config` |
| `POST /v1/route/explain` | Explain a route for `{"destination":"tcp:example.com:443"}` |
| `POST /v1/dns/resolve` | Resolve with the running DNS state |
| `POST /v1/network/tcp-probe` | Measure a direct TCP handshake, or use a configured outbound with `{"host":"example.com","port":443,"timeoutMs":3000,"outboundTag":"proxy"}` |
| `POST /v1/network/url-test` | Fetch an HTTP(S) URL through a configured outbound with `{"url":"https://example.com/","timeoutMs":6000,"outboundTag":"proxy"}` |
| `GET /v1/observatory` | Current probe results |
| `GET /v1/metrics` | Metrics as JSON |
| `GET /v1/dns/results` | Bounded unexpired DNS-result snapshot for event consumer resync |
| `GET /v1/dns/nftsets` | Native DNS-result NFTSet writer health and counters |
| `POST /v1/dns/nftsets/probe` | Validate configured set existence, type, and timeout support |

Example: `curl --unix-socket /run/bypasscore/control.sock http://localhost/v1/status`.
Validate and reload share one non-queueing mutation slot; a concurrent request
gets `503 busy`. Reload accepts `If-Match: <revision-or-config-hash>` and returns
`409 revision_conflict` for stale writers. Body limits also have a process-wide
in-flight byte budget.
`SIGHUP` uses the same transactional reload path. A candidate runtime is fully
built and validated before one atomic swap. Existing TCP/UDP flows retain the
old snapshot and drain naturally; after 30 seconds the retired snapshot is
force-closed. Routing, outbounds, DNS, Observatory, DNS result events/NFTSet
policies, and non-routing inbound resource policies and metrics parameters can
change live. A candidate NFTSet policy must pass its kernel target probe before
the swap.
Adding/removing listeners or changing an inbound tag, sniffing policy, DNS
action rules, address, port, type, network, TLS files, DoH path, metrics
listen address, or control socket returns `restart_required` and leaves the
running revision intact.

Routing may declare an explicit default instead of a catch-all rule:

```json
{"routing":{"domainStrategy":"AsIs","finalOutboundTag":"proxy","rules":[]}}
```

Metrics include low-cardinality rule hits, active outbound connections,
upload/download bytes, outbound dial status/latency, DNS upstream status and
latency, sniff results, revision, and reload outcomes. On reload, series whose
configured tags no longer exist are removed to bound memory over the process
lifetime.

## Configuration

See `examples/config.example.json` for a complete configuration containing
direct, blocked, multi-WAN, and proxy outbounds, SOCKS5, TCP REDIRECT and UDP
TPROXY inbounds, a local UDP/TCP DNS inbound, routing, DNS, and Observatory
settings.

## GeoData files

`geoip.dat` and `geosite.dat` are not included. To use `geosite:` or `geoip:`
rules, download them into the working directory or `$BYPASSCORE_ASSETS` from
[Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat).

## Project structure

The main packages are `app/inbound` (SOCKS5, transparent-proxy, and DNS listeners),
`app/dispatcher`, `app/dialer`,
`app/outbound`, `app/router`, `app/observatory`, `app/dns`, and
`app/dnsnftset`; protocol
sniffers live under `common/protocol`, outbound implementations under
`proxy`, shared interfaces under `features`, transport under `transport`, and
JSON configuration under `infra/conf`. The CLI entry point is
`cmd/bypasscore`.

## Linux integration tests

GitHub Actions validates a real network-namespace topology covering TCP
REDIRECT, TCP/UDP TPROXY, IPv6, SOCKS5 UDP, transparent reply source-address
restoration, the UDP/TCP DNS listener over IPv4/IPv6, raw TXT forwarding,
UDP-to-TCP DNS truncation fallback, native timed NFTSet writes, and UDP
session/FD/RSS resource limits. On a Linux host, run:

```bash
sudo integration/netns/run.sh
go test -c -o /tmp/bypasscore-dnsnftset.test ./app/dnsnftset
sudo env BYPASSCORE_NFTSET_INTEGRATION=1 /tmp/bypasscore-dnsnftset.test -test.run '^TestKernelNFTSetWriter$' -test.v
```

## Relay soak test and allocation benchmarks

The soak test repeatedly opens in-memory tunnels and checks both directions,
shutdown and heap usage. Adjust concurrency and duration as needed.
The benchmarks measure local processing with simulated connections.

```sh
BYPASSCORE_SOAK=30m BYPASSCORE_WORKERS=256 go test ./transport -run '^TestBridgeSoak$' -v -count=1 -timeout=35m
go test ./transport ./app/dns -run '^$' -bench 'Benchmark(BridgeCopy|RawDNS)' -benchmem -count=3
```
