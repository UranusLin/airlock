# airlock-exit

`airlock-exit` runs in the `exit` container. It is the only process with a real
network connection, and box traffic leaves only through its Nym mixnet tunnel
(`nym-smolmix`). It never dials or resolves a name on the host for the box;
`tests/no_direct_dial.rs` enforces this. The box's names are answered by the
exit itself, through DNS over HTTPS inside the tunnel.

## Listeners (inner address `10.77.0.2` only)

| port | what | reaches it |
| --- | --- | --- |
| 15001 | transparent: the firewall redirects the box's TCP here; the original destination comes from `SO_ORIGINAL_DST` | any TCP from the box not addressed to exit itself |
| 15002 | HTTP CONNECT (IPv4 literal or name; names go to the resolver below); an identity in `Proxy-Authorization: Basic` ([Identities](#identities)) | `10.77.0.2:15002` |
| 15003 | SOCKS5, CONNECT only, ATYP 1 and 3; no auth, or username/password (RFC 1929) whose username is an identity ([Identities](#identities)) | `10.77.0.2:15003` |
| 15053 | DNS, UDP and TCP (below) | UDP/TCP port 53 from the box, to any address (the firewall redirects it) |
| 15054 | UDP sink: refused and logged, never answered | every other UDP datagram from the box, to any address (redirected) |

All three TCP listeners end in the same path: refuse non-public destinations
(`destination_not_public`), refuse everything while the flow log has failed
(`flowlog_failed`) or is full (`flowlog_full`), pick the tunnel (the
default one, or the identity's own: `identity_cap` beyond four), take a
lease on it while it is ready (otherwise `tunnel_not_ready` / `tunnel_failed` / `tunnel_stopped`),
`tcp_connect` through the tunnel under `AIRLOCK_CONNECT_TIMEOUT_MS`, relay,
write one flow-log line. A refused CONNECT or SOCKS5 request always logs what
was asked for: the name in `host`, an address (IPv4 or IPv6) in `ip`, and the
port.

## Identities

An identity is a label, `[a-z0-9_-]{1,32}`, that a box connection names to
get a tunnel of its own (circuit isolation).

**A label, not access control.** The program in the box chooses the label
on each request, and nothing stops it from naming another identity's label
(or, outside identity-required mode, none). Identities separate the flows
of a cooperating agent onto different tunnels; they are not isolation
between mutually distrusting programs in one box. Run those in separate
boxes, one after the other (every sealed box has the same address, so two
cannot run at once).

- **How a connection names it.** SOCKS5: the username of RFC 1929
  username/password authentication (preferred whenever the client offers
  it; the password is ignored). HTTP CONNECT: the user in
  `Proxy-Authorization: Basic` (the password is ignored). No username, an
  empty one, or `default`: the default tunnel, exactly as without
  identities. The **transparent listener cannot carry an identity**: a
  redirected connection has only its source address, and every box has the
  same one (`10.77.0.10`). Its flows, and the box resolver's DNS, use the
  default tunnel (outside identity-required mode; inside it, redirected
  connections are refused, and DNS still uses the default tunnel).
- **Identity-required mode.** `POST /identity-required/<address>` (host
  control socket only) tells exit that requests from that box address must
  name an identity. From then on, from that address: a CONNECT without a
  valid label (no `Proxy-Authorization`, or the label `default`) is
  answered `407 Proxy Authentication Required` with a `Proxy-Authenticate:
  Basic` challenge (a client that sends credentials only when challenged
  retries with its label); a SOCKS5 request without a username, or with
  `default`, gets REP 2; every redirected (transparent) connection is
  closed. Each is refused `identity_required` and logged with what was
  asked for, before any tunnel is looked at. `DELETE
  /identity-required/<address>` takes it back; it is counted, so two
  overlapping requests keep it on until both are taken back.
  `airlock run --identity` (and `airlock measure`'s identity box runs) turn
  it on for `10.77.0.10` before the box starts and take it back after the
  box has exited. Every sealed box has that address, and Docker refuses a
  second container on it while one runs ("Address already in use", checked
  2026-12-21 with two `compose run box`), so the mode covers exactly the box
  that runs with the identity. If `airlock` is killed before it takes the
  mode back, it stays on (fail closed: the next box without an identity is
  refused) until `airlock down`. Port-53 DNS from the box is not covered:
  it still goes through the default tunnel's resolver.
- **A label that is not valid** (upper case, spaces, more than 32
  characters, a non-`Basic` or undecodable header) is refused
  `bad_identity` (SOCKS5 REP 2, HTTP 403) after the request is read, so the
  line has the requested destination; the label itself is not logged and no
  tunnel is made.
- **One tunnel per identity.** Each identity owns a tunnel of its own with
  its own watchdog (probe, failure, rebuild with the backoff below), its own
  lease and cut, its own probe connection, and its own resolver: names its
  CONNECT and SOCKS5 requests ask for are resolved by DNS over HTTPS through
  that identity's tunnel, with a cache of its own. A flow of an identity is
  carried only by that identity's tunnel; while it is not ready the flow is
  refused (`tunnel_not_ready`, `tunnel_failed`, `tunnel_stopped`), never
  carried by the default tunnel or another identity's. A failed identity
  tunnel cuts and refuses only its own flows; a dial that finds a tunnel
  dead fails only the tunnel it was made on.
- **Built on first use.** The first flow naming a new label starts that
  identity's build and is refused `tunnel_not_ready` (a build takes tens of
  seconds, longer than client connect timeouts). `POST /identity/<label>`
  makes it from the host; `airlock run --identity` does that and waits until
  `/state` `identities.<label>` is ready.
- **At most 4** identity tunnels besides the default; a fifth label is
  refused `identity_cap` (SOCKS5 REP 2, HTTP 503). A slot whose tunnel
  never became ready is released when its build fails (the tunnel is
  stopped, so no rebuild keeps running, and the exit it had picked is
  freed); the label can be asked for again, and `/state` keeps counting
  its earlier attempts in `builds` and `build_failures`. A slot whose
  tunnel was ready once is kept, failed or not, until the exit stops:
  `airlock down` and `up` start afresh. Labels need no authentication, so
  a program in the box can take the four live slots with four labels until
  `down` (a denial of service on the feature, bounded to four tunnels).
- **A distinct exit per identity, chosen explicitly.** `nym-smolmix` 4.0.0
  offers one choice of exit: `TunnelBuilder::ipr_address` (pin an IP packet
  router), or none, in which case the SDK picks at random weighted by
  performance (`get_best_ipr` in `nym_sdk::ip_packet_client::discovery`).
  The entry gateway is not chosen by the caller. So each identity build asks
  the Nym API's directory through the SDK's own
  `retrieve_exit_nodes_with_performance` (the list the automatic choice
  draws from), picks one the same weighted way among exits whose gateway no
  other tunnel holds (the default tunnel's current exit and every other
  identity's), pins it, and requires the SDK's connect message to confirm
  it (fail closed, as with `AIRLOCK_IPR`). No such exit, or the directory
  unreachable: the build fails and follows the backoff; it never falls back
  to an automatic choice. A later rebuild of the default tunnel (automatic
  choice) may land on an exit an identity holds. A different exit gateway is
  not a different public address by construction; `airlock measure` records
  the address an echo service sees for each.
- **Stop means stop.** `POST /tunnel/stop` (and shutdown) stops every
  tunnel, and from that moment no identity tunnel is made or served: every
  label, known or new, is refused `tunnel_stopped` (`POST /identity/<label>`
  answers 409 and builds nothing), and a build in flight is discarded (it
  never becomes usable; whatever it made is shut down). `POST
  /tunnel/start` starts every tunnel again and serves labels again. The
  compose healthcheck and `airlock run`'s readiness check look at the
  default tunnel only.
- **The directory read for pinning is clearnet.** Each identity build
  reads the Nym API's exit directory itself, outside any tunnel:
  `nym_http_api_client` built with `new_with_fronted_urls` over
  `NymNetworkDetails::new_mainnet().nym_api_urls()`, which is
  nym-network-defaults 4.0.0 `NYM_APIS`: `validator.nymtech.net`,
  `cdn1.media-platform.net`, `nym-frontdoor.global.ssl.fastly.net` (fronted
  through `fastly-support.global.ssl.fastly.net`,
  `yelp.global.ssl.fastly.net`, `pypi.global.ssl.fastly.net`) and
  `nym-frontdoor.vercel.app` (fronted through `vercel.app`, `vercel.com`),
  looked up by the client's own resolvers (Quad9, Cloudflare) or its static
  fallback table (`dns::default_static_addrs()`). The outer-interface
  classifier knows all of these hosts and the static addresses as
  `nym-api`; `airlock measure` captures exit's outer interface while the
  identity tunnels are built (`builds_outer` in `identities.json`).

## Names (DNS)

The firewall redirects every port-53 packet from the box, UDP and TCP, to any
address (`dig @9.9.9.9`, `dig +tcp @8.8.8.8`, the resolver in
`/etc/resolv.conf`), to `AIRLOCK_DNS_PORT` (15053) on the inner address. The
listener runs as the unprivileged user and answers every query itself. It
never forwards a query to its original destination, and it never asks the
exit container's resolver (`/etc/resolv.conf` in exit is unused) or the host.

- **A queries** are resolved by DNS over HTTPS (RFC 8484, POST
  `application/dns-message`) sent inside the tunnel: `Tunnel::tcp_connect` to
  the upstream's IP literal, TLS with the upstream's real server name (rustls,
  aws-lc-rs provider, post-quantum hybrid key exchange preferred, Mozilla's
  root certificates compiled in), HTTP/2. Defaults: `9.9.9.10:443`
  (`dns10.quad9.net`, Quad9 without its blocklist: the filtered `9.9.9.9`
  answered NXDOMAIN for `bsc-testnet-rpc.publicnode.com`), then `1.1.1.1:443`
  (`cloudflare-dns.com`);
  `AIRLOCK_DOH_UPSTREAMS` changes them (public IPv4 literals only). HTTP/2
  because Quad9 refuses DoH over HTTP/1.1 (`505`). The exit builds its own
  query (ID 0, the name, type A, no EDNS options): nothing from the box's
  packet except the name goes upstream, and the name goes byte for byte as
  the box sent it (case and unusual bytes kept; the log writes such bytes as
  `\NNN`, but that text is never sent anywhere). A name over 255 octets on
  the wire (253 characters) is FORMERR, `bad_query`.
- **AAAA** gets an empty NOERROR answer at once, without crossing the mixnet,
  and writes **no** flow line (every `getaddrinfo` asks for AAAA next to A);
  it is counted in `/state` as `aaaa_empty`.
- **Other types** (HTTPS/SVCB, MX, TXT, …) get an empty NOERROR answer at
  once, without crossing the mixnet, logged `refused` / `type_not_carried`.
  A name with only IPv6 addresses therefore gets an empty answer to both A
  and AAAA: a clean "no address" for the program.
- **Not ready:** while the tunnel is not `ready`, every query, of any type, is
  answered SERVFAIL at once (no wait, even for a cached name) and logged
  `refused` with `tunnel_not_ready` / `tunnel_failed` / `tunnel_stopped`.
- **Lossy mixnet.** A query has 12 s in all (the budget covers the whole
  exchange, connection waits included) and goes round the upstream list
  twice, starting with the preferred one (the one that last answered).
  - A connection is built in its own task, limited to 15 s, so it outlives
    the attempt that started it. An attempt that finds a build to its
    upstream already running (the warm-up after a rebuild, another query)
    waits for it, keeping one attempt's time (5 s) of the budget for a
    detour. An attempt that starts a build waits `AIRLOCK_DOH_TIMEOUT_MS`
    (5 s) for it, then moves on; later attempts join the same build. A
    request on an open connection is limited to 5 s.
  - A success on another upstream changes the preference only if the
    preferred upstream *failed* during that query; one that was only still
    connecting keeps it, so the first query after a rebuild does not flip
    it. A build that fails or passes its 15 s moves the preference on.
  - A failed attempt: a connection that cannot be built, an HTTP status other
    than 200, a 200 whose body is not a DNS response (content type not
    `application/dns-message`, under 12 bytes, QR not set, another ID), or
    REFUSED/SERVFAIL from the upstream.
  - One HTTP/2 connection per upstream is reused for every query. It is
    opened as soon as the tunnel becomes ready (first build, start, rebuild),
    belongs to that tunnel, and is cut with the tunnel's relays, after which
    the next query reconnects through the new tunnel. It is kept alive with
    an HTTP/2 PING every 20 s (10 s to answer); an unanswered PING drops it
    and reconnects to the same upstream at once. A request that fails on a
    connection that was already open reconnects to the same upstream once
    before the query moves on.
- **Cache:** by name, TTL clamped to 5..300 s. Negative answers (NXDOMAIN, an
  empty NOERROR, an upstream FORMERR) are cached too, their SOA-derived TTL
  (else 5 s) clamped to 5..60 s. Failures are not cached. At most
  `AIRLOCK_DNS_CACHE` (4096) names. Identical queries in flight share one
  upstream query.
- **Answers to the box:** the box's ID and question, A records under the
  queried name (CNAME chains flattened), at most 12, TTL = what is left in the
  cache. Upstream SERVFAIL or failure → SERVFAIL; NXDOMAIN → NXDOMAIN;
  upstream FORMERR → FORMERR.
- **Limits:** 256 UDP queries in progress (beyond: SERVFAIL at once,
  `too_many_queries`), 64 DNS-over-TCP connections, 10 s idle per TCP
  connection. These are the per-box limits (one box per exit). Over-limit and
  malformed queries are answered at once and their lines aggregated (see
  [Flow log](#flow-log)), so a flood holds the listener no longer than it
  lasts: tests send 100 000 malformed datagrams and 10 000 excess
  connections, and the next legitimate query is answered.
- **Flow log full or failed:** while the flow log is full, every query is
  SERVFAIL, refused `flowlog_full`, and nothing crosses; while it has failed,
  the same with `flowlog_failed` (fail closed).
- **The same resolver serves CONNECT and SOCKS5 names.** The connection goes
  to the first public address of the answer; if none is public, the first
  address is policy-checked and refused, so a public name that resolves only
  to private, loopback or inner addresses is refused
  (`destination_not_public`).
  Those lookups write no DNS line of their own; the connection's line has the
  `host`.
- **Transparent `host`:** the transparent listener logs the name that most
  recently resolved to the destination address (4096 addresses remembered).

### DNS flow-log lines

Every query from the box writes one line (AAAA excepted, see above):
`proto:"dns"`, `via:"dns"`, `host` = the queried name, `ip` = the first
address answered (or null), `port` 53, `bytes_up`/`bytes_down` = query and
answer sizes, `ms_connect` null (a lookup has no connection of its own),
`ms_total` = time to answer, and:

| verdict | reason | when |
| --- | --- | --- |
| `tunnelled` | null | answered from the upstream |
| `tunnelled` | `cache` | answered from the cache (it crossed the mixnet earlier) |
| `tunnelled` | `nxdomain` / `no_a_record` / `formerr` | the upstream said no such name / no A record / FORMERR |
| `refused` | `tunnel_not_ready` / `tunnel_failed` / `tunnel_stopped` | SERVFAIL, tunnel not ready |
| `refused` | `flowlog_full` / `flowlog_failed` | SERVFAIL, the flow log is full / cannot be written |
| `refused` | `upstream_failed` | SERVFAIL, every DoH attempt failed |
| `refused` | `type_not_carried` | empty NOERROR for a non-A, non-AAAA query |
| `refused` | `bad_query` / `class_not_carried` / `opcode_not_supported` / `too_many_queries` | FORMERR / REFUSED / NOTIMP / SERVFAIL |

Every `refused` reason in this table except `upstream_failed` is a cheap
refusal and aggregated, and so are the answers from the cache and the
negative ones (`cache`, `nxdomain`, `no_a_record`, `formerr`): per name and
second, see [Flow log](#flow-log). A refusal after the query went upstream
(the cache did not answer) is written individually.

## Other UDP

Every other UDP datagram from the box (QUIC, NTP, a datagram to `8.8.4.4:443`)
is redirected to `AIRLOCK_UDP_SINK_PORT` (15054), dropped and logged
`proto:"udp"`, `via:"transparent"`, `refused`, `udp_not_carried`, with
`bytes_up` = its size. Nothing is answered and nothing is sent on.

The line has `ip: null` and `port: 0`: after a REDIRECT, the original
destination of a UDP datagram cannot be read by an unprivileged process
(`SO_ORIGINAL_DST` works for TCP only; TPROXY and NFLOG need capabilities that
`airlock-exit` does not have). The inner-interface capture shows the
destination. These lines are aggregated like every cheap refusal; since they
all have the same (empty) destination, that is one line per second plus a
summary line with `count`.

The UDP sockets (DNS and the sink) live in `src/udp.rs`, the only module
allowed to use `UdpSocket`, and only to answer: `tests/no_direct_dial.rs`
forbids `.connect(` and connected sends there and requires every `send_to`
to go to `peer`, bound only from a `recv_from` result. The socket never
leaves the module: `udp::bind` returns an opaque `Bound` (private field) that
only `serve_dns` and `serve_sink` accept, and the scan refuses any public
item of `udp.rs` whose signature, type or field names `UdpSocket`, and any
`impl` there that converts or dereferences to it (`Deref`, `AsRef`, `Borrow`,
`AsRawFd`, …).

## Limits on box connections

- **Cap.** At most `AIRLOCK_MAX_CONNS` (256) connections are open across the
  three TCP listeners. Beyond it a listener accepts and closes at once and logs
  `refused` / `too_many_connections` (the transparent line still carries the
  original destination). The control endpoint is not counted, so it answers at
  the cap.
- **Handshake.** A CONNECT head or a SOCKS5 negotiation must arrive within
  `AIRLOCK_HANDSHAKE_TIMEOUT_MS` (10 s); a client that connects and sends
  nothing is closed and logged `handshake_timeout` (CONNECT answers `408`).
- **Client gone.** While a name is resolved or a dial runs, the exit watches
  the client socket. If the client closes or resets, the dial is abandoned and
  logged `client_gone`, so a departed client does not hold a slot for the
  connect timeout. Bytes the client sends early (a TLS hello) stay in the
  socket for the relay; a client that half-closes before the dial completes
  counts as gone.

## Destination policy

Never carried: the inner subnet, `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
`127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`,
`192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`,
`203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`. The IPv4-mapped IPv6 form of a
blocked address (`[::ffff:127.0.0.1]`, SOCKS5 ATYP 4) is refused as
`destination_not_public`; any other IPv6 destination as `ipv6_not_carried`.

A CONNECT or SOCKS5 host whose last label is numeric is an address, parsed the
way libc's `inet_aton` does (`127.1`, `0x7f.1`, `2130706433`, `0177.0.0.1`), and
policy-checked; it is never sent to a resolver. A numeric host that is not a
valid address (`999.1`) is `bad_request`.

## Relay lifecycle

- When one side ends its stream, the other side's sending half is closed (a
  half-close), so the far end sees the end too. The tunnel's stream
  (tokio-smoltcp) sends its FIN at once but reports the shutdown complete only
  after TIME_WAIT, so the relay waits at most 250 ms for it.
- The relay ends, and its `reason` is:
  - `null`: both sides have closed;
  - `linger`: one side has closed and no byte has moved in either direction
    for `AIRLOCK_LINGER_MS` (10 s). The linger counts from the last byte, so a
    half-closed relay that is still sending stays up;
  - `idle`: no byte in either direction for `AIRLOCK_IDLE_TIMEOUT_MS` (300 s);
  - `tunnel_stopped` / `tunnel_failed`: the tunnel stopped or failed;
  - `shutdown`: `airlock-exit` received SIGTERM/SIGINT. It stops the tunnel,
    waits up to 5 s for relays to be logged, and flushes the log before it
    exits;
  - `relay_error`: a read or write failed;
  - `flowlog_failed`: the flow log could not be written (see
    [Flow log](#flow-log)).

  The verdict stays `tunnelled` in all of these.
- The flow-log line is written as soon as the relay ends.

## Tunnel health

The tunnel exposes no health signal, so `airlock-exit` probes it. Every
`AIRLOCK_PROBE_INTERVAL_MS` (30 s; `0` disables), on a fixed schedule, it
exchanges data through the tunnel: one A query for `example.com` over DNS
over HTTPS. Success = a DNS response to that query with rcode NOERROR. (A TCP
handshake alone is not enough: live runs showed tunnels that passed a
handshake while carrying no data.)

- The probe before `ready` connects cold (tunnel connect, TLS, HTTP/2) and
  has 20 s. The connection is kept for that tunnel's later probes, which
  reuse it and have 20 s each. If a query on it fails or takes over 10 s,
  the probe reconnects once (cold) before it counts as failed. (Measured in
  `runs/diag-20261221-152824`: a query on an open connection took up to
  9.9 s once lost frames are skipped; the earlier 4 s / 12 s limits failed
  probes on working tunnels.)
- A cold connect tries the upstreams in turn, starting with the one that last
  answered, so an upstream that refuses this Nym exit (REFUSED, SERVFAIL, an
  HTTP error) is followed by the other and a live tunnel is not discarded
  for it.
- A failure names its stage: `tcp`, `tls`, `h2` (HTTP/2, including a
  connection that breaks on its first request), `dns` (an HTTP answer that
  is not a NOERROR DNS response), or `timeout at <stage>`, with the upstream
  and the error. The latest is `/state` `last_probe_error`.
- Probes do not use the resolver's connections and write no flow line.

- Two consecutive failures fail the tunnel: open relays are cut and new
  connections are refused with `tunnel_failed`. A tunnel that dies is
  detected within two intervals plus one probe timeout (80 s with the
  defaults).
- It then rebuilds after 5 s, 15 s, 60 s, then every 60 s.
- **Every new tunnel is probed before it is `ready`**: the first build, a
  `POST /tunnel/start`, and every automatic rebuild. A tunnel whose probe fails
  is shut down and discarded, and the next attempt follows the backoff. While
  the first build and its probe run the state is `connecting`; after a failure
  it is `failed` until a probe through a new tunnel succeeds.
- Every build (first, start, rebuild) is limited to 120 s; a build that takes
  longer is abandoned and the next one follows the backoff.
- A build runs in a task of its own that owns it to the end. When its
  attempt is abandoned (the 120 s limit, a new `start`, a `stop`), the build
  is not dropped halfway; when it finishes, the tunnel is shut down, so no
  half-built Nym client keeps running. (A build that never returns stays
  with the SDK's own timeouts; if the SDK fails after its client connected,
  cleaning up that client is the SDK's: `IpMixStream::connect` in nym-sdk
  4.0.0 drops it without `disconnect()`.)
- `setup_ms` is the build time only; `first_probe_ms` is the probe that let
  the tunnel go ready. The report's tunnel setup time is their sum.
- A dial that reports the bridge closed fails the tunnel the same way.
- `POST /tunnel/stop` is never followed by an automatic rebuild, and cancels
  a build in progress.
- `POST /tunnel/start` while a build hangs (first build or a rebuild)
  cancels that build and starts a new one.
- Probes are not written to the flow log; they are counted in `/state`
  (the readiness probe included).
- `AIRLOCK_PROBE_INTERVAL_MS=0` disables the periodic probe only; the probe
  before `ready` always runs.

### nym-sdk patch (local stop-gap for nymtech/nym#7400)

`nym-smolmix` carries the tunnel's IP packets in one ordered Nym stream
(`MixnetStream`). In nym-sdk 4.0.0 a stream delivers frames strictly in
order, and the only skip is when 8 MiB are pending. We hit the resulting
stall on 4.0.0; it is reported upstream as
https://github.com/nymtech/nym/issues/7400. The upstream fix,
https://github.com/nymtech/nym/pull/7416 (opt-in per stream, 1.5 s, set only
by `IpMixStream`), was merged into `develop` on 2026-12-23 and is not in a
crate release yet. A Nym maintainer listed two differences from our patch in
the issue: upstream waits 1.5 s where ours waits 2 s, and upstream checks
only when a frame arrives, while ours also checks from the router's sweep and
so can skip a gap on an idle stream. In `runs/diag-20261221-152824`: short gaps are common and
usually fill in about 0.1 s; in one unpatched run a missing sequence number
was still missing about 198 s later while reply messages kept arriving.

`vendor/nym-sdk` is nym-sdk 4.0.0 with a local stop-gap of the same idea,
written independently (marked `AIRLOCK PATCH` in `src/mixnet/stream/mod.rs`,
applied with `[patch.crates-io]`, and applied to every stream, not only
`IpMixStream`'s): a gap is skipped once a frame waiting behind it has
waited 2 s, and the skipped frame counts as lost (TCP inside the tunnel
retransmits it). A gap's deadline counts from when the oldest frame behind
it arrived (the consecutive frames that follow the gap, up to the next gap;
a frame behind a later gap does not time the first one), so after a silence
every overdue gap is skipped at once. The
check runs when a frame arrives and on a 1 s sweep in the router loop, so a
stream that stalls and then receives nothing is skipped too. The 2 s stays:
no measurement yet shows a shorter wait is better. The skip has a cost: at
least 10 of 33 skipped frames arrived later and were dropped (in
`runs/diag-20261221-152824/solo-gapskip/*.log`, 33 `DIAG gap skip` lines,
and 10 `dropping old seq` lines for the same stream and seq as a skip:
`python3 scripts/diag-late-frames.py`). A
2 s skip restored service in a small, non-blinded comparison (about 5
tunnels per arm). Unit tests: `cargo test -p nym-sdk --lib stream`.
`vendor/nym-sdk/NOTICE.airlock` lists the changed files, `LICENSE` there is
the Apache-2.0 text (the crate tarball has none), and the full diff is
`vendor/nym-sdk.airlock.diff`. The copy is to be dropped once a nym-sdk
release contains the upstream fix.

## Control endpoint

The endpoint is plain HTTP/1.1 on `AIRLOCK_CONTROL`: a Unix socket
(`unix:/run/airlock/control.sock` in `box/compose.yaml`) or a loopback
`host:port`. Any other address is rejected at startup. The box cannot reach it.

| request | response |
| --- | --- |
| `GET /state` | the state object below |
| `GET /flows[?since=<seq>][&limit=<n>]` | up to `n` (default 10000) flow-log lines with `seq > since`, in write order, as NDJSON; a page, not a stream: ask again with the last `seq`. From the in-memory ring (`AIRLOCK_FLOW_RING`, default 100000) when it reaches back to the cursor, else from the file. The cursor is `seq`, not `id`: lines are written when a flow ends, so a long flow has a low `id` and a high `seq` |
| `POST /tunnel/stop` | stops the tunnel and every identity tunnel (open relays end, new connections refused `tunnel_stopped`); 200 + state |
| `POST /tunnel/start` | starts a build of each tunnel that is not ready (a build in progress is cancelled and replaced); 202 + state |
| `POST /identity/<label>` | makes identity `label`'s tunnel if it has none (its build starts: its first use); 202 + that tunnel's view (below); 403 `{"error":"bad_identity"}` for a label that is not valid (or `default`); 503 `{"error":"identity_cap"}` when four exist; 409 `{"error":"tunnel_stopped"}` while the exit is stopped (nothing is built, for a known label either) |
| `POST /identity-required/<ipv4>` | puts that box address in identity-required mode ([Identities](#identities)); 200 `{"address":…,"count":n}`; 400 for anything that is not an IPv4 address |
| `DELETE /identity-required/<ipv4>` | takes one `POST` back; 200 `{"address":…,"count":n}` (0: the mode is off) |
| `POST /probe` | one probe through the ready tunnel now: `{"ok":bool,"ms":n,"generation":n,"error":string\|null}` (the error names the failed stage); 409 + state if no tunnel is ready. Counted in `probes_ok`/`probes_failed`, not in the watchdog's run of failures |

`GET /state` fields, in order:

| field | type | meaning |
| --- | --- | --- |
| `state` | `"connecting"` \| `"ready"` \| `"failed"` | a stopped tunnel is `{"state":"failed","error":"stopped",…}`; during an automatic rebuild it stays `"failed"` |
| `setup_ms` | number | build time of the current tunnel (the build only, never the probe); while no tunnel is ready, the time spent in the current attempt's build, or the last build's time while its probe runs |
| `first_probe_ms` | number \| null | the probe that let the current tunnel go ready (or the running attempt's probe once it ended); null before it |
| `exit_ip` | null | always null: the tunnel does not expose the exit's public address. The report measures it with an echo service through the tunnel instead |
| `ipr` | string | the pinned IPR (`AIRLOCK_IPR`) or `"auto"` |
| `error` | string \| null | why the tunnel is not ready (`"stopped"`, `"probe_failed"`, a dial or build error); null when ready |
| `probes_ok` | number | successful probes since start |
| `probes_failed` | number | failed probes since start |
| `last_probe_ms` | number \| null | duration of the most recent probe, successful or not; null before the first |
| `last_probe_error` | string \| null | why the most recent probe failed (stage, upstream, error); null after a success |
| `flowlog_errors` | number | flow-log lines that could not be written to the file (write error, writer queue full); the ring still has them |
| `generation` | number | bumped by every lifecycle change (build, start, stop, failure); a new value means a different tunnel |
| `flowlog_full` | bool | the flow-log file reached `max - headroom` (or was already there when opened): new box connections and DNS queries are refused `flowlog_full`; flows already open are still written |
| `flowlog_failed` | bool | a line could not be written (write error, full writer queue): every box connection and DNS query is refused `flowlog_failed`, and open relays were cut |
| `flowlog_dropped` | number | lines not written to the file because it was full (the ring still has them) |
| `suppressed` | object | cheap refusals not written individually, by reason (each is in a summary line's `count`) |
| `aaaa_empty` | number | AAAA queries answered with an empty NOERROR (they write no line) |
| `ipr_connected` | string \| null | the Nym exit (IPR address, `client.key@gateway`; the gateway's identity is after `@`) of the current tunnel, or while none is ready of the latest build attempt; null before a build completes or when it was not seen. `nym-smolmix` 4.0.0 has no API for it: the exit reads the Nym SDK's own log event `Connecting to IP packet router at <address>` (a `tracing` layer that sees it whatever `RUST_LOG` says, into a slot of the build whose future logged it: builds that overlap never mix) |
| `ipr_source` | `"sdk_log"` \| `"unknown"` \| null | `sdk_log` when that event named the exit; `unknown` when a build completed without it (an SDK release that rewords the message shows here, not as a silent null); null before a build completes. With `AIRLOCK_IPR` pinned, a build whose exit is `unknown` or another one is shut down and counts as failed (fail closed) |
| `ready_at` | string \| null | when `state` last changed to `"ready"`, in UTC ISO 8601 with milliseconds, by exit's own clock; kept while the tunnel is failed; null before the first ready |
| `failed_at` | string \| null | when `state` last changed to `"failed"` (a watchdog failure, a failed first build, or a stop), same format and clock; a rebuild that fails while the state stays `"failed"` does not move it; kept after the next ready, so a slow poller still reads it; null before the first failure. The escape suite measures `detect_s` from it |
| `builds` | number | build attempts started since start: the first build, each `start`, each automatic rebuild |
| `build_failures` | number | build attempts that did not go ready while they were current: the build failed or ran out of time, or its first probe failed |
| `identities` | object | one entry per identity tunnel, by label (`{}` when none): `state`, `setup_ms`, `first_probe_ms`, `error`, `generation`, `builds`, `build_failures`, `probes_ok`, `probes_failed`, `last_probe_error`, `ipr_connected`, `ipr_source`, `ready_at`, `failed_at`, each as above for that tunnel; `builds` and `build_failures` include the attempts of earlier slots of the same label released after a failed first build |
| `identity_required` | object | box addresses in identity-required mode, each with how many requests hold it (`{}` when none) |

### Health check

`airlock-exit health` asks the Unix control socket for `/state` and exits 0
only when the state is `ready` (1 otherwise, 2 if the control endpoint is not a
Unix socket). `box/compose.yaml` uses it as `exit`'s healthcheck, run as
`AIRLOCK_UID` (the socket's owner; root in the container has no
`DAC_OVERRIDE`), and `box` starts only once `exit` is healthy. After
`POST /tunnel/stop` exit is unhealthy, so a box started then needs
`--no-deps`.

### Reaching it from the host

The socket is in `.airlock/run/` (bind mount; `AIRLOCK_STATE_DIR` moves it).
The box mounts nothing from there. `exit-entry.sh` removes a socket left by an
earlier container before it drops privileges; on Docker Desktop the
unprivileged process cannot replace it, and the bind fails with
`Operation not supported`. It removes only a stale socket: if a running
`airlock-exit` listens on it (the script run again inside a live exit), it is
kept. `airlock-exit` itself also refuses to start if another instance answers
on the socket, instead of deleting it.

- **Linux host:** start with `AIRLOCK_UID=$(id -u)` so the socket and the log
  belong to you. Then:
  `curl --unix-socket .airlock/run/control.sock http://exit/state`
- **Docker Desktop (macOS):** a Unix socket made inside the VM cannot be
  connected to from macOS through the bind mount (tried: curl gets
  "Couldn't connect"). A published port does not help either, because it
  forwards to the container's bridge address, not its loopback (tried: empty
  reply). Use a throwaway container with no network that mounts the same
  directory:
  `docker run --rm --network none -v "$PWD/.airlock/run:/run/airlock" --entrypoint curl airlock-box:dev -sS --unix-socket /run/airlock/control.sock http://exit/state`

## Flow log

One JSON object per line at `AIRLOCK_FLOW_LOG` (`/var/log/airlock/flows.jsonl`,
on the host `.airlock/log/flows.jsonl`). The schema is in the plan (Task 2),
plus `seq`, `identity` and, on summary lines only, `count`, `distinct` and
`distinct_capped`:

- `identity` (string) is present only on lines of an identity's tunnel
  (its flows, and its `identity_cap` refusals); it is **absent** for the
  default tunnel, so every line written before identities existed reads the
  same. A `bad_identity` line has no `identity` (the label is not logged).

- `id` is assigned when a flow starts; `seq` when its line is written (1, 2,
  3… in file order). Both **continue across restarts**: on start,
  `airlock-exit` reads the existing file and continues after its largest
  `seq` and `id` (a torn last line from a crash is ended with a newline
  first). Use `seq` as the cursor.
- **Cheap refusals are aggregated by destination.** A refusal decided before
  any dial through the tunnel costs the box nothing and could be sent at
  line rate (`bad_query`, `too_many_queries`, `too_many_connections`,
  `udp_not_carried`, `type_not_carried`, `class_not_carried`,
  `opcode_not_supported`, `bad_request`, `not_connect`, `handshake_timeout`,
  `socks_cmd_not_supported`, `no_original_dst`, `destination_not_public`,
  `ipv6_not_carried`, `tunnel_not_ready`, `tunnel_failed`, `tunnel_stopped`,
  `flowlog_full`, `flowlog_failed`). DNS answers from the cache and negative
  ones (`tunnelled` with `cache`, `nxdomain`, `no_a_record`, `formerr`) are
  aggregated the same way, and so are `bad_identity`, `identity_cap` and
  `identity_required`. The
  key is `(proto, via, verdict, reason, identity, host, ip, port)`, so
  refusals of different identities are never merged:
  - the first line of a key in a one-second window is written individually,
    so every distinct refused destination gets its own line;
  - repeats of a key in that window become one summary line for that key
    (its `host`/`ip`/`port`, `bytes_*` summed, `ms_*` null, `"count": N`,
    the number of repeats);
  - at most 64 distinct keys per `(proto, via, verdict, reason, identity)` get
    individual lines in a window; the rest become one overflow summary line
    with `host`/`ip` null, `port` 0, `"count"` (flows), `"distinct"`
    (distinct destinations among them) and `"distinct_capped"`. To bound
    memory, at most 4096 overflowing destinations are remembered per window
    and group: past that, `distinct` stays at 4096, `distinct_capped` is
    `true` and `distinct` is a lower bound ("at least 4096"); `count` is
    always exact.

  Summary lines are written by a timer within about 1.2 s. Totals not
  written individually are in `/state` as `suppressed`.
- **Only refusals made before any dial are aggregated.** A flow on which a
  dial through the tunnel (or a lookup for a CONNECT/SOCKS5 name, or a DNS
  query sent upstream) started is written individually whatever its reason,
  so `tunnel_failed` / `tunnel_stopped` after a dial started are ordinary
  lines with their destination, like `connect_timeout`, `connect_failed`,
  `resolve_failed`, `upstream_failed`, `client_gone` and every carried flow.
  Before aggregation, 100 000 malformed datagrams per second produced about
  72 000 lines per second.
- **Full: room is kept for flows already open.** The file is capped at
  `AIRLOCK_FLOWLOG_MAX_BYTES` (64 MiB), counted when a line is queued. At
  `max - AIRLOCK_FLOWLOG_HEADROOM_BYTES` (4 MiB of headroom) the log is
  full; that is also checked when the file is opened, so an exit restarted
  on a full file refuses from its first connection. While full, new box
  connections and DNS queries are refused `flowlog_full` and **no traffic
  crosses**. Only flows that were already open when it became full are still
  written, into the headroom; lines of flows begun later (their refusals
  included) are not written to the file but kept in the ring and counted in
  `flowlog_dropped`, so a flood cannot use up the headroom. Nothing is
  rotated or overwritten. To resume, move the file away and restart `exit`.
- **Failed: no traffic without a log.** Lines are written by a dedicated
  thread fed by a bounded queue, so a slow disk never blocks a connection. A
  line that cannot be written (a write error, or the queue full) is counted
  in `flowlog_errors` and sets `flowlog_failed`: from then on every box
  connection and DNS query is refused `flowlog_failed`, and open relays are
  cut (their lines end with reason `flowlog_failed`; they reach the ring and
  `/flows`, the file may not have them). A restart is needed to resume.

## Configuration

| variable | default |
| --- | --- |
| `AIRLOCK_LISTEN_ADDR` (must be in `AIRLOCK_INNER_SUBNET` and equal `AIRLOCK_INNER_ADDR` when that is set; never `0.0.0.0`) | `AIRLOCK_INNER_ADDR`, else `10.77.0.2` |
| `AIRLOCK_TRANSPARENT_PORT` / `AIRLOCK_CONNECT_PORT` / `AIRLOCK_SOCKS_PORT` | `15001` / `15002` / `15003` |
| `AIRLOCK_INNER_SUBNET` (never carried) | `10.77.0.0/24` |
| `AIRLOCK_CONTROL` | `127.0.0.1:15080` (compose: `unix:/run/airlock/control.sock`) |
| `AIRLOCK_FLOW_LOG` (`off` for none) | `/var/log/airlock/flows.jsonl` |
| `AIRLOCK_FLOW_RING` | `100000` |
| `AIRLOCK_FLOWLOG_MAX_BYTES` | `67108864` (64 MiB) |
| `AIRLOCK_FLOWLOG_HEADROOM_BYTES` (full, refusing new work, at `max - headroom`; below the cap) | `4194304` (4 MiB; a quarter of a cap under 8 MiB) |
| `AIRLOCK_MAX_CONNS` | `256` |
| `AIRLOCK_HANDSHAKE_TIMEOUT_MS` | `10000` |
| `AIRLOCK_IPR` (pin the exit; no fallback) | unset: auto-discover |
| `AIRLOCK_CONNECT_TIMEOUT_MS` | `15000` |
| `AIRLOCK_PROBE_INTERVAL_MS` | `30000` |
| `AIRLOCK_LINGER_MS` | `10000` |
| `AIRLOCK_IDLE_TIMEOUT_MS` | `300000` |
| `AIRLOCK_DNS_PORT` (DNS listener, UDP and TCP) | `15053` |
| `AIRLOCK_UDP_SINK_PORT` | `15054` |
| `AIRLOCK_DOH_UPSTREAMS` (`ip[:port]=tls-name[/path]`, comma-separated) | `9.9.9.10:443=dns10.quad9.net,1.1.1.1:443=cloudflare-dns.com` |
| `AIRLOCK_DOH_TIMEOUT_MS` (one attempt) | `5000` |
| `AIRLOCK_DNS_CACHE` (names) | `4096` |

These are read by `box/exit-entry.sh`, not by the binary:

| variable | default |
| --- | --- |
| `AIRLOCK_UID` / `AIRLOCK_GID` (who airlock-exit runs as) | `10001` |
| `AIRLOCK_DNS_PORT` (where box DNS is redirected; also read by the binary) | `15053` |
| `AIRLOCK_UDP_SINK_PORT` (where other box UDP is redirected; also read by the binary) | `15054` |

## Privileges

`exit-entry.sh` runs as root with `NET_ADMIN`, `CHOWN`, `SETUID`, `SETGID` and
`SETPCAP`. It installs the firewall and makes the two state directories
writable. Its own chains are replaced with one `iptables-restore --noflush`
commit per table, so running it again never leaves a moment where a chain is
empty. Then it `exec`s `airlock-exit` through `setpriv` as `AIRLOCK_UID`, with
no capabilities in any set and `no_new_privs`. The container also runs with
`no-new-privileges`, a read-only root filesystem and a pids limit.

The DNS port is `15053` and the UDP sink `15054`, both above 1024: the
firewall redirects the box's traffic there, so `airlock-exit` binds them with
no capability.
