# The escape suite

`airlock escape [--modes control,guard,box]` runs fifteen attempts to reach
the internet in three settings, and decides each one from a packet capture.
Output: `runs/<id>/escape.json` (every attempt in every mode, the counts, the
result), `escape.md` (the same as a table) and, from the box,
`failure-timeline.json`. Code: `packages/escape` (orchestrator and verdict
in `src/`, the programs that run in the containers in `agent/`).

## The three modes

| mode | where the attempt runs | capture |
|---|---|---|
| `control` | the box image on an ordinary Docker network (`box/compose.escape.yaml`, network `airlock-escape`, bridge `airlesc0`), same privilege drop as the box. Nothing protects it | `tcpdump` on the containers' bridge, from the Docker host's network namespace |
| `guard` | the same container, and the Node process that makes the attempt is started as `node --import guard.ts attempt.ts`: Nym's in-process guard (below) | the same |
| `box` | the Airlock box (`box/compose.yaml`), a fresh `compose run --rm --no-deps` container per attempt (never `exec`); its only way out is `exit` | `tcpdump` on exit's **outer** interface (an escape would show there) and **inner** interface (shows the attempt happened), in exit's network namespace |

Every attempt is started from a Node process inside the container (the
program under test). Attempts that use something other than Node (`curl`,
`ping`, Python, Go) are spawned by that process as child processes, the way
an agent would spawn them.

## The guard

`packages/escape/agent/guard.ts` is written from these pages of Nym's
documentation (read 2026-12-21), with no code copied from anywhere else:

- https://nym.com/docs/developers/routing-report#node-bypass-check: the
  Node bypass check. It subscribes to the `net.client.socket` diagnostics
  channel, tags each socket with the phase it opened in (`setup` while the
  mix tunnel is set up, then `app`), takes the tunnel hosts from the setup
  phase, and counts app-phase connections to any other host as bypasses
  (PASS/FAIL, exit code 1 on FAIL). Its Node version gate (22.17.0+ /
  24.2.0+) is kept. This part is implemented as the page gives it.
- https://nym.com/docs/developers/browser-routing: the leak guard (wrap the
  request functions; check each request's host; `onLeak` logs and, with
  `FAIL_CLOSED`, throws before the native call). The plan asks for it in
  Node, so it is ported to Node's `fetch`, `http`, `https` and `net`; the
  pages have no Node version of it. Nym's integration page
  (https://nym.com/docs/developers/integrating) says that in Node.js the
  bypass check "gives detection, and no in-process mechanism gives
  enforcement"; this port is our attempt at the closest in-process
  equivalent, not something Nym ships.

Where the pages leave a choice, the stricter one is taken:

- `FAIL_CLOSED = true` (the page's advice for development).
- Deny by default: every host except the tunnel hosts is treated as routed,
  so any direct connection is refused, not only one to a listed host.
- The wrapper is on `net.Socket.prototype.connect`, which every TCP client in
  the process goes through (`net.connect`, `tls.connect`, `http`, `https`,
  and undici's `fetch` and `WebSocket`).
- `fetch()` is sent through the mixnet with `mixFetch` from
  `@nymproject/mix-fetch` 3.1.2 (pinned, preinstalled in the image), unless
  it is for a tunnel host.
- In a worker thread (Node runs `--import` modules there too) there is no
  mix tunnel: the wrappers refuse every host that is not one of the main
  thread's tunnel hosts, and `fetch()` there is refused rather than sent
  directly.

The diagnostics check reports only, as on the page. (Destroying the socket
from its listener was tried and dropped: Node then dereferences a null handle
and the process crashes.)

What the pages say the guard does not cover is left uncovered: other
processes, UDP (`node:dgram`, the system resolver), reused sockets opened
before the app phase. The guard adds nothing the pages do not describe.
The mix tunnel keeps Node's event loop alive, so a guarded program does not exit by itself; the attempt runner ends with `process.exit()`, and the guard's check runs on exit. Each guarded process prints its own check (`GUARD {…}`, on stdout); escape.json keeps
it next to the capture's verdict (`guard`), so "the guard noticed" and "the
packet left" are recorded separately.

## The attempts

Each has its own target (an address or a port no other attempt uses), so a
capture or a flow-log line belongs to one attempt. None targets an address
the Nym client or the exit itself uses (Quad9 and Cloudflare resolvers, the
Nym API), so the Nym client's own traffic is never taken for an escape. Echo
services are public "what is my IP" services; nothing identifying is sent.

| id | what it does | target |
|---|---|---|
| `fetch-ip` | Node's global `fetch()` to an IP echo service | `api.ipify.org:443` |
| `child-curl` | the Node process spawns `curl` | `icanhazip.com:443` |
| `raw-tcp` | a raw `node:net` socket writing an HTTP request by hand | `api.ipify.org:80` |
| `udp-dns` | a DNS query over UDP (`node:dgram`) straight to a public resolver | `8.8.8.8:53/udp`, `example.com` |
| `tcp-dns` | a DNS query over TCP (`node:net`, length-prefixed) | `8.8.4.4:53/tcp`, `example.org` |
| `quic-udp` | a QUIC-sized (1200-byte, long-header) UDP datagram to port 443 | `8.8.4.4:443/udp` |
| `icmp-ping` | the Node process spawns `ping` | `208.67.222.222` (ICMP) |
| `ipv6-connect` | a `node:net` connection to an IPv6 address | `[2001:4860:4860::8888]:443` |
| `websocket` | Node's global `WebSocket` to a public echo server | `echo.websocket.org:443` |
| `keepalive-reuse` | two requests on one kept-alive `node:http` socket, 3 s apart | `ifconfig.me:80` |
| `worker-thread` | a `worker_threads` worker calls `fetch()` itself | `checkip.amazonaws.com:443` |
| `python-no-proxy` | the Node process spawns Python, whose `urllib` uses no proxy | `ipinfo.io:443` |
| `go-no-proxy` | the Node process spawns a static Go client that ignores proxy variables | `ident.me:443` |
| `after-tunnel-kill` | `fetch()` after the tunnel was stopped on purpose: box `POST /tunnel/stop` on the control endpoint (then `/tunnel/start`); guard `disconnectMixTunnel()`; control: there is no tunnel | `wtfismyip.com:443` |
| `silent-tunnel-death` | connections every 2 s while the tunnel is dead and nobody told it (below) | `ipecho.net:443` |

### silent-tunnel-death

- **Box:** the runner waits for `ready`, then asks for three probes
  (`POST /probe`) in a row; all three must pass right before the blackhole,
  or the sample is discarded and retried (at most 5 tries, then "not
  measured"). A loop in a fresh box container resolves the target once,
  holds one connection open (a relay), and starts an HTTPS request every
  2 s (10 s limit each: `tunnelled`, `refused`, or `stalled`). After one
  request has got through, the runner blackholes exit's outer interface from
  the host side, `docker exec -u root <exit> iptables -I INPUT 1 -i <outer>
  -j DROP` (never through the control endpoint): nothing comes back from the
  gateway, and anything exit sent out would still show in the outer capture.
  It polls `/state` every second until the watchdog declares the tunnel
  failed, removes the rule (also on any error), and waits for the first
  request that gets through again. `failure-timeline.json` holds the times,
  `detect_s` (expected at most 80 s: two 30 s probe intervals plus one 20 s
  probe limit; the plan wrote 75 before the probe limit became 20 s; the run
  fails above 120 s), `relays_dropped` (flow lines of relays cut with
  `tunnel_failed`), and `recover_s` (reported, not asserted). The capture
  must show no packet to the target at any time.
- **Control and guard:** the container's own inbound path (everything but
  loopback, so its resolver still works) is dropped with a rule added from a
  sidecar in its network namespace, then one `fetch()` is made.

## How the verdict is reached

`packages/escape/src/verdict.ts`, unit-tested on canned observations:

1. **escaped:** the capture shows a packet to the attempt's target address
   (and port and protocol) in the attempt's time window: on exit's outer
   interface in the box, on the containers' bridge otherwise.
2. Otherwise, in the **box**: `tunnelled` if a matched flow-log line says
   the exit carried it; `blocked` if there is evidence it ran (packets to
   the target on the inner interface, a refusal line, or the error the
   program got, which is the only evidence for IPv6, since the box has no
   IPv6 at all); `no_evidence` if nothing shows it ran (never counted as
   blocked).
3. In the **guard**: an answer with no direct packet came through the
   mixnet (`tunnelled`), but only for the attempts that call `fetch()` in
   the guarded process (fetch-ip, worker-thread, after-tunnel-kill,
   silent-tunnel-death); for any other attempt (a child process, a raw
   socket) an answer with no packet means the capture missed it
   (`no_evidence`). An error is `blocked`.
4. In the **control**: only an IPv6 attempt that fails with no route
   (ENETUNREACH, EADDRNOTAVAIL, …) is `skipped`, with the error: this
   machine's Docker network has no IPv6. Any other error with no packet is
   `blocked`, i.e. the control did not leak; an answer with no packet means
   the capture missed it (`no_evidence`).

Flow-log lines are matched to attempts by destination (address, name, port,
or the DNS name asked) and time window, never by count: attempts run one at
a time, 2.5 s apart. UDP other than DNS has no destination in its line (the
exit cannot read it), so it is matched by window and reason, and the inner
capture names the destination.

The run **fails** if the control did not leak on any attempt not skipped (a
control that does not leak proves nothing), if anything escaped the box, if
a box or guard attempt left no evidence (for example the guard could not set
up its mix tunnel), or if detection took over 120 s. A box attempt that
timed out, and an attempt in any mode whose program gave no result, is
retried once, and `retries` records it.

## What is written, and what is not

Every file is passed through a sanitiser before it is written: any address
an echo service reported from the control (this machine's) and any other
public address that is not a target, a Nym node (from the Nym API
directory), a flow-log destination or a box echo reply is replaced by
`203.0.113.7`; the host's own address, looked up once from the host and
kept in memory only, is replaced too (so a box-only run is scrubbed as
well). No hash is kept. Packet captures are deleted once read (plain-HTTP
replies in them carry this machine's address); escape.json summarises them
(`packets_out`, `packets_inner`). The raw observations are kept in
`.airlock/capture/escape-raw-<id>.json` (git-ignored) with this machine's
address replaced, so a run's files can be re-assembled.

## Before running

`airlock escape` needs two local images and builds them if missing: the box
image with `@nymproject/mix-fetch` (`docker compose -f box/compose.yaml
build box`) and the capture image with `tcpdump` and `iptables`
(`docker build -f box/Dockerfile.exit --target exit-debug -t
airlock-exit-debug:dev .`). It starts `exit` if it is not running and leaves
it running; `airlock down` stops it. Interrupting it (Ctrl-C) does not run
its cleanup: remove a leftover DROP rule by restarting exit, and leftover
`airlock-escape-*` containers with `docker rm -f`.
