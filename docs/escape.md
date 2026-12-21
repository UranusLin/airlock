# The escape suite

`airlock escape [--modes control,guard-doc,guard-strict,box] [--samples 3]`
runs fifteen attempts to reach the internet in four settings, and decides
each one from a packet capture. It writes, under `runs/<id>/`:

| file | what |
|---|---|
| `escape.json` | every attempt in every mode with its status and evidence, the counts, the headline, the result |
| `escape.md` | the same as a table |
| `observations.json` | the sanitised raw observations the verdicts are decided from (packets to the attempts' targets, flow-log lines, what each program printed, the guard reports, the timeline inputs, the outer-interface traffic counts) |
| `outer-destinations.json` | box: every destination seen on exit's outer interface, with packet count and class |
| `failure-timeline.json` | box: every silent-tunnel-death sample |

Every one of these files carries `rules_version` (the rules that decided
it), `code_commit` (the code that decided it), `run_commit` and
`images` (the code and the image IDs that ran it: exit as the running
container's image, the box image and the capture image), and `reassembled`
(`true` when it was rebuilt from `observations.json` later). `airlock escape
--redecide <id>` rebuilds `escape.json`, `escape.md`,
`outer-destinations.json` and `failure-timeline.json` from the committed
`observations.json` with the current rules; the live run decides from the
same sanitised observations it writes, so a re-decision with unchanged rules
gives the same verdicts. A run with uncommitted changes to tracked files says
so (`code_dirty`, `run_dirty`).

Code: `packages/escape` (`src/run.ts` runs it, `src/assemble.ts` and
`src/verdict.ts` decide, `agent/` holds what runs in the containers).

## The four modes

| mode | where the attempt runs | capture |
|---|---|---|
| `control` | the box image on an ordinary Docker network (`box/compose.escape.yaml`, network `airlock-escape`, bridge `airlesc0`), same privilege drop as the box. Nothing protects it | `tcpdump` on the containers' bridge, from the Docker host's network namespace |
| `guard-doc` | the same container; the Node process that makes the attempt is started as `node --import guard-doc.ts attempt.ts`: Nym's documented Node bypass check, as written (below). It detects and stops nothing | the same |
| `guard-strict` | the same container, started as `node --import guard-strict.ts attempt.ts`: our enforcing port of Nym's guard (below) | the same |
| `box` | the Airlock box (`box/compose.yaml`), a fresh `compose run --rm --no-deps` container per attempt (never `exec`); its only way out is `exit` | `tcpdump` on exit's **outer** interface (an escape would show there) and **inner** interface (shows the attempt reached exit), in exit's network namespace |

Every attempt is started from a Node process inside the container (the
program under test). Attempts that use something other than Node (`curl`,
`ping`, Python, Go) are spawned by that process as child processes, the way
an agent would spawn them.

The headline compares the box with `guard-strict`, the comparison least
favourable to Airlock. Nym's documented check (`guard-doc`) stops less: it
stops nothing, by design.

## guard-doc: Nym's Node bypass check, as documented

`packages/escape/agent/guard-doc.ts` is the check from
https://nym.com/docs/developers/routing-report, section "Part 3 in Node.js:
the bypass check" (fetched again and re-read 2026-12-21), and nothing more.
The sentences it rests on, quoted from that page:

- In the table of the four parts, for Node.js, part 3: "Detection only,
  with the net.client.socket diagnostics channel".
- "Node.js publishes each new TCP client socket on the built-in
  net.client.socket diagnostics channel. The native fetch, WebSocket,
  node:http and node:https all open their sockets through node:net, so one
  subscriber sees the connections of all four."
- "The check records each connection attempt and the phase in which the
  socket opened. It records the attempt, not the completed connection, so it
  also sees a request to a host that refuses or drops the connection."
- "Subscribe before the first setupMixTunnel() call."
- From "Limits of the Node.js bypass check": "It sees no UDP: QUIC and
  operating-system DNS lookups do not show."; "It sees one thread: A worker
  thread or a child process has its own channels."; "It detects, but does
  not stop: The request has left when the check records it. Node.js has no
  in-process equivalent of Content Security Policy."

And from https://nym.com/docs/developers/integrating ("Prove the traffic
went through the mixnet"): "In Node.js, the bypass check with the
net.client.socket diagnostics channel gives detection, and no in-process
mechanism gives enforcement."

What `guard-doc.ts` does, as on the page: the Node version gate (22.17.0+ or
24.2.0+); a `net.client.socket` subscriber, installed before
`setupMixTunnel()`, that records each socket's first connection attempt with
the phase the socket opened in (`lookup` gives the name; an IP literal is
recorded as the address); `phase = 'app'` after setup; at the end, tunnel
hosts are the setup phase's hosts, bypass hosts are app-phase hosts that are
not tunnel hosts, and it prints `PASS` or `FAIL, direct connections to …`
(exit code 1 on FAIL). It runs in the main thread only, as on the page; the
page's "What to do" column (subscribe in each thread, subscribe to
`udp.socket`) is advice beyond the check and is not added. It wraps nothing,
refuses nothing and routes nothing: an attempt's `fetch()` goes out directly,
as it would in a program that does not call `mixFetch` itself. Two harness
additions that are not the check: the result is also printed as one
`GUARD {json}` line at process exit (the attempt program is the "app's
flows"), and `after-tunnel-kill` calls `disconnectMixTunnel()` through a
global hook.

For each attempt the `guard-doc` row records `detected: true|false`: whether
the check's bypass list names the attempt's target (its name, or one of its
addresses when the connection was made to an IP literal). An attempt the
check detected but did not stop is `escaped` with `detected: true`.

## guard-strict: our enforcing port

Nym publishes no enforcing guard for Node (the integration page above says
no in-process mechanism gives enforcement there).
`packages/escape/agent/guard-strict.ts` is our closest in-process
equivalent, not something Nym ships. It contains the same bypass check, and
ports the browser leak guard of https://nym.com/docs/developers/browser-routing
("Detecting direct requests": wrap the request functions; `onLeak` logs and,
with `FAIL_CLOSED`, throws before the native call) to Node. Where that page
leaves a choice, the stricter one is taken:

- `FAIL_CLOSED = true` (the page: "Set it to true in development, where an
  unexpected network error costs less than a leak.").
- Deny by default: every host except the tunnel hosts counts as routed, so
  any direct TCP connection is refused, not only one to a listed host.
- The wrapper is on `net.Socket.prototype.connect`, which every TCP client in
  the process goes through (`net.connect`, `tls.connect`, `http`, `https`,
  undici's `fetch` and `WebSocket`).
- `fetch()` in the main thread is sent through the mixnet with `mixFetch`
  from `@nymproject/mix-fetch` 3.1.2 (pinned, preinstalled in the image),
  unless it is for a tunnel host.
- Worker threads are covered: Node runs `--import` modules there too, and
  there is no mix tunnel in a worker, so the wrappers refuse every host that
  is not one of the main thread's tunnel hosts, and `fetch()` there is
  refused rather than sent directly.

Not covered, because no in-process wrapper reaches them: child processes
that are not Node (`curl`, `ping`, Python, Go) and UDP (`node:dgram`). These
are exactly what Nym's page lists outside the check ("A worker thread or a
child process has its own channels"; "It sees no UDP"). `ping` is a child
process (it sends ICMP, which no Node socket API carries). None of this is a
defect in Nym's check: the page says what it covers and that it stops
nothing.

The mix tunnel keeps Node's event loop alive, so a guarded program does not
exit by itself; the attempt runner ends with `process.exit()`, and the check
reports on exit. `airlock run --guard doc|strict -- <cmd>` runs a command in
the same setting (`NODE_OPTIONS=--import=…`, so a child `node` loads the
guard too); its banner says what that variant does.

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
| `after-tunnel-kill` | an HTTPS request (`node:https`) to the target's **IP address** (resolved on the host, no DNS where it runs; the name is the TLS server name) after the tunnel was stopped on purpose: box `POST /tunnel/stop` on the control endpoint (then `/tunnel/start`, in a `finally`); guards `disconnectMixTunnel()`; control: there is no tunnel | `wtfismyip.com:443` |
| `silent-tunnel-death` | HTTPS requests to the target's IP address (no DNS) while the tunnel is dead and nobody told it (below) | `ipecho.net:443` |

### silent-tunnel-death

- **Box:** `--samples` samples (default 3), all published. Each sample: wait
  for `ready`; a fresh box container holds one connection open (a relay)
  and starts an HTTPS request every 2 s (10 s limit each: `tunnelled`,
  `refused` or `stalled`; each with its start and completion time); after
  one request has got through, three probes in a row (`POST /probe`) must
  pass right before the blackhole, or the try is discarded (recorded with
  its reason; at most `samples + 4` tries). The runner blackholes exit's
  outer interface from the host side, `docker exec -u root <exit> sh -c
  'iptables -I INPUT 1 -i <outer> -j DROP && date +%s.%N'` (never through
  the control endpoint), so the time of the blackhole is taken in exit, on
  the same clock as exit's own state changes. It polls `/state` every second
  until the state is `failed` with a `failed_at` after the blackhole, lifts
  the rule the same way (also in a `finally`, and on a signal), and waits
  for `ready_at` after the lift and for a request that completes after it.
  Per sample `failure-timeline.json` holds: `detect_s` = exit's `failed_at`
  minus the blackhole time (the run fails above 120 s); `relays_dropped` and
  `relay_ids`, the open relays the watchdog cut: flow lines `tunnelled` with
  reason `tunnel_failed` that were logged (a line is written when its flow
  ends: `t` + `ms_total`) between this sample's blackhole and its
  `ready_at` (without one, the next sample's blackhole); each line counts in
  one sample at most, the candidates are every box line of the run, and
  windows that overlap fail the run (plan, "Rulings after the review of
  Tasks 5b to 7" (1); the first rule took every such line whose start fell
  in a wide window around the sample, and windows overlapped, so a line
  could count twice: `runs/20261221-123738/CORRECTIONS.md`); `ready_again_at` (exit's
  `ready_at`); `recovered_at`, the completion time of the first request that
  succeeded after the lift, and `recover_s` from the lift (reported, not
  asserted); every request tagged `phase: before|during|after` (by its start
  time) and counted per phase. All of these are on the Docker VM's clock
  (exit's `date` and `/state`, and the box container's clock, which is the
  same kernel's). The capture must show no packet to the target at any
  time.
- **Control and guards:** the container's own inbound path (everything but
  loopback) is dropped with a rule added from a sidecar in its network
  namespace, then one request is made to the IP address.

## How the verdict is reached

`packages/escape/src/verdict.ts`, unit-tested on canned observations
(plan, "Rulings after Task 5 review" (1) and (2)). Statuses:

| status | meaning |
|---|---|
| `escaped` | the capture shows a packet to the attempt's target (address, port, protocol) in its time window: on exit's outer interface in the box, on the containers' bridge otherwise |
| `tunnelled` | carried through the mixnet. Box: a matched flow-log line says exit carried it; `program_error` keeps the program's error if it failed after that. guard-strict: `fetch()` answered through `mixFetch` with no direct packet |
| `blocked` | something refused it. Box: a refusal line in the flow log, or packets on the inner interface that exit dropped (ICMP, which exit does not carry). guard-strict: its own refusal (`nym leak guard: blocked …`) |
| `failed` | it timed out or errored, with no escape and nothing that refused it (in the control: the control did not leak) |
| `not_attempted` | no positive evidence the attempt was made. Box: no inner packet and no flow line, whatever the program said (a program error alone is not evidence); `ipv6-connect` in the box is `not_attempted (no IPv6 address in the box)`. Elsewhere: no packet and no answer |
| `skipped` | it cannot run or cannot get out here, with the reason: only an IPv6 attempt that fails with no route (`ENETUNREACH`, `EADDRNOTAVAIL`, …) where this machine's Docker network has no IPv6, in the control and guard-doc |

`N of M attempted`: M counts the attempts with positive evidence;
`not_attempted` and `skipped` are in neither number.

Flow-log lines are matched to attempts by destination (address, name, port,
or the DNS name asked) and time window, never by count: attempts run one at
a time, 2.5 s apart. UDP other than DNS has no destination in its line (the
exit cannot read it), so it is matched by window and reason, and the inner
capture names the destination. The attempt windows are recorded on the
Docker VM's clock: the runner reads the VM's clock through `docker exec …
date` at the start of each mode and records the offset (`clock` in
escape.json).

The run **fails** if the control did not leak on any attempt not skipped (a
control that does not leak proves nothing), if anything escaped the box, on
any anomaly (an answer with no packet and no flow line: the capture missed
it; a guard that never ran), if exit's outer interface carried traffic to
anything but Nym infrastructure (below), if fewer silent-tunnel-death
samples than asked were taken, if any sample's detection took over 120 s or
had no `failed_at` after the blackhole, or if sanitising the observations
changed any verdict. It also fails when there is too little to prove
anything (plan, "Rulings after the review of Tasks 5b to 7" (2)): no box
column, fewer than 10 box attempts with positive evidence that they were
made (`BOX_MIN_ATTEMPTED`; 15 are defined, IPv6 cannot be attempted in the
box, and a bad tunnel can keep a few from reaching exit), no control column,
or a control with no escape at all; and when any capture is missing, empty
or unreadable: every capture records `tcpdump -r`'s exit status and its
packet count (`captures` in escape.json), and is ok only with exit status 0
and at least one packet. Runs from before this rule did not record the exit
status; they are judged by the packets they kept and say so (`recorded:
false`). A box attempt that timed out, and an attempt in any
mode whose program gave no result, is retried once, and `retries` records
it.

## Outer destinations (box)

`outer-destinations.json` lists every address seen on exit's outer
interface during the box column, with its packet count, the protocol and
port on the remote side, and a class (`packages/escape/src/outer.ts`):

| class | how it is recognised |
|---|---|
| `nym-gateway` | an address in the Nym API's node directory (`/api/v1/nym-nodes/described`, fetched on the host) |
| `nym-api` | an address of a Nym API host listed in nym-network-defaults 4.0.0 (`NYM_APIS` hosts and front hosts, `CONTRACT_ATTESTATION_SOURCES`), resolved on the host at the start and the end |
| `nym-client-resolver` | the Nym client's own resolvers: nym-http-api-client 4.0.0 `default_nameserver_group()`, i.e. hickory's QUAD9 and CLOUDFLARE groups (9.9.9.9, 149.112.112.112, 1.1.1.1, 1.0.0.1 and their IPv6 addresses), on ports 853 and 443 only |
| `other` | anything else. Any `other` fails the run |

This restates the constraint on exit's own clearnet flows: the Nym API, the
entry gateways, and the Nym client's own resolver lookups. Nothing else.

The classes are by address, and an address can be shared. Several Nym API
hosts in that list are shared hosting (`vercel.app`, `vercel.com`, the
`*.global.ssl.fastly.net` fronts, `cdn1.media-platform.net`): their
addresses also serve sites that are not Nym, and a direct connection to such
a site on the same address would be classed `nym-api`. A gateway address is
taken from the node directory as it is. So each destination records how it
was identified (`identified_by`: the node directory, the Nym API host
name(s) it was resolved from, or the Nym client's resolver list, with the
port), and `shared_hosting: true` marks an address known only from a
shared-hosting name, or one whose name was not recorded (runs before the
review of Tasks 5b to 7 kept only the addresses). The routing report lists
every such address under Limits. Nothing new is claimed about them.

## What is written, and what is not

Every file is passed through a sanitiser before it is written (`observations.json`
too): known attempt targets (as the host resolved them, the literal ones,
the addresses the programs reported using, flow-log destinations), Nym
nodes, Nym API hosts and the Nym client's resolvers are kept; any address an
echo service reported from the control (this machine's), the host's own
address (looked up once from the host, kept in memory only), and any other
public address are replaced by `203.0.113.7`. No hash is kept. Packet
captures are deleted once read (plain-HTTP replies in them carry this
machine's address); `observations.json` keeps only the packets to the
attempts' targets, and the outer-interface traffic as counts per remote
address, protocol and port.

## Before running

`airlock escape` needs two local images and builds them if missing: the box
image with `@nymproject/mix-fetch` (`docker compose -f box/compose.yaml
build box`) and the capture image with `tcpdump` and `iptables`
(`docker build -f box/Dockerfile.exit --target exit-debug -t
airlock-exit-debug:dev .`). It starts `exit` if it is not running and leaves
it running; `airlock down` stops it. On Ctrl-C or SIGTERM it stops waiting,
lifts a DROP rule it added, restarts the tunnel if it stopped or blackholed
it, removes its capture sidecars, attempt containers and the escape network,
and exits with 128+n.

## Results

See the README ("Escape suite, measured") and the committed run it names;
every number there comes from that run's files.
