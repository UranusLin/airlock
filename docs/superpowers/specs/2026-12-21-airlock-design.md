# Airlock: design

Working name. Entry for the Nym track of the BNB Privacy Hackathon (HackQuest).
Deadline to plan against: 2027-01-16 06:59 Taipei (2027-01-15 22:59 UTC).
Status: approved by the owner on 2026-12-21 (approach A, depth over breadth, one staged demonstration).

## The problem, in one picture

An agent on BNB Chain talks to an RPC provider all day. The provider sees the
agent's IP address next to every wallet it watches and every transaction it
sends. Every Nym entry so far fixes this the same way: it swaps `fetch` inside
its own program for a mixnet version. That protects the code the author wrote.
It does not protect a child process, a dependency that opens its own socket, a
DNS lookup, or any tool the author did not write. The entries say so in their
own limits sections.

Airlock takes the other route. The agent runs in a box that has no network. The
only way out of the box is one process that sends everything through the Nym
mixnet. Nothing inside has to cooperate, so the official BNB Chain tools run
inside it unmodified.

## Goals

1. Any program inside the box reaches the internet only through the Nym mixnet,
   or not at all. This holds for child processes, UDP, DNS and programs that
   ignore proxy settings.
2. The official BNB Chain agent tools run inside unmodified: the BNB Chain MCP
   server (`@bnb-chain/mcp`) and the BNB Agent SDK (`@bnbagent/sdk`).
3. A routing report in Nym's published format, generated from what the box's
   network layer observed, that a judge can regenerate with one command and no
   keys or funds.
4. An end-to-end agent flow on BNB Chain testnets with transaction hashes.

## Framing

The track asks for a wallet, dApp or agent. The entry is an agent; Airlock is
the runtime it lives in. README, page and submission text lead with the agent.

## Non-goals

- Hiding wallet addresses or amounts on chain. The RPC provider still sees which
  addresses are queried; it no longer sees who is asking. The track lists
  on-chain address privacy as out of scope.
- MEV-sensitive swaps, grid trading, bulk uploads, B402 merchant-to-facilitator
  traffic. The track lists these as out of scope.
- Mainnet. The owner does not buy mainnet tokens. All transactions are on BSC
  testnet (97) and opBNB testnet (5611).

## Anti-goals

- A claim the evidence does not support. Every number in the report comes from a
  committed run file; anything simulated is labelled.
- A kitchen-sink entry aimed at several tracks. This is built for the Nym rubric
  only: flow coverage 30%, routing report 25%, end-to-end on BNB Chain 25%, use
  of the BNB stack 20%.

## What was checked before writing this (2026-12-21)

- `@nymproject/mix-fetch` 3.1.2 on Node 26: tunnel up in about 11 s, BSC testnet
  RPC answered through the mixnet, the echo service saw a different IP. Free, no
  credentials.
- The JavaScript packages expose fetch, DNS and WebSocket only. Raw TCP is in
  the Rust crate `nym-smolmix` 4.0.0 (`Tunnel::tcp_connect`, `udp_socket`).
- A 50-line Rust CONNECT proxy on `nym-smolmix` carried unmodified `curl` and an
  unmodified Node + viem script (`NODE_USE_ENV_PROXY=1`) to BSC testnet through
  the mixnet. First call 3.8 s, later calls about 0.9 to 1.0 s. That spike
  resolved names locally, which is a leak; the real build resolves through the
  tunnel.
- Ten competing repositories were read by sub-agents (not re-verified by the
  author). All use in-process `fetch` replacement. Nobody enforces at the
  operating-system level, nobody runs the official BNB MCP server or Agent SDK
  through Nym, nobody uses Greenfield, and the one paymaster attempt has no
  transaction.

## Approaches considered

| | A. Box with one mixnet exit | B. Browser wallet extension | C. Node agent with in-process guard |
|---|---|---|---|
| Enforcement | Network layer; nothing inside can opt out | Leak guard + CSP | Wrapped modules + socket monitor |
| Unmodified third-party tools | Yes | No | No |
| Already done well by | nobody | nymlane | Ripyu, veilverify |
| Main risk | Rust proxy and container networking | Little left to add | Little left to add |

The owner picked A on 2026-12-21.

## Parts

### 1. `airlock-exit` (Rust)

One binary, the only process with a real network connection.

- Holds one `nym-smolmix` tunnel. Exit gateway can be pinned; if the pinned exit
  is offline it fails instead of picking another.
- Accepts connections from the box three ways:
  - transparent: TCP redirected by the box's firewall rules, original
    destination read from the socket (covers programs that ignore proxies);
  - HTTP CONNECT and SOCKS5 with remote name resolution (for use outside a
    container);
  - DNS on port 53 (UDP and TCP) inside the box, answered by DNS-over-HTTPS sent
    through the tunnel. No name is resolved on the host.
- Refuses everything until the tunnel is ready. If the tunnel fails, open
  connections are dropped and new ones are refused. There is no direct fallback
  in the code.
- Writes a flow log: time, protocol, destination name and port, bytes, duration,
  verdict (tunnelled, refused). The routing report is built from this log.
- UDP other than DNS is refused and logged (QUIC falls back to TCP).
- IPv6 inside the box is off.
- Watchdog (added 2026-12-21, owner asked for it to be a shown feature). The
  Nym client gives no health signal, so a tunnel can die without the exit
  noticing. The exit probes through the tunnel every 30 s; two failures in a
  row mark the tunnel failed, drop every open relay, refuse new connections and
  rebuild with backoff (5, 15, 60 s). `/state` reports the probe counters. A
  dead tunnel never leaks, because the box has no other route; what the
  watchdog adds is that the box says it is down instead of hanging, and comes
  back without a person. Half-closed relays are closed after 10 s, idle ones
  after 300 s, so a stalled peer cannot hold the exit open.

### 2. The box

- A Linux container whose network namespace has no route out. Firewall rules
  send all TCP to `airlock-exit`, all DNS to its resolver, and drop the rest.
- `airlock run -- <command>` starts any command inside it. Example:
  `airlock run -- npx @bnb-chain/mcp`.
- A prebuilt image carries Node and the BNB tools, because installing packages
  through a 100 KB/s mixnet link at run time is too slow.
- Without Docker (plain macOS), `airlock run --proxy-env` sets proxy variables
  for the child. This mode is labelled "cooperative": it does not stop a program
  that ignores the variables, and the report says which mode produced it.

### 3. The agent (what runs inside)

A small payout agent with an on-chain identity, built only from official BNB
pieces so the BNB-stack score rests on real use:

1. Registers an ERC-8004 agent identity on BSC testnet with the BNB Agent SDK,
   gas sponsored by the MegaFuel paymaster where the testnet policy allows it.
2. Reads chain state through the unmodified BNB Chain MCP server: balances,
   blocks, a contract read, on BSC testnet and opBNB testnet.
3. Holds a WebSocket subscription to new blocks on opBNB testnet.
4. Pays a small BEP-20 test-token invoice: signs locally, broadcasts through the
   box.
5. Uploads the routing report to Greenfield testnet and anchors its hash on BSC
   testnet and opBNB testnet.

Optional and off by default: the agent's planning step calls an LLM API, also
through the box. Judges never need a key; a recorded run is committed.

### 4. Routing report

Nym's own format (nym.com/docs/developers/routing-report), four parts, generated
by `airlock report`:

1. Outbound flows: every destination the flow log saw, marked mixnet or
   clearnet, with the reason for each clearnet row (Nym API topology lookup and
   the entry gateway only).
2. Source IP: an echo service asked from inside the box and directly. The direct
   address is replaced by a documentation address in the committed file. No hash
   of it is kept: an IPv4 hash can be brute-forced.
3. Bypass check: the escape suite below, with a guard-off control.
4. Latency: median and p95 over at least 20 samples per flow, mixnet and direct,
   for at least five flows, including a signed transaction broadcast. Tunnel
   setup time is listed separately.

A `Limits:` line states what is not covered.

### 5. Escape suite

Programs that try to get out, run three ways: in an ordinary container (the
control), in an ordinary container protected by the in-process guard that Nym's
documentation describes (what the other entries do), and in the box. A packet
capture decides whether an attempt left outside the mixnet. Expected: all leave
in the control, none in the box, and some get past the in-process guard. Those
are the point of the entry.

At least these: direct `fetch` to an IP address; a child process running `curl`;
a raw TCP socket; UDP DNS to a public resolver; DNS over TCP; a QUIC/UDP
datagram; ICMP ping; an IPv6 connection; a WebSocket; a reused keep-alive
socket; a worker thread; a Python and a static Go client that ignore proxy
variables; a connection made after the tunnel is killed; a connection made
while the tunnel is dead but nobody has told the exit (its outer interface is
blackholed from outside).

The last one also produces a failure timeline: when the blackhole started, when
the watchdog declared the tunnel failed, when relays were dropped, when the
rebuilt tunnel carried its first request. The measured detection and recovery
times go into the routing report next to the bypass check, and the page shows
the timeline under the three columns.

### 6. Web page and the staged demonstration

One showpiece, and it is the evidence itself: the same escape suite run side by
side in three columns: an ordinary container, an in-process guard, and Airlock.
The headline is the three counts. The left column
shows the address the echo service saw for each attempt (a documentation address
in the committed file); the right column shows the refusal from the flow log.

The static page (the required "app website") carries:

- the one-sentence problem first: "Every time your agent reads the chain, its
  RPC provider sees the network address the request came from. Through
  Airlock it sees a Nym exit's address, not yours; it still sees what is
  asked." (Changed after the review of Tasks 8 and 9: the first wording,
  "Airlock leaves it nothing to leak", claimed more than `docs/limits.md`
  allows: the RPC provider still sees what is asked, and the Nym exit sees
  the destinations.);
- a replay of the side-by-side escape run, driven by the committed run files;
- the flow table: every destination, how it travelled, why any clearnet row
  exists;
- latency distributions per flow, mixnet against direct;
- transaction links for the agent's on-chain steps;
- a live check a judge can do with nothing installed: the visitor's browser
  opens its own mixnet tunnel and shows its exit address next to its real one,
  under a strict content security policy;
- the one command that regenerates everything.

The page states plainly that, apart from the live check, it is a viewer: the
privacy property belongs to the box, not to the visitor's browser. Richness goes
into evidence, not decoration.

## Extensions

Decided with the owner on 2026-12-21: depth over breadth. Two extensions, both
of which add to scored items, built only after parts 1 to 6 work end to end.

1. Circuit isolation (flow coverage): a separate tunnel to a separate exit per
   wallet identity, so the flows of the two wallets do not share an exit
   address. Whether the addresses differ is measured in the report, not
   promised; the identity is a label the agent chooses (it separates a
   cooperating agent's flows, it is not access control), and the RPC
   provider still sees what each asks.
2. Host recipes (BNB stack): one-line configuration to run the unmodified BNB
   Chain MCP server under Airlock from Claude Code, Cursor and similar hosts.

Kept as optional, off by default: the agent's LLM planning step through the box,
with a committed recording. Dropped: the cross-provider response check (a
competitor has it and the rubric does not score it) and Greenfield storage for
every run (the first run's upload is enough).

## What the owner must do

- Register on HackQuest (the form asks for first and last name).
- Start Docker Desktop when the box is tested locally.
- Approve the X post and the video before they go out. ElevenLabs narration was
  approved on 2026-12-21 for this video.
- Decide later whether to supply an LLM API key for the optional LLM step.

## Risks

| Risk | Plan |
|---|---|
| Transparent redirect or DNS interception inside Docker Desktop misbehaves | Fall back to CONNECT/SOCKS inside the same no-route container; enforcement still comes from the missing route. |
| MegaFuel testnet policy or endpoint not usable | Pay gas from the testnet faucet; report it as not sponsored. |
| ERC-8004 testnet registry address unconfirmed | Take the SDK default; verify on the testnet explorer before relying on it. |
| The BNB MCP server or SDK needs a host that the exit policy blocks | Listed in the report as refused; pick another endpoint. |
| Mixnet free use ends ("currently" in Nym's docs) | Out of our control; noted in limits. |
| Testnet faucet limits (0.3 tBNB per day) | Start collecting on day 1. |
| Judges without Docker | Committed run files and the web page show the same evidence; `--proxy-env` mode runs anywhere. |

## Left to the builder

Crate layout, firewall rule details, the exact DoH resolver list, report file
names, page design, test structure.
