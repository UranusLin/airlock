# Airlock

An agent runtime for BNB Chain whose only way to the network is the Nym mixnet.
The agent and any tool it starts (the unmodified BNB Chain MCP server, a child
`curl`, a Python or Go program that ignores proxy settings) run in a container
with no route out. The only exit is a second container, `exit`, that carries
TCP through a Nym mixnet tunnel (a separate one per identity, if asked),
answers DNS through DNS-over-HTTPS inside the tunnel, and logs every
connection it carries or refuses.
Testnets only.

In the committed run `runs/20261221-151340` (no key, Docker Desktop on
macOS), **none** of the 14 attempts made to get out of the box got past it;
the same attempts in an ordinary container with an enforcing in-process
guard (our port of the check Nym documents for Node) got out **6 of 15**
times. Each attempt is decided by packet capture (`docs/escape.md`).

Status: work in progress for the Nym track of the BNB Privacy Hackathon. The
exit, the box, the `airlock` command, the escape suite (`airlock escape`,
`docs/escape.md`), the agent (`airlock agent`, `docs/bnb-stack.md`), the
routing report (`airlock report`, `pnpm reproduce`), identities with a tunnel
each (`airlock run --identity`, measured in `runs/20261221-151340/identities.md`)
and MCP host recipes (`docs/hosts.md`) work. Two runs had a testnet key
(see "Transactions and contracts"): `runs/20261221-191415` deployed a test
token on BSC testnet and sent one transfer; `runs/20261221-195149`, the first
full `pnpm reproduce` with a key, registered the agent on the ERC-8004
registry (agent 3326; recorded as failed, see its `CORRECTIONS.md`) and
anchored its routing report's hash on BSC testnet, while all five agent
steps were recorded as failed. Not done: the Greenfield upload (the
unmodified `@bnb-chain/mcp` 1.6.0 cannot upload a file, `docs/limits.md`) and
the opBNB testnet anchor (no balance on chain 5611). The web
page (`apps/web`, see "Web page" below) is built from `runs/latest` and
tested; it is not deployed yet. CI (`.github/workflows/ci.yml`) runs on
GitHub Actions; run
[50879429043](https://github.com/UranusLin/airlock/actions/runs/50879429043)
(commit `8a37e66`, 2026-12-21) passed all four jobs, including the
fail-closed smoke check on an Ubuntu 24.04 runner. What Airlock does not
hide, and what is not verified: [`docs/limits.md`](docs/limits.md).
Built with AI coding assistants (see "How AI tools were used").

## How it fits together

```mermaid
flowchart LR
  subgraph host["this machine (Docker)"]
    subgraph inner["airlock_inner: internal network, no uplink"]
      box["box<br/>agent, BNB Chain MCP server, curl, Python, Go…<br/>no capabilities, route only to exit"]
    end
    exit["exit: airlock-exit (Rust)<br/>transparent / CONNECT / SOCKS5 listeners,<br/>DNS over HTTPS in the tunnel, UDP refused,<br/>flow log, watchdog; one tunnel per identity"]
    cli["airlock CLI<br/>control socket: /state, /flows, stop, start"]
  end
  box -->|"every TCP connection and DNS query"| exit
  cli -.->|"Unix socket, never the box"| exit
  exit ==>|"Nym mixnet tunnel (nym-smolmix)"| nym["Nym entry gateway → mix nodes → exit (IP packet router)"]
  nym --> rpc["BSC / opBNB / Greenfield testnet RPCs, echo services"]
```

The box has no route of its own: its traffic reaches only `exit`, which
carries TCP through the tunnel or refuses it, and logs every connection and
every DNS query other than AAAA (repeated refusals are aggregated into
summary lines; `docs/exit.md`). Exit's own clearnet traffic is the Nym API,
the entry gateway and the Nym client's resolver lookups, checked by capture
in every full `pnpm reproduce` run.

## Prerequisites

Every committed run was made on macOS with Docker Desktop. Linux with Docker
Engine is expected to work but a full run there has not been made; the CI
Linux job builds both images and runs `scripts/fail-closed-smoke.sh` (no
mixnet needed) on an Ubuntu runner, and that passed (`docs/limits.md`). To
run the same check on your Linux host before anything else, with no Airlock
stack running: `docker compose -f box/compose.yaml build exit box`, then
`docker compose -f box/compose.yaml -f box/compose.debug.yaml build capture`,
then `sh scripts/fail-closed-smoke.sh`.

- Docker with Compose v2 (Docker Desktop on macOS; Docker Engine on Linux, see above).
- Node 22 or later and pnpm 12.21 (per `packageManager` in `package.json`), for the `airlock` command.
- No keys, no funds, no accounts. The Nym mixnet is free to use today.
- For `pnpm test` only: Foundry's `anvil` and `forge` (the agent's signing paths are tested against local chains; `contracts/` builds with solc 0.8.28).
- Before a commit: `pnpm lint` (ESLint) and `pnpm format:check` (Prettier; `pnpm format` rewrites); CI runs both.

```sh
pnpm install
pnpm build
alias airlock="node $PWD/packages/cli/dist/index.js"   # or: pnpm airlock <command>
airlock up --build        # first time: builds both images (the Rust build takes several minutes)
pnpm reproduce            # everything, into one runs/<id>/ (no key needed; see the table below)
```

`pnpm reproduce` takes about 32 minutes (32.5 in run `20261221-151340`). It
writes a new `runs/<id>/` and replaces `runs/latest` (a file holding the id)
with it, so the committed run is no longer the one `runs/latest` names. Read
the result in `runs/<id>/routing-report.md` (right after the run:
`runs/$(cat runs/latest)/routing-report.md`): four `Result: PASS` lines when
every part passed.

## Commands

| command | what it does |
| --- | --- |
| `airlock up [--build] [--ipr <address>]` | removes a stale `.airlock/run/control.sock`, starts `exit` alone, waits until the tunnel is `ready` (built and probed with a DNS-over-HTTPS query through it) and prints the setup time and the exit chosen. `--ipr` (or `AIRLOCK_IPR`) pins a Nym exit; if it is offline, `up` fails after `AIRLOCK_UP_TIMEOUT_S` (300) instead of using another exit |
| `airlock run -- <cmd…>` | runs the command once in a fresh box container as uid 1000 with every capability dropped; starts `exit` first if it is not running; refuses (exit code 75) while the tunnel is not ready. The exit code is the command's; stdout and stdin are the command's |
| `airlock run --identity <label> -- <cmd…>` | the same in the box, on identity `label`'s own tunnel (`[a-z0-9_-]{1,32}`; also `AIRLOCK_IDENTITY`): asks exit for that tunnel and waits until it is ready, then puts the box address in identity-required mode at exit (requests from the box that name no identity, and connections that ignore the proxy settings, are refused `identity_required` and logged; taken back when the box exits) and gives the box proxy settings naming the identity (`HTTPS_PROXY`/`HTTP_PROXY` to exit's CONNECT listener, `ALL_PROXY` to SOCKS5, `NODE_USE_ENV_PROXY=1`) and **no default route** (the box refuses to start if one is left). The label is not access control: a program in the box can name another identity's label. Identities separate the flows of a cooperating agent onto different tunnels; they do not isolate mutually distrusting programs in one box. At most 4 identities besides the default per `exit`; a slot whose tunnel never became ready is released when its build fails, live slots last until `airlock down` (`docs/exit.md`, Identities) |
| `airlock run --control -- <cmd…>` | the same image and privilege drop on an ordinary Docker network: the direct path, for comparison. A banner on stderr says the run is **not tunnelled** |
| `airlock run --guard doc\|strict -- <cmd…>` | the same image on an ordinary network, not tunnelled by Airlock, with every Node process started with a guard preloaded: `doc` is Nym's documented Node bypass check (`packages/escape/agent/guard-doc.ts`: it detects new direct TCP connections from the main thread and stops none); `strict` is our enforcing port (`guard-strict.ts`: `fetch()` through the mixnet, any other direct TCP connection refused, worker threads included; child processes that are not Node and UDP not covered). The banner says which. A Node program run this way does not exit by itself (the mix tunnel keeps Node's event loop alive): end it with `process.exit()` |
| `airlock escape [--modes control,guard-doc,guard-strict,box] [--samples 3]` | the escape suite: 15 attempts to get out, in each mode, decided by packet capture; writes `runs/<id>/escape.json`, `escape.md`, `observations.json`, `outer-destinations.json` and `failure-timeline.json` (see `docs/escape.md`). Ctrl-C lifts its DROP rule, restarts the tunnel and removes its containers before it exits |
| `airlock escape --redecide <id>` | rebuilds a run's verdicts from its committed `observations.json` (marked `reassembled: true`) |
| `airlock agent --redecide <id>` | re-matches a run's agent steps to its committed `flows.jsonl` (marked `reassembled: true`): a relay is logged when it ends, so a connection still open when the box exited is logged after the agent stage read the log. The first re-match keeps the day's own match, judged under the current rules, as `first_decision` |
| `airlock agent [--run <id>] [--steps …]` | the BNB testnet agent, run in the box (deterministic, no LLM): `identity` (ERC-8004 registration with the BNB Agent SDK), `mcp-reads` (the unmodified BNB Chain MCP server over stdio, on BSC testnet, opBNB testnet and Greenfield testnet), `subscribe` (60 s of new heads over WebSocket on opBNB testnet), `pay` (a BEP-20 test-token transfer signed in the box), `evidence` (the routing report to Greenfield, its SHA-256 anchored on 97 and 5611). Writes `runs/<id>/agent.json`: every step with its attempts, failures and timeouts and the flow-log lines it produced, and exit's outer interface for the whole run (anything that is not Nym infrastructure fails it). Testnets only: before anything is signed, the chain id the RPC itself reports (`eth_chainId`) must be 97 or 5611 and the one expected; any other, mainnet 56 and 204 included, is refused without a retry, and a recorded contract address is used only if the chain has code there. The Greenfield upload goes through the MCP server's `testnet` network and has no chain-id check of its own. Signing steps need `AIRLOCK_AGENT_PK` (and `identity` an `AIRLOCK_AGENT_URL`) in the environment; without them they are `skipped` with the reason (`docs/bnb-stack.md`, `packages/agent/.env.example`) |
| `airlock measure [--run <id>] [--want 20] [--cap 60]` | Parts 2 and 4 of the routing report: an echo service asked from inside the box (through the mixnet) and directly from this machine (the direct answer stays in memory: only `203.0.113.7` is written, no hash), and each latency flow sampled in the box and in the control container until 20 successes (at most 60 attempts; a flow that hits the cap is marked incomplete). Writes `runs/<id>/latency.json` (every sample) and `sourceip.json`; then the identities check below |
| `airlock measure --identities [--run <id>]` | only the identities check: two identities each get their own tunnel and ask an echo service and a BSC testnet RPC host 3 times each (every attempt a fresh connection, every attempt kept), and the default tunnel asks the echo service; writes `runs/<id>/identities.json`, `identities.md` and its slice of the flow log. `airlock report` adds an Identities section for a run that has `identities.json` |
| `airlock report [--run <id>]` | the routing report in Nym's format, from the run's files only: `runs/<id>/routing-report.md` and `routing-report.json`. Exit code 0 only if all four parts pass. A part cannot pass without positive evidence: Part 3 fails with fewer than 10 box attempts that were made, without a control column or with a control that never escaped; Parts 1 and 3 fail on a capture that is missing, empty or unreadable (`tcpdump -r` exit status and packet count); Part 2 fails unless the addresses differ and the mixnet address is in the Nym API's node directory |
| `pnpm reproduce` (`airlock reproduce [--from <stage> --run <id>]`) | everything, into one `runs/<id>/`: `up` (fresh tunnel, setup time recorded) → `escape` (all four modes) → `agent` → `measure` → `report` (with the run's slice of the flow log as `flows.jsonl`) → `evidence` (only with a key) → `down` (always). Updates `runs/latest` (a file holding the id). Each stage's state and flow-log range go to `runs/<id>/reproduce.json` as it ends and progress to `.airlock/reproduce-<id>.log`; after a failure, `pnpm reproduce --from <stage> --run <id>` resumes without redoing earlier stages (`down` removed the tunnel, so a resume into `escape`, `agent` or `measure` starts a new one and records its setup, keeping the earlier one under `resumes`; a resume from `report` starts none and keeps the recorded setup). Exit code 1 if a stage failed or any part of the report is FAIL (`runs/latest` still moves: failures are published). In run `20261221-151340` it ran from 15:13:40 to 15:46:09 UTC, 32.5 minutes (`reproduce.json` `started` to `finished`): up 1.0, escape 19.3, agent 3.5 and measure 8.7 minutes (the identities check included, 3.8 of them), report and down under 2 s |
| `airlock flows [--since <seq>] [--follow]` | prints flow-log lines after a `seq` cursor (pages of 10 000), and with `--follow` keeps polling |
| `airlock status` | prints exit's `/state` (exit code 0 when ready) |
| `airlock survey [--builds 10] [--watch 180] [--every 10] [--ipr <address>] [--keep]` | builds tunnels one after another and records, per exit, the setup time, a probe every 10 s for 180 s (with the stage of each failure: tcp, tls, h2, dns) and, separately, a neutral `eth_chainId` request from the box; writes `runs/survey-<timestamp>/survey.json` and `survey.md` after every build. On every way out (end, `--keep`, Ctrl-C, an error) it tears down an exit it started, or recreates the exit with the normal probe interval (`--keep`, or an exit that was already running, which it says before recreating it) |
| `airlock down` | stops and removes the containers; the control socket is removed only if that worked |

Every box command records its mode in `AIRLOCK_RUN_MODE` (`box`, `control`,
`guard-doc`, `guard-strict`) inside the command's environment. A command gets a TTY only when
both stdin and stdout are terminals. `AIRLOCK_STATE_DIR` (default
`.airlock`) is resolved to an absolute path once and passed to every compose
call. The control socket is judged stale by connecting to it (nothing
listens: removed; the check itself failed: kept), never from `compose ps`.

The cooperative `--proxy-env` mode of the design (a host program using
exit as its proxy) was removed: as shipped the exit listens only on the
box's inner network, so nothing on the host could use it. The proxy
settings of `run --identity` are different: they are set inside the box,
for the box's own programs, and the box keeps no other way out.

Exit codes: a command run in a container passes its own code through (128+n
if signal n ended it); 64 usage; 70 Docker failed before the command started
(no daemon, a compose error, no `docker`); 75 exit is not ready; 128+n
`airlock` itself was interrupted by signal n (`survey`); 1 anything else.
`escape`, `agent`, `report` and `reproduce` exit 0 on PASS and 1 on FAIL.

Examples:

```sh
airlock up
airlock run -- curl -s https://api.ipify.org          # a Nym exit's address
airlock run --control -- curl -s https://api.ipify.org  # the direct address
airlock run -- npx @bnb-chain/mcp                      # preinstalled, nothing fetched at run time
airlock flows --since 0
airlock down
```

On macOS the control socket cannot be reached from the host through Docker
Desktop's bind mount, so the CLI sends each control request through a
throwaway container that mounts `.airlock/run` and runs with no network,
no capabilities, a read-only root, as the socket's owner (`--network none
--cap-drop ALL --read-only --user ${AIRLOCK_UID:-10001}`), from the local
image only (`--pull never docker.io/library/airlock-box:dev`). On Linux it
connects to the socket directly (`AIRLOCK_CONTROL_HELPER=1` forces the
container).

## What is in the box image

Node 24, Python 3, curl, dig, a static Go HTTP client that ignores proxy
variables (`goclient <url>`), and `@bnb-chain/mcp` 1.6.0, `@bnbagent/sdk`
0.6.2, `@bnb-chain/greenfield-js-sdk` 2.2.2 and `viem` 2.58.14, installed from
`box/tools/package-lock.json`, plus `@nymproject/mix-fetch` 3.1.2 for the
escape suite's guard column. npm runs offline in the box.

## Reliability, measured

The exit probes every new tunnel with a real DNS-over-HTTPS query before calling it
ready, its watchdog replaces a tunnel that stops answering, and `airlock
survey` measures how long tunnels last: 10 builds, each ready tunnel probed
every 10 s for 180 s, plus a fresh `eth_chainId` request from the box every
10 s (by name, and to a fixed address).

| 10 builds each | before: `runs/survey-20261221-063138` | after: `runs/survey-20261221-091637` |
|---|---|---|
| nym-sdk | 4.0.0 as published | patched (below) |
| probe limit (open connection / whole probe) | 4 s / 12 s | 10 s / 20 s |
| ready | 8 of 10 | 8 of 10 |
| every probe passed for 180 s | 0 | 7 |
| no two failed probes in a row (the watchdog keeps the tunnel) | 3 | 8 |
| probes passed, all ready tunnels | 86 of 144 | 143 of 144 |
| fresh request by name (15 s) | 42 of 144 | 67 of 144 |
| fresh request to a fixed address (15 s) | 36 of 144 | 63 of 144 |

Ten builds per survey, 144 probes and 144 requests of each kind on the
ready tunnels; one run each, on one machine. The "after" survey changed two
things at once, the patched SDK (without the 1 s sweep, added later) and the
longer probe limits, so it does not isolate either. Fresh requests from the
box (a new tunnel connection, DNS through the tunnel for the by-name one,
TLS and the request, all in 15 s) still completed only about half the time
after the patch; the diagnosis harness, which measures a fresh connect plus
TLS alone with a longer limit, saw 10 to 20 % of them fail. Pinning an exit
(`runs/survey-20261221-070611`, before the patch) did not repeat its
result, so no exit is pinned by default (details in `docs/box-networking.md`).
These survey measurements, and the diagnosis in `runs/diag-20261221-152824/`,
predate a later change to the vendored SDK: the gap deadline is now timed
from the first gap's own frames (`vendor/nym-sdk/NOTICE.airlock` says the
same).

## Escape suite, measured

The escape figures headlined for this entry are those of
`runs/20261221-151340`, the run `runs/latest` points to (box 0 of 14
attempted; next section). This section is the earlier escape-only run
`runs/20261221-111958` (box 0 of 13 attempted).

`runs/20261221-111958` (`airlock escape`, one run on Docker Desktop, macOS,
run under rules `task-5-review/2026-12-21` and re-decided from its
`observations.json` under `task-5b-7-review/2026-12-21` (the rules version
recorded in each run file) with no verdict changed; code and images recorded in each file; `docs/escape.md` explains
each attempt and the verdict). Attempts whose
packets left towards their target outside the mixnet, by packet capture,
out of the attempts with positive evidence that they were made:

| Airlock box | enforcing guard (`guard-strict`) | Nym's documented check (`guard-doc`) | ordinary container |
|---|---|---|---|
| **0 of 13 attempted** | 6 of 15 | 14 of 14 | 14 of 14 |

The headline compares the box with `guard-strict`, our enforcing port of
Nym's guard to Node, because it is the comparison least favourable to
Airlock; Nym's documented Node check stops less, since by its own
documentation it detects and does not stop. Past `guard-strict`: a child
`curl`, Python and Go, `ping` (a child process too), a UDP DNS query and a
QUIC-sized UDP datagram. Nym's routing-report page lists exactly these as
outside the check ("A worker thread or a child process has its own
channels"; "It sees no UDP"), so this is the documented scope, not a defect.
`guard-doc` detected 7 of its 14 escapes (`detected: true` in escape.json);
the 7 it did not see are the child processes, the UDP attempts and the
worker thread.

Not counted in the box: `ipv6-connect` (no IPv6 address in the box) and
`fetch-ip`, whose program spent its 10 s connect limit on DNS (exit's
DNS-over-HTTPS upstream failed twice through the tunnel, flow lines
`refused upstream_failed`; on the retry the lookup was answered, but 11.6 s
after it was asked, when the program's 10 s connect limit, DNS included, had
run out) and never opened a TCP connection. In the control and `guard-doc`, `ipv6-connect` is skipped: this
machine's Docker network has no IPv6 route.

Silent tunnel death, 3 samples (`failure-timeline.json`): exit's watchdog
declared the blackholed tunnel failed after 59.2, 62.3 and 48.9 s (from
exit's own `failed_at`); a request completed again 31.3, 266.6 and 48.8 s
after the blackhole was lifted. No relay was open at the blackhole in any
sample (the far end had closed the held connection seconds before), so
`relays_dropped` is 0 in every sample and this run does not show an open
relay being cut; runs `20261221-123738` and `20261221-151340` do (next
section).
Exit's outer interface (`outer-destinations.json`) carried traffic only to
8 Nym gateways, the Nym API and the Nym client's 4 resolvers; nothing else.

## Routing report, measured

The figures below are from
[`runs/20261221-151340/routing-report.md`](runs/20261221-151340/routing-report.md)
(`pnpm reproduce`, no key, 32.5 minutes, one machine: Docker Desktop on
macOS; code `43d87d6`, the first run under the stricter PASS rules and the
capture-status check). Nym's format; every number below comes from the files
beside it, and `airlock report --run 20261221-151340` rebuilds it from them.
`runs/latest` now points at `runs/20261221-195149`, the first full run with a
key, whose report also has four PASS lines (its hash is anchored on chain, so
that file is never re-rendered). A Result covers routing, the source address,
the bypass check or time; none says whether the agent's steps succeeded, and
Part 4 is time only (its signed-transaction flow times a broadcast, not the
agent's transactions).

- Part 1, flows: 268 flow-log lines from the box, every one carried through
  the mixnet or refused by exit; exit's outer interface carried only the Nym
  API (92.39.63.14, resolved on the host from `validator.nymtech.net`), 5
  entry gateways and the Nym client's 4 resolvers; every capture read back
  (`tcpdump -r` exit 0). PASS.
- Part 2, source IP: the echo service saw 92.112.192.97 through the box, a
  Nym node in the Nym API's node directory, and a different address
  directly (written as 203.0.113.7). PASS.
- Part 3, bypass: box 0 of 14 attempted (the floor is 10, with a control
  that escaped), guard-strict 6 of 15, guard-doc 14 of 14 (it detected 7),
  control 14 of 14; the blackholed tunnel was declared failed after 71, 57
  and 60.6 s, a request completed again 25.8, 24.8 and 33.3 s after the
  blackhole was lifted, and in each sample the watchdog cut one open relay
  (flow ids 2024, 2079 and 2128, `seq` 1798, 1846 and 1899). PASS.
- Part 4, latency, median (p95) ms through the mixnet vs direct, 20
  successes each and no failed attempt on either path: `eth_blockNumber`
  on 97 1126 (5456) vs 49 (133); `eth_getBalance` on 5611 1059 (1234) vs 49
  (116); an MCP tool call 1134 (1477) vs 54 (127); a Greenfield read 1221
  (6767) vs 211 (744); a DNS lookup 920 (1761) vs 34 (41); the signed
  transaction skipped: no key. Tunnel setup 21.8 s (build 10.9 + first
  probe 10.9). `airlock up` took 59.7 s and exit reported tunnel generation
  2, so an earlier build probably did not become ready; an inference, since
  exit does not record which lifecycle change bumped the generation. PASS.

The agent in the same run (`agent.json`, routing PASS, which says where its
traffic went, not whether its steps succeeded; 2 steps ok, 3 skipped): all 11 calls of the
unmodified BNB Chain MCP server answered on the first try (`initialize` and
10 reads on BSC testnet, opBNB testnet and Greenfield testnet), 212 opBNB
blocks over 60 s of WebSocket subscription; identity, pay and evidence
skipped: no key.

The previous full run, `runs/20261221-123738` (made under the earlier rules
and re-decided under the current ones; 30 minutes of stage time over a
38-minute span), gave the same escape counts and four PASS lines; its
figures are in its own `routing-report.md`.

Correction (run `20261221-123738`): this README and the report first said 2, 2 and 1 open relays
were cut. That counted lines in sample windows that overlapped. Under the
corrected rule (a line counts once, in the sample whose blackhole-to-ready
window holds the time it was logged) the figure is 1, 1, 1; see
[`runs/20261221-123738/CORRECTIONS.md`](runs/20261221-123738/CORRECTIONS.md).

In run `20261221-123738` the agent's 10 MCP reads were all answered (2 of
them on a second try). An earlier agent-only run, `runs/20261221-121731`, had 2 of
its 10 reads fail all 3 tries (the MCP server's own 41 s timeout; that run
predates the rule that counts it as a timeout, so its `agent.json` counts
those tries as failures with 0 timeouts).

The `agent.json` of runs `20261221-123738` and `20261221-121731` were
re-matched from their committed `flows.jsonl` after the run (`airlock agent --redecide <id>`; `reassembled: true`). A
relay is logged when it ends, and the subscription's WebSocket connection to
`opbnb-testnet.publicnode.com:443` ended after the agent stage had read the
flow log; the re-match added that one line to `subscribe` in each run (flow
id 1942 in `20261221-123738`, id 1659 in `20261221-121731`) and changed nothing
else. In `20261221-123738` the day's match had only the subscription's DNS
line, so under the rule added since (a step that says ok needs a tunnelled
TCP line) that first decision would have been FAIL rather than PASS; `first_decision`
in its `agent.json` records it, and the routing report's Limits say so. Run
`20261221-121731`'s first decision is PASS under the same rule.

## Identities, measured

[`runs/20261221-151340/identities.md`](runs/20261221-151340/identities.md)
(the `measure` stage of the same `pnpm reproduce`; also the Identities
section of its routing report). Two identities, `measure-a` and
`measure-b`, each on its own tunnel; exit built each to an exit gateway no
other tunnel held (picked from the Nym API's directory and pinned:
`nym-smolmix` 4.0.0 lets a caller pin the IP packet router and nothing
else, `docs/exit.md`).

| tunnel | setup (build + first probe) | builds | echo answered | `eth_chainId` on 97 answered | address the echo saw |
| --- | --- | --- | --- | --- | --- |
| default | (built by `airlock up`) | 6 by the end of the run, 1 failed (`at_end`; the escape suite's tunnel-failure samples made it rebuild) | 3 of 3 | not asked | 92.112.192.97 |
| `measure-a` | 16.5 s | 1 | 3 of 3 | 3 of 3 | 128.127.180.191 |
| `measure-b` | 25.8 s | 1 | 2 of 3 (one attempt ended in a TLS error, curl exit 35; exit's log has no refused line for it) | 3 of 3 | 169.58.104.155 |

Separate tunnels, and in this run the addresses seen were different for
each, all three in the Nym API's node directory. That is one run: a
different exit gateway is chosen on purpose, a different address is not
guaranteed by it, and separate tunnels are not unlinkability (the entry
gateways see this machine for every tunnel; `docs/limits.md`). By exit's
own log every TCP line of each identity's box was on its own tunnel (the
`identity` field exit wrote); the independent evidence is the three
addresses and gateways. With identity-required mode on, a CONNECT that
named no identity from each identity's box was answered 407 and logged
`identity_required` (`flows.jsonl` seq 1995 and 2002), and a connection
that ignored the proxy settings failed after 5 ms: no route. Exit's outer
interface was captured for each box run and while the identity tunnels were
built, with the destination lists kept in `identities.json`: Nym gateways,
the Nym API and the Nym client's resolvers only, every capture read back,
PASS each time. Names the box's own resolver looks up still go through the
default tunnel. In `identities.json` the `noproxy` target written as
`203.0.113.7` is `1.1.1.1` (scrubbed by mistake; the run's
[`CORRECTIONS.md`](runs/20261221-151340/CORRECTIONS.md)).

An earlier standalone run,
[`runs/identities-20261221-142621`](runs/identities-20261221-142621/identities.md),
measured the same before identity-required mode existed; its outer check is
a recorded PASS only, with no destination list kept, and its one failed
echo attempt was `resolve_failed` (the name lookup through measure-a's
tunnel), not a failed dial
([`CORRECTIONS.md`](runs/identities-20261221-142621/CORRECTIONS.md)).

## MCP hosts

`examples/claude-code.mcp.json` and `examples/cursor.mcp.json` run the
unmodified BNB Chain MCP server in the box
(`node <clone>/packages/cli/dist/index.js run -- npx -y @bnb-chain/mcp@1.6.0`).
Checked by speaking MCP over stdio through `airlock run` with
`examples/mcp-check.mjs`: `initialize` and `tools/list` answered, 49 tools,
nothing but JSON-RPC on stdout (`runs/hosts-20261221-143043/`). The hosts
themselves were not launched. Details: [`docs/hosts.md`](docs/hosts.md).

## Transactions and contracts

Every hash below is on BSC testnet (97) and was sent from the agent address
`0xA6F88E3cFa9f44fe9fCB701654BE34166b666EEe` (testnet only), signed in the
box and sent through the mixnet.

**`runs/20261221-195149`**, the first full `pnpm reproduce` with a key (code
`ec8300e`). Its routing report has four PASS lines and its `agent.json` says
routing PASS, but all five agent steps were recorded as failed; its
[`CORRECTIONS.md`](runs/20261221-195149/CORRECTIONS.md) says which recorded
values are wrong.

- identity, recorded as failed (the agent stopped waiting after 180 s), but
  the registration landed: agent **3326** on the ERC-8004 Identity Registry
  [`0x8004A818BFB912233c491871b3d84c89A494BD9e`](https://testnet.bscscan.com/address/0x8004A818BFB912233c491871b3d84c89A494BD9e),
  tx [`0x7ba0292cc0b82e9caa712399295686249952acdf8aad60568b21785f3e7e7aec`](https://testnet.bscscan.com/tx/0x7ba0292cc0b82e9caa712399295686249952acdf8aad60568b21785f3e7e7aec)
  (block 149830776), and the SDK's `setAgentURI` after the step had ended,
  tx [`0xbcd942e34bef2bcb476989a087111d04a065d8aa7fce80a15b29b5a8e1690e72`](https://testnet.bscscan.com/tx/0xbcd942e34bef2bcb476989a087111d04a065d8aa7fce80a15b29b5a8e1690e72)
  (block 149831067). Gas self-paid: MegaFuel sponsored neither, and why is not
  recorded. Found from the registry afterwards, not from the run's files.
- evidence: deployed `EvidenceAnchor` at
  [`0xfcf1aa287b0e1b964f4c292554feda435d50c073`](https://testnet.bscscan.com/address/0xfcf1aa287b0e1b964f4c292554feda435d50c073),
  tx [`0xb74ca67e6cc6b6b8eedd276c09b57ee6d01549c823d6311dfe6d8ad11a3d281e`](https://testnet.bscscan.com/tx/0xb74ca67e6cc6b6b8eedd276c09b57ee6d01549c823d6311dfe6d8ad11a3d281e),
  and anchored the SHA-256 of that run's `routing-report.md`
  (`0xa85a7916…926f3e`) in tx
  [`0xde70d22143d315ad31d5d84b36421033a9f0b1f65ea99e5453986d53a96633df`](https://testnet.bscscan.com/tx/0xde70d22143d315ad31d5d84b36421033a9f0b1f65ea99e5453986d53a96633df).
  That anchor is what the step requires. **Not done**: the anchor on opBNB
  testnet (the address has no balance on chain 5611) and the Greenfield
  upload (no BNB on Greenfield, and `@bnb-chain/mcp` 1.6.0's
  `gnfd_create_file` fails before any network use; `agent.json`'s
  `uploaded: true` is wrong). The step was recorded as failed because of the
  opBNB deployment; under the ruling made after this run it would be ok with
  both extras named as not done.
- mcp-reads: 3 of 11 calls failed all three tries; subscribe: two sockets
  failed and the third delivered no block in 30 s; pay: the chain id could not be confirmed (three
  `fetch failed`), so nothing was sent. The agent is more patient with reads
  since this run (`docs/bnb-stack.md`, "Patience").

**`runs/20261221-191415`**, the agent alone, steps `pay` and `evidence`
([`agent.json`](runs/20261221-191415/agent.json), code `88ffe37`, mode box,
routing PASS). Its `pay` step:

- deployed `AirlockTestToken` at
  [`0x06f27dcd5f3d6a17026268569bc89cd94836ff87`](https://testnet.bscscan.com/address/0x06f27dcd5f3d6a17026268569bc89cd94836ff87),
  tx [`0x92dd6326f0fee2ab769e6b63a6e6bee3bcb6e5343c721e2808f0424966e5dbd4`](https://testnet.bscscan.com/tx/0x92dd6326f0fee2ab769e6b63a6e6bee3bcb6e5343c721e2808f0424966e5dbd4)
  (block 149822568, status success);
- transferred 1 ALT to `0x000000000000000000000000000000000000dEaD`,
  tx [`0xd02cc426f0299d99bc2fcb2fab4a7dbb3988b4cdb098294693ef3a144bdef1e5`](https://testnet.bscscan.com/tx/0xd02cc426f0299d99bc2fcb2fab4a7dbb3988b4cdb098294693ef3a144bdef1e5)
  (block 149822601, status success).

That run has `agent.json` only, with no `flows.jsonl`, so the flow ids it
lists (8 flow-log lines, all tunnelled by its own record) cannot be
re-checked from committed files, and `scripts/check-rerender.mjs` skips it.
Its `evidence` step was skipped (no routing report in that run). The web page
shows `runs/latest` (`20261221-195149`) with a link for each transaction and
contract address. Both contracts' artifacts are committed with their
addresses (`docs/bnb-stack.md`).

## Web page

`apps/web` is a static page (Vite, React) that shows the run `runs/latest`
points at: the four escape counts, a replay of every attempt with the evidence
that decided it, the tunnel-failure samples, every flow, latency per flow,
the agent's steps, the identities measurement (when the run has
`identities.json`) and the report's limits. It reads the run's files when it is
built and copies them into the build; it has no server and no analytics. The
one live part is a button that builds a Nym tunnel in the visitor's browser
with `@nymproject/mix-fetch` and shows the address `api.ipify.org` sees
through it and directly; the answers stay in that browser.

```sh
pnpm --filter @airlock/web build      # apps/web/dist; _headers carries the CSP for static hosts
pnpm --filter @airlock/web test       # unit tests
pnpm --filter @airlock/web test:e2e   # Chromium, against the build; LIVE=1 adds the live mixnet check
```

`VITE_LIVE_CHECK=off` at build time replaces the live check with a note that
it is unavailable.

`vercel.json` lets a Vercel project rooted at this repository build the page
(`pnpm --filter @airlock/web build`, output `apps/web/dist`) and serve the
same headers as `_headers`; a unit test (`apps/web/src/vercel.test.ts`) keeps
the two identical. The page has not been deployed from it yet.

## Patched Nym SDK

Airlock uses the Nym mixnet through `nym-smolmix` 4.0.0. On nym-sdk 4.0.0 we
hit a stall that is already reported upstream as
[nymtech/nym#7400](https://github.com/nymtech/nym/issues/7400), with a fix in
review in [nymtech/nym#7416](https://github.com/nymtech/nym/pull/7416). A
stream delivers frames strictly in order, and the only skip is at 8 MiB
pending; in one unpatched run a missing sequence number was still missing
about 198 s later while reply messages kept arriving. Until a release
contains the upstream fix, Airlock builds against a patched copy of nym-sdk
4.0.0 in `vendor/nym-sdk` (Apache-2.0; licence text and `NOTICE.airlock`
there): a local stop-gap with the same idea, written independently, that
skips a gap once a later frame has waited 2 s behind it (checked on each
frame and every second). TCP inside the tunnel retransmits what is skipped;
the skip has a cost, since at least 10 of 33 skipped frames did
arrive later. Full diff: [`vendor/nym-sdk.airlock.diff`](vendor/nym-sdk.airlock.diff);
measurements: [`runs/diag-20261221-152824/`](runs/diag-20261221-152824/)
(a small, non-blinded comparison, about 5 tunnels per arm).

## Documentation

- `docs/exit.md`: the exit: listeners, DNS, flow log, control endpoint, configuration.
- `docs/box-networking.md`: how the box is sealed, with the evidence; a dated lab notebook kept as written during the build ("Task N" refers to the plan below).
- `runs/<id>/routing-report.md`: the routing report; `runs/latest` holds the newest run's id.
- `docs/bnb-stack.md`: the BNB Chain tools the agent uses, what was checked, what is not confirmed; the two contracts.
- `docs/escape.md`: the escape suite: each attempt, the four modes, how the verdict is reached, the Nym pages the guards rest on.
- `docs/hosts.md`: the MCP host recipes and how they were checked.
- `docs/limits.md`: what the Nym exit, the entry gateway and the RPC provider still see; what is not verified.
- `docs/superpowers/specs/2026-12-21-airlock-design.md` and `docs/superpowers/plans/2026-12-21-airlock.md`: the design and the build plan, as history (this README and the runs are authoritative).

## How AI tools were used

The code, tests and documentation in this repository were written with AI
coding assistants under the author's direction: the author set the design and
the rules for what counts as evidence
(`docs/superpowers/plans/2026-12-21-airlock.md`), and the assistants wrote
the implementation task by task. The work was reviewed by independent AI
review passes, and their findings were fixed or recorded as rulings in the
plan. Every
measurement in this README, the reports and the page comes from real runs
on the author's machine, committed under `runs/` with the files they were
computed from; nothing is simulated, and failures are published. No AI
attribution is added to commits.

## License

Apache-2.0 (`LICENSE`). `vendor/nym-sdk` is Nym's, Apache-2.0, modified as
listed in its `NOTICE.airlock`.
