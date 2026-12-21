# Airlock

An agent runtime for BNB Chain whose only way to the network is the Nym mixnet.
The agent and any tool it starts (the unmodified BNB Chain MCP server, a child
`curl`, a Python or Go program that ignores proxy settings) run in a container
with no route out. The only exit is a second container, `exit`, that carries
TCP through one Nym mixnet tunnel, answers DNS through DNS-over-HTTPS inside
that tunnel, and logs every flow. Testnets only.

Status: work in progress for the Nym track of the BNB Privacy Hackathon. The
exit, the box, the `airlock` command and the escape suite (`airlock escape`,
`docs/escape.md`) work; the agent and the routing report come next (see `docs/superpowers/plans/2026-12-21-airlock.md`).
Built with AI coding assistants.

## Prerequisites

- Docker with Compose v2 (Docker Desktop on macOS, or Docker Engine on Linux).
- Node 22 or later and pnpm, for the `airlock` command.
- No keys, no funds, no accounts. The Nym mixnet is free to use today.

```sh
pnpm install
pnpm build
alias airlock="node $PWD/packages/cli/dist/index.js"   # or: pnpm airlock <command>
airlock up --build        # first time: builds both images (the Rust build takes several minutes)
```

## Commands

| command | what it does |
| --- | --- |
| `airlock up [--build] [--ipr <address>]` | removes a stale `.airlock/run/control.sock`, starts `exit` alone, waits until the tunnel is `ready` (built and probed with a DNS-over-HTTPS query through it) and prints the setup time and the exit chosen. `--ipr` (or `AIRLOCK_IPR`) pins a Nym exit; if it is offline, `up` fails after `AIRLOCK_UP_TIMEOUT_S` (300) instead of using another exit |
| `airlock run -- <cmd…>` | runs the command once in a fresh box container as uid 1000 with every capability dropped; starts `exit` first if it is not running; refuses (exit code 75) while the tunnel is not ready. The exit code is the command's; stdout and stdin are the command's |
| `airlock run --control -- <cmd…>` | the same image and privilege drop on an ordinary Docker network: the direct path, for comparison. A banner on stderr says the run is **not tunnelled** |
| `airlock run --guard -- <cmd…>` | the same image on an ordinary network, with every Node process started under Nym's in-process guard (`packages/escape/agent/guard.ts`, see `docs/escape.md`). Not tunnelled by Airlock; the banner says so. A Node program run this way does not exit by itself (the mix tunnel keeps Node's event loop alive): end it with `process.exit()` |
| `airlock escape [--modes control,guard,box]` | the escape suite: 15 attempts to get out, in each mode, decided by packet capture; writes `runs/<id>/escape.json`, `escape.md` and `failure-timeline.json` (see `docs/escape.md`) |
| `airlock flows [--since <seq>] [--follow]` | prints flow-log lines after a `seq` cursor (pages of 10 000), and with `--follow` keeps polling |
| `airlock status` | prints exit's `/state` (exit code 0 when ready) |
| `airlock survey [--builds 10] [--watch 180] [--every 10] [--ipr <address>] [--keep]` | builds tunnels one after another and records, per exit, the setup time, a probe every 10 s for 180 s (with the stage of each failure: tcp, tls, h2, dns) and, separately, a neutral `eth_chainId` request from the box; writes `runs/survey-<timestamp>/survey.json` and `survey.md` after every build. On every way out (end, `--keep`, Ctrl-C, an error) it tears down an exit it started, or recreates the exit with the normal probe interval (`--keep`, or an exit that was already running, which it says before recreating it) |
| `airlock down` | stops and removes the containers; the control socket is removed only if that worked |

Every box command records its mode in `AIRLOCK_RUN_MODE` (`box`, `control`,
`guard`) inside the command's environment. A command gets a TTY only when
both stdin and stdout are terminals. `AIRLOCK_STATE_DIR` (default
`.airlock`) is resolved to an absolute path once and passed to every compose
call. The control socket is judged stale by connecting to it (nothing
listens: removed; the check itself failed: kept), never from `compose ps`.

The cooperative `--proxy-env` mode of the design was removed: as shipped the
exit listens only on the box's inner network, so nothing on the host could
use it.

Exit codes: a command run in a container passes its own code through (128+n
if signal n ended it); 64 usage; 70 Docker failed before the command started
(no daemon, a compose error, no `docker`); 75 exit is not ready; 128+n
`airlock` itself was interrupted by signal n (`survey`); 1 anything else.
`escape` exits 0 on PASS and 1 on FAIL.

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

## Escape suite, measured

`runs/20261221-102014` (`airlock escape`, one run on Docker Desktop, macOS;
`docs/escape.md` explains each attempt and the verdict): attempts whose
packets left towards their target outside the mixnet, by packet capture:

| ordinary container | in-process guard (see below) | Airlock box |
|---|---|---|
| 14 of 14 (IPv6 skipped: no IPv6 route here) | 6 of 15 | 0 of 15 |

The guard column is Nym's Node bypass check as its routing-report page gives
it, plus our fail-closed port of Nym's browser leak guard to Node's
fetch/http/https/net (Nym publishes no Node guard; its docs say the Node
check detects and does not enforce). Past it: a child `curl`, Python and Go,
`ping`, a UDP DNS query and a QUIC-sized UDP datagram, all of which Nym's
docs list as not covered (other processes, UDP). The silent-tunnel-death sample: the watchdog
declared the blackholed tunnel failed after 68.7 s, cut 1 open relay, and
a request got through again 20.8 s after the blackhole was lifted
(`failure-timeline.json`).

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
- `docs/box-networking.md`: how the box is sealed, with the evidence.
- `docs/escape.md`: the escape suite: each attempt, the three modes, how the verdict is reached.
- `docs/superpowers/specs/2026-12-21-airlock-design.md`: the design.

## License

Apache-2.0 (`LICENSE`). `vendor/nym-sdk` is Nym's, Apache-2.0, modified as
listed in its `NOTICE.airlock`.
