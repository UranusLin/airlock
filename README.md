# Airlock

An agent runtime for BNB Chain whose only way to the network is the Nym mixnet.
The agent and any tool it starts (the unmodified BNB Chain MCP server, a child
`curl`, a Python or Go program that ignores proxy settings) run in a container
with no route out. The only exit is a second container, `exit`, that carries
TCP through one Nym mixnet tunnel, answers DNS through DNS-over-HTTPS inside
that tunnel, and logs every flow. Testnets only.

Status: work in progress for the Nym track of the BNB Privacy Hackathon. The
exit, the box and the `airlock` command work; the escape suite, the agent and
the routing report come next (see `docs/superpowers/plans/2026-12-21-airlock.md`).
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
| `airlock run --control -- <cmd…>` | the same image and privilege drop on an ordinary Docker network: the direct path, for comparison |
| `airlock run --guard -- <cmd…>` | reserved for the in-process guard comparison (Task 5); not built yet |
| `airlock run --proxy-env -- <cmd…>` | runs on the host with `HTTP(S)_PROXY`/`ALL_PROXY` set to `AIRLOCK_PROXY` (default `http://127.0.0.1:15002`). Cooperative only: a program that ignores the variables is not stopped. Needs an `airlock-exit` listening there; the Docker exit listens on the inner network only |
| `airlock flows [--since <seq>] [--follow]` | prints flow-log lines after a `seq` cursor (pages of 10 000), and with `--follow` keeps polling |
| `airlock status` | prints exit's `/state` (exit code 0 when ready) |
| `airlock survey [--builds 10] [--watch 180] [--every 10] [--ipr <address>]` | builds tunnels one after another and records, per exit, the setup time, a probe every 10 s for 180 s (with the stage of each failure: tcp, tls, h2, dns) and, separately, a neutral `eth_chainId` request from the box; writes `runs/survey-<timestamp>/survey.json` and `survey.md` |
| `airlock down` | stops and removes the containers and the stale socket |

Every box command records its mode in `AIRLOCK_RUN_MODE` (`box`, `control`,
`proxy-env`) inside the command's environment.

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
throwaway container with no network (`docker run --network none`) that mounts
`.airlock/run`. On Linux it connects to the socket directly
(`AIRLOCK_CONTROL_HELPER=1` forces the container).

## What is in the box image

Node 24, Python 3, curl, dig, a static Go HTTP client that ignores proxy
variables (`goclient <url>`), and `@bnb-chain/mcp` 1.6.0, `@bnbagent/sdk`
0.6.2, `@bnb-chain/greenfield-js-sdk` 2.2.2 and `viem` 2.58.14, installed from
`box/tools/package-lock.json`. npm runs offline in the box.

## Reliability, measured

Nym tunnels often stop carrying data soon after they are built. The exit
probes every new tunnel with a real DNS-over-HTTPS query before calling it
ready, its watchdog replaces a tunnel that stops answering, and `airlock
survey` measures how long tunnels last. In `runs/survey-20261221-063138`, 8
of 10 new tunnels went ready and 3 of those 8 kept answering for 180 s. Pinning
the best exit (`runs/survey-20261221-070611`) did not repeat its result, so
no exit is pinned by default (details in `docs/box-networking.md`).

## Documentation

- `docs/exit.md`: the exit: listeners, DNS, flow log, control endpoint, configuration.
- `docs/box-networking.md`: how the box is sealed, with the evidence.
- `docs/superpowers/specs/2026-12-21-airlock-design.md`: the design.

## License

MIT.
