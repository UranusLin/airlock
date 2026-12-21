# airlock-exit

`airlock-exit` runs in the `exit` container. It is the only process with a real
network connection, and box traffic leaves only through its Nym mixnet tunnel
(`nym-smolmix`). It never dials or resolves a name on the host for the box;
`tests/no_direct_dial.rs` enforces this.

## Listeners (inner address `10.77.0.2` only)

| port | what | reaches it |
| --- | --- | --- |
| 15001 | transparent: the firewall redirects the box's TCP here; the original destination comes from `SO_ORIGINAL_DST` | any TCP from the box not addressed to exit itself |
| 15002 | HTTP CONNECT (IPv4 literal or name; names need the resolver, Task 3) | `10.77.0.2:15002` |
| 15003 | SOCKS5, no auth, CONNECT only, ATYP 1 and 3 | `10.77.0.2:15003` |
| 15053 | DNS (Task 3; until then nothing listens, so queries are refused) | UDP/TCP port 53 from the box, to any address (the firewall redirects it) |

All three TCP listeners end in the same path: refuse non-public destinations
(`destination_not_public`), take a lease on the ready tunnel (otherwise
`tunnel_not_ready` / `tunnel_failed` / `tunnel_stopped`), `tcp_connect` through
the tunnel under `AIRLOCK_CONNECT_TIMEOUT_MS`, relay, write one flow-log line.

### Limits on box connections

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

### Destination policy

Never carried: the inner subnet, `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`,
`127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`,
`192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`,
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
  - `relay_error`: a read or write failed.

  The verdict stays `tunnelled` in all of these.
- The flow-log line is written as soon as the relay ends.

## Tunnel health

The tunnel exposes no health signal, so `airlock-exit` probes it. Every
`AIRLOCK_PROBE_INTERVAL_MS` (30 s; `0` disables), on a fixed schedule, it opens
a connection through the tunnel to `9.9.9.9:443` with a 10 s limit and closes
it at once.

- Two consecutive failures fail the tunnel: open relays are cut and new
  connections are refused with `tunnel_failed`. A tunnel that dies is
  detected within two intervals plus one probe timeout (70 s with the
  defaults).
- It then rebuilds after 5 s, 15 s, 60 s, then every 60 s.
- **Every new tunnel is probed before it is `ready`**: the first build, a
  `POST /tunnel/start`, and every automatic rebuild. A tunnel whose probe fails
  is shut down and discarded, and the next attempt follows the backoff. While
  the first build and its probe run the state is `connecting`; after a failure
  it is `failed` until a probe through a new tunnel succeeds.
- Every build (first, start, rebuild) is limited to 120 s; a build that takes
  longer is abandoned and the next one follows the backoff.
- `setup_ms` is the build time only; `first_probe_ms` is the probe that let
  the tunnel go ready. The report's tunnel setup time is their sum.
- A dial that reports the bridge closed fails the tunnel the same way.
- `POST /tunnel/stop` is never followed by an automatic rebuild.
- Probes are not written to the flow log; they are counted in `/state`
  (the readiness probe included).
- `AIRLOCK_PROBE_INTERVAL_MS=0` disables the periodic probe only; the probe
  before `ready` always runs.

## Control endpoint

The endpoint is plain HTTP/1.1 on `AIRLOCK_CONTROL`: a Unix socket
(`unix:/run/airlock/control.sock` in `box/compose.yaml`) or a loopback
`host:port`. Any other address is rejected at startup. The box cannot reach it.

| request | response |
| --- | --- |
| `GET /state` | the state object below |
| `GET /flows[?since=<seq>]` | flow-log lines with `seq > since`, in write order, from the in-memory ring (`AIRLOCK_FLOW_RING`, default 100000), as NDJSON; a dump, not a stream. The cursor is `seq`, not `id`: lines are written when a flow ends, so a long flow has a low `id` and a high `seq` |
| `POST /tunnel/stop` | stops the tunnel (open relays end, new connections refused `tunnel_stopped`); 200 + state |
| `POST /tunnel/start` | starts a build unless one is ready or running; 202 + state |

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
| `flowlog_errors` | number | flow-log lines that could not be written to the file (write error, failed rotation, writer queue full); the ring still has them |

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
plus `seq`:

- `id` is assigned when a flow starts; `seq` when its line is written (1, 2,
  3… in file order, restarting at 1 when `airlock-exit` restarts). Use `seq`
  as the cursor.
- The file is capped at `AIRLOCK_FLOWLOG_MAX_BYTES` (64 MiB): when the next
  line would pass the cap, the file becomes `flows.jsonl.1` (replacing an
  older one) and a new file starts. At most two files exist.
- Lines are written by a dedicated thread fed by a bounded queue, so a slow
  disk never blocks a connection. A line that cannot be written is counted in
  `flowlog_errors`.

## Configuration

| variable | default |
| --- | --- |
| `AIRLOCK_LISTEN_ADDR` (never `0.0.0.0`) | `AIRLOCK_INNER_ADDR`, else `10.77.0.2` |
| `AIRLOCK_TRANSPARENT_PORT` / `AIRLOCK_CONNECT_PORT` / `AIRLOCK_SOCKS_PORT` | `15001` / `15002` / `15003` |
| `AIRLOCK_INNER_SUBNET` (never carried) | `10.77.0.0/24` |
| `AIRLOCK_CONTROL` | `127.0.0.1:15080` (compose: `unix:/run/airlock/control.sock`) |
| `AIRLOCK_FLOW_LOG` (`off` for none) | `/var/log/airlock/flows.jsonl` |
| `AIRLOCK_FLOW_RING` | `100000` |
| `AIRLOCK_FLOWLOG_MAX_BYTES` | `67108864` (64 MiB) |
| `AIRLOCK_MAX_CONNS` | `256` |
| `AIRLOCK_HANDSHAKE_TIMEOUT_MS` | `10000` |
| `AIRLOCK_IPR` (pin the exit; no fallback) | unset: auto-discover |
| `AIRLOCK_CONNECT_TIMEOUT_MS` | `15000` |
| `AIRLOCK_PROBE_INTERVAL_MS` | `30000` |
| `AIRLOCK_LINGER_MS` | `10000` |
| `AIRLOCK_IDLE_TIMEOUT_MS` | `300000` |

These are read by `box/exit-entry.sh`, not by the binary:

| variable | default |
| --- | --- |
| `AIRLOCK_UID` / `AIRLOCK_GID` (who airlock-exit runs as) | `10001` |
| `AIRLOCK_DNS_PORT` (where box DNS is redirected) | `15053` |

## Privileges

`exit-entry.sh` runs as root with `NET_ADMIN`, `CHOWN`, `SETUID`, `SETGID` and
`SETPCAP`. It installs the firewall and makes the two state directories
writable. Then it `exec`s `airlock-exit` through `setpriv` as `AIRLOCK_UID`, with
no capabilities in any set and `no_new_privs`. The container also runs with
`no-new-privileges`, a read-only root filesystem and a pids limit.

The DNS port is `15053`, above 1024: the firewall redirects the box's port-53
traffic there, so `airlock-exit` binds it with no capability.
