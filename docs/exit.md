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
| 53 | DNS (Task 3; nothing listens yet, so queries are refused) | UDP/TCP port 53 from the box, to any address |

All three TCP listeners end in the same path: refuse non-public destinations
(`destination_not_public`), take a lease on the ready tunnel (otherwise
`tunnel_not_ready` / `tunnel_failed` / `tunnel_stopped`), `tcp_connect` through
the tunnel under `AIRLOCK_CONNECT_TIMEOUT_MS`, relay, write one flow-log line.

## Relay lifecycle

- When one side ends its stream, the other side's sending half is closed (a
  half-close), so the far end sees the end too. The tunnel's stream
  (tokio-smoltcp) sends its FIN at once but reports the shutdown complete only
  after TIME_WAIT, so the relay waits at most 250 ms for it.
- The relay ends when both sides have closed, or `AIRLOCK_LINGER_MS` (10 s)
  after the first one did, or after `AIRLOCK_IDLE_TIMEOUT_MS` (300 s) with no
  bytes in either direction (reason `idle_timeout`), or when the tunnel stops
  or fails (reason `tunnel_stopped` / `tunnel_failed`).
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
- It then rebuilds after 5 s, 15 s, 60 s, then every 60 s; a rebuild that
  takes longer than 120 s is abandoned and the next one follows the backoff.
  It returns to `ready` only after a probe through the rebuilt tunnel
  succeeds; until then the state stays `failed`.
- A failed first build is retried the same way.
- A dial that reports the bridge closed fails the tunnel the same way.
- `POST /tunnel/stop` is never followed by an automatic rebuild.
- Probes are not written to the flow log; they are counted in `/state`.
- The first probe runs one interval after `ready`. Observed live: the first
  request after `ready` often times out even when the tunnel then works, so a
  caller that needs a working tunnel should wait for `probes_ok` to rise after
  `ready`.

## Control endpoint

The endpoint is plain HTTP/1.1 on `AIRLOCK_CONTROL`: a Unix socket
(`unix:/run/airlock/control.sock` in `box/compose.yaml`) or a loopback
`host:port`. Any other address is rejected at startup. The box cannot reach it.

| request | response |
| --- | --- |
| `GET /state` | the state object below |
| `GET /flows[?since=<id>]` | flow-log lines with `id > since` from the in-memory ring (`AIRLOCK_FLOW_RING`, default 100000), as NDJSON; a dump, not a stream |
| `POST /tunnel/stop` | stops the tunnel (open relays end, new connections refused `tunnel_stopped`); 200 + state |
| `POST /tunnel/start` | starts a build unless one is ready or running; 202 + state |

`GET /state` fields, in order:

| field | type | meaning |
| --- | --- | --- |
| `state` | `"connecting"` \| `"ready"` \| `"failed"` | a stopped tunnel is `{"state":"failed","error":"stopped",…}`; during an automatic rebuild it stays `"failed"` |
| `setup_ms` | number | build time of the current tunnel when ready (after a rebuild: build plus the first probe); otherwise time spent in the last or current attempt |
| `exit_ip` | null | always null: the tunnel does not expose the exit's public address. The report measures it with an echo service through the tunnel instead |
| `ipr` | string | the pinned IPR (`AIRLOCK_IPR`) or `"auto"` |
| `error` | string \| null | why the tunnel is not ready (`"stopped"`, `"probe_failed"`, a dial or build error); null when ready |
| `probes_ok` | number | successful probes since start |
| `probes_failed` | number | failed probes since start |
| `last_probe_ms` | number \| null | duration of the most recent probe, successful or not; null before the first |

### Reaching it from the host

The socket is in `.airlock/run/` (bind mount; `AIRLOCK_STATE_DIR` moves it).
The box mounts nothing from there. `exit-entry.sh` removes a socket left by an
earlier container before it drops privileges; on Docker Desktop the
unprivileged process cannot replace it, and the bind fails with
`Operation not supported`.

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
on the host `.airlock/log/flows.jsonl`). The schema is in the plan (Task 2).

## Configuration

| variable | default |
| --- | --- |
| `AIRLOCK_LISTEN_ADDR` | `AIRLOCK_INNER_ADDR`, else `10.77.0.2` |
| `AIRLOCK_TRANSPARENT_PORT` / `AIRLOCK_CONNECT_PORT` / `AIRLOCK_SOCKS_PORT` | `15001` / `15002` / `15003` |
| `AIRLOCK_INNER_SUBNET` (never carried) | `10.77.0.0/24` |
| `AIRLOCK_CONTROL` | `127.0.0.1:15080` (compose: `unix:/run/airlock/control.sock`) |
| `AIRLOCK_FLOW_LOG` (`off` for none) | `/var/log/airlock/flows.jsonl` |
| `AIRLOCK_FLOW_RING` | `100000` |
| `AIRLOCK_IPR` (pin the exit; no fallback) | unset: auto-discover |
| `AIRLOCK_CONNECT_TIMEOUT_MS` | `15000` |
| `AIRLOCK_PROBE_INTERVAL_MS` | `30000` |
| `AIRLOCK_LINGER_MS` | `10000` |
| `AIRLOCK_IDLE_TIMEOUT_MS` | `300000` |

These are read by `box/exit-entry.sh`, not by the binary:

| variable | default |
| --- | --- |
| `AIRLOCK_UID` / `AIRLOCK_GID` (who airlock-exit runs as) | `10001` |
| `AIRLOCK_DNS_PORT` (where box DNS is redirected) | `53` |

## Privileges

`exit-entry.sh` runs as root with `NET_ADMIN`, `CHOWN`, `SETUID`, `SETGID` and
`SETPCAP`. It installs the firewall and makes the two state directories
writable. Then it `exec`s `airlock-exit` through `setpriv` as `AIRLOCK_UID`, with
no capabilities in any set and `no_new_privs`. The container also runs with
`no-new-privileges`, a read-only root filesystem and a pids limit.

Port 53 (Task 3) is below 1024. File capabilities (`setcap`) do not work under
`no_new_privs`, so binding it needs one of two things:

- an ambient `CAP_NET_BIND_SERVICE` kept through `setpriv`
  (`--inh-caps=+net_bind_service --ambient-caps=+net_bind_service`, with that
  capability in `cap_add` and the bounding set), or
- the namespaced sysctl `net.ipv4.ip_unprivileged_port_start=53`.

Alternatively, set `AIRLOCK_DNS_PORT` to an unprivileged port: the firewall
redirect then needs no capability at all.
