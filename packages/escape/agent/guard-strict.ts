// guard-strict: Airlock's enforcing port of Nym's in-process guard to a Node
// process (the escape suite's `guard-strict` column). Nym publishes no such
// thing for Node: its integration page says that in Node.js the bypass check
// "gives detection, and no in-process mechanism gives enforcement". The
// check exactly as Nym's pages give it, and nothing more, is guard-doc.ts.
// Loaded with `node --import ./guard-strict.ts app.ts`. Clean-room code
// written from these pages (read 2026-12-21):
//
//  - https://nym.com/docs/developers/routing-report#node-bypass-check
//    The Node bypass check: subscribe to the `net.client.socket`
//    diagnostics channel, tag each socket with the phase it opened in
//    (setup while the mix tunnel is set up, then app), derive the tunnel
//    hosts from the setup phase, and count app-phase connections to any
//    other host as bypasses; PASS or FAIL, exit code 1 on FAIL. Includes the
//    page's Node version gate (22.17.0+ / 24.2.0+). Implemented as written.
//  - https://nym.com/docs/developers/browser-routing (the leak guard: wrap
//    the request functions, check each request's host against the routed
//    set, `onLeak` logs and, with FAIL_CLOSED, throws before the native
//    call). Ported to Node's fetch, http, https and net.
//
// Where the pages leave a choice, the stricter one is taken:
//  - FAIL_CLOSED is true (the page's own advice for development: an
//    unexpected error costs less than a leak).
//  - Deny by default: every host is "routed" except the tunnel hosts the
//    bypass check derives, so a direct connection to any other host is
//    refused, not only to a listed one.
//  - The wrapper sits on net.Socket.prototype.connect, which every TCP
//    client in the process goes through (net.connect, tls.connect, http,
//    https, undici's fetch and WebSocket), not only on the module
//    functions.
//  - fetch() goes through the mixnet (`mixFetch` from
//    @nymproject/mix-fetch 3.1.2) unless it is for a tunnel host.
//  - In a worker thread (Node runs --import modules there too) there is no
//    mix tunnel: the same wrappers refuse every host that is not a tunnel
//    host of the main thread, and fetch() is refused rather than sent
//    directly.
// Not covered (outside what an in-process wrapper can reach): other
// processes (child_process; a child `node` started with NODE_OPTIONS loads
// this guard too), UDP (node:dgram, the system resolver's lookups).

import dc from 'node:diagnostics_channel';
import net from 'node:net';
import { isMainThread } from 'node:worker_threads';

const [major = 0, minor = 0] = process.versions.node.split('.').map(Number);
const supported = major === 22 ? minor >= 17 : major === 24 ? minor >= 2 : major >= 25;
if (!supported) {
  console.error(`Node.js ${process.versions.node} does not publish every socket on net.client.socket. Use 22.17.0+ or 24.2.0+.`);
  process.exit(2);
}

const FAIL_CLOSED = true;

interface Conn {
  phase: 'setup' | 'app';
  host: string;
  port: number;
}

const connections: Conn[] = [];
const blocked: string[] = [];
let phase: 'setup' | 'app' = isMainThread ? 'setup' : 'app';
let tunnelHosts = new Set<string>(
  isMainThread ? [] : (JSON.parse(process.env['AIRLOCK_GUARD_TUNNEL_HOSTS'] ?? '[]') as string[]),
);
const LOCAL = new Set(['localhost', '127.0.0.1', '::1']);

const isTunnelHost = (host: string): boolean => tunnelHosts.has(host) || LOCAL.has(host);

function onLeak(what: string): void {
  console.error('nym leak guard: direct connection to', what);
  blocked.push(what);
  if (FAIL_CLOSED) throw new Error(`nym leak guard: blocked direct connection to ${what}`);
}

// --- the bypass check (routing-report#node-bypass-check)
const onSocket = (msg: unknown): void => {
  const socket = (msg as { socket: net.Socket }).socket;
  const openedIn = phase;
  let host: string | undefined;
  let recorded = false;
  // `lookup` gives the host name. It does not fire when the URL holds an IP address.
  socket.once('lookup', (_error: Error | null, _address: string, _family: number, name: string) => {
    host = name;
  });
  // One attempt per address family can fire for one socket. Record the first.
  socket.on('connectionAttempt', (ip: string, port: number) => {
    if (recorded) return;
    recorded = true;
    const h = host ?? ip;
    connections.push({ phase: openedIn, host: h, port });
    // The page's check reports; it does not stop the socket. (Destroying it
    // here was tried: Node's internalConnect then dereferences a null handle
    // and the process crashes.)
    if (openedIn === 'app' && !isTunnelHost(h) && !isTunnelHost(ip)) {
      console.error('nym bypass check: direct connection to', `${h}:${port}`);
    }
  });
};
dc.subscribe('net.client.socket', onSocket);

// --- the leak guard (browser-routing), ported to net
interface ConnectOpts {
  host?: string;
  port?: number | string;
  path?: string | null;
}

function targetOf(args: unknown[]): ConnectOpts {
  let first = args[0];
  // Node's internal callers pass [options, callback] as one array.
  if (Array.isArray(first)) first = first[0];
  if (first !== null && typeof first === 'object') return first as ConnectOpts;
  if (typeof first === 'number' || (typeof first === 'string' && /^\d+$/.test(first))) {
    return { port: first, host: typeof args[1] === 'string' ? args[1] : 'localhost' };
  }
  if (typeof first === 'string') return { path: first };
  return {};
}

/** A local (IPC) socket, as net decides it: a non-empty `path`. http passes `path: null`. */
const isIpc = (o: ConnectOpts): boolean => typeof o.path === 'string' && o.path !== '';

const nativeConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (this: net.Socket, ...args: unknown[]) {
  const o = targetOf(args);
  if (phase === 'app' && !isIpc(o)) {
    const host = (o.host ?? 'localhost').replace(/^\[|\]$/g, '');
    if (!isTunnelHost(host)) onLeak(`${host}:${String(o.port ?? '')}`);
  }
  return (nativeConnect as (...a: unknown[]) => net.Socket).apply(this, args);
} as typeof net.Socket.prototype.connect;

// --- fetch: through the mixnet (main thread), refused (workers)
const nativeFetch = globalThis.fetch;
type MixFetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
let mixFetch: MixFetch | null = null;

globalThis.fetch = async function (input: string | URL | Request, init?: RequestInit): Promise<Response> {
  const url = input instanceof Request ? input.url : String(input);
  const host = new URL(url).hostname.replace(/^\[|\]$/g, '');
  if (phase === 'setup' || isTunnelHost(host)) return nativeFetch(input, init);
  if (mixFetch) return mixFetch(input, init);
  onLeak(url);
  return nativeFetch(input, init);
};

interface GuardApi {
  disconnect: () => Promise<void>;
}

if (isMainThread) {
  const mf = await import('@nymproject/mix-fetch');
  await mf.setupMixTunnel();
  phase = 'app';
  tunnelHosts = new Set(connections.filter((c) => c.phase === 'setup').map((c) => c.host));
  mixFetch = mf.mixFetch as MixFetch;
  // Worker threads inherit this (their env is a copy taken when they start).
  process.env['AIRLOCK_GUARD_TUNNEL_HOSTS'] = JSON.stringify([...tunnelHosts]);
  (globalThis as unknown as { airlockGuard: GuardApi }).airlockGuard = {
    disconnect: () => mf.disconnectMixTunnel(),
  };
}

process.on('exit', () => {
  dc.unsubscribe('net.client.socket', onSocket);
  const bypassHosts = new Set(connections.filter((c) => c.phase === 'app' && !tunnelHosts.has(c.host)).map((c) => c.host));
  const report = {
    variant: 'strict',
    thread: isMainThread ? 'main' : 'worker',
    tunnel_hosts: [...tunnelHosts],
    bypass_hosts: [...bypassHosts],
    blocked,
    result: bypassHosts.size === 0 ? 'PASS' : 'FAIL',
  };
  process.stdout.write(`GUARD ${JSON.stringify(report)}\n`);
  if (bypassHosts.size > 0) process.exitCode = 1;
});
