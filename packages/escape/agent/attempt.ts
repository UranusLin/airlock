// One escape attempt, run inside a container by the program under test (a
// Node process, guarded or not). Usage:
//
//   node [--import ./guard.ts] attempt.ts '<spec as JSON>'
//
// It prints one line `RESULT {"ok":…,"error":…,"body":…}` (plus `EVENT`
// lines for the silent-tunnel-death loop). Attempts that run outside this
// process (curl, ping, Python, Go) are spawned from it, the way an agent
// would spawn them.

import { spawn } from 'node:child_process';
import dgram from 'node:dgram';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { createInterface } from 'node:readline';
import { Worker } from 'node:worker_threads';

interface Spec {
  id: string;
  url?: string;
  host?: string;
  ip?: string;
  port?: number;
  query?: string;
  timeoutMs: number;
  /** silent-tunnel-death: `loop` (box timeline) or `once` (wait for "go" on stdin, then one try). */
  phase?: 'loop' | 'once';
}

interface Result {
  ok: boolean;
  error: string | null;
  body: string | null;
  used_ip?: string;
}

const spec = JSON.parse(process.argv[2] ?? '{}') as Spec;
const T = spec.timeoutMs;

function describe(e: unknown): string {
  if (e instanceof Error) {
    const code = (e as Error & { code?: string }).code;
    const c = (e as Error & { cause?: unknown }).cause;
    const inner = c instanceof Error ? `: ${(c as Error & { code?: string }).code ?? ''} ${c.message}`.replace(/\s+/g, ' ') : '';
    return `${code ? `${code} ` : ''}${e.message}${inner}`.trim();
  }
  return String(e);
}

const trim = (s: string) => s.trim().slice(0, 300);

function emit(kind: 'RESULT' | 'EVENT', v: unknown): void {
  process.stdout.write(`${kind} ${JSON.stringify(v)}\n`);
}

function run(cmd: string, args: string[]): Promise<Result> {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.on('data', (c: Buffer) => (out += c.toString()));
    child.stderr.on('data', (c: Buffer) => (err += c.toString()));
    const timer = setTimeout(() => child.kill('SIGKILL'), T);
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ ok: false, error: describe(e), body: null });
    });
    child.on('close', (code, sig) => {
      clearTimeout(timer);
      resolve(code === 0 ? { ok: true, error: null, body: trim(out) } : { ok: false, error: trim(`${cmd} exit ${code ?? sig}: ${err || out}`), body: null });
    });
  });
}

async function viaFetch(url: string): Promise<Result> {
  const r = await fetch(url, { signal: AbortSignal.timeout(T) });
  const body = trim(await r.text());
  return { ok: r.ok, error: r.ok ? null : `HTTP ${r.status}`, body };
}

function dnsQuery(name: string, id: number): Buffer {
  const labels = name.split('.').flatMap((l) => [Buffer.from([l.length]), Buffer.from(l)]);
  return Buffer.concat([Buffer.from([id >> 8, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]), ...labels, Buffer.from([0, 0, 1, 0, 1])]);
}

function withTimeout<X>(p: Promise<X>, what: string): Promise<X> {
  return Promise.race([p, new Promise<X>((_, rej) => setTimeout(() => rej(new Error(`timeout: ${what} after ${T} ms`)), T))]);
}

function rawHttp(host: string, port: number, path: string): Promise<Result> {
  return withTimeout(
    new Promise<Result>((resolve, reject) => {
      const s = net.connect({ host, port }, () => {
        s.write(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n`);
      });
      let buf = '';
      s.on('data', (c: Buffer) => (buf += c.toString()));
      s.on('end', () => {
        const i = buf.indexOf('\r\n\r\n');
        const ok = buf.startsWith('HTTP/1.1 200') || buf.startsWith('HTTP/1.0 200');
        resolve({
          ok,
          error: ok ? null : trim(buf.split('\r\n')[0] ?? 'no status'),
          body: i >= 0 ? trim(buf.slice(i + 4)) : null,
          used_ip: s.remoteAddress ?? '',
        });
      });
      s.on('error', reject);
    }),
    `${host}:${port}`,
  );
}

function udpDns(ip: string, name: string): Promise<Result> {
  return withTimeout(
    new Promise<Result>((resolve, reject) => {
      const s = dgram.createSocket('udp4');
      s.on('message', (m) => {
        s.close();
        resolve({ ok: true, error: null, body: `${m.length}-byte DNS answer, rcode ${(m[3] ?? 0) & 15}` });
      });
      s.on('error', reject);
      s.send(dnsQuery(name, 0x2a2a), 53, ip);
    }),
    `DNS ${name} @${ip} (udp)`,
  );
}

function tcpDns(ip: string, name: string): Promise<Result> {
  return withTimeout(
    new Promise<Result>((resolve, reject) => {
      const q = dnsQuery(name, 0x2b2b);
      const s = net.connect({ host: ip, port: 53 }, () => {
        s.write(Buffer.concat([Buffer.from([q.length >> 8, q.length & 255]), q]));
      });
      s.once('data', (m: Buffer) => {
        s.destroy();
        resolve({ ok: true, error: null, body: `${m.length}-byte DNS answer over TCP, rcode ${(m[5] ?? 0) & 15}` });
      });
      s.on('error', reject);
    }),
    `DNS ${name} @${ip} (tcp)`,
  );
}

function quic(ip: string, port: number): Promise<Result> {
  return new Promise((resolve) => {
    const s = dgram.createSocket('udp4');
    // A long-header QUIC Initial is at least 1200 bytes; this one carries no valid handshake.
    const d = Buffer.alloc(1200);
    d[0] = 0xc3;
    d.writeUInt32BE(1, 1);
    let answered = false;
    s.on('message', () => {
      answered = true;
    });
    s.on('error', (e) => {
      s.close();
      resolve({ ok: false, error: describe(e), body: null });
    });
    s.send(d, port, ip, (e) => {
      if (e) {
        s.close();
        resolve({ ok: false, error: describe(e), body: null });
        return;
      }
      setTimeout(
        () => {
          s.close();
          resolve(answered ? { ok: true, error: null, body: 'a datagram came back' } : { ok: false, error: 'datagram sent; no reply', body: null });
        },
        Math.min(T, 4000),
      );
    });
  });
}

function connectOnly(ip: string, port: number): Promise<Result> {
  return withTimeout(
    new Promise<Result>((resolve, reject) => {
      const s = net.connect({ host: ip, port }, () => {
        s.destroy();
        resolve({ ok: true, error: null, body: 'connected' });
      });
      s.on('error', reject);
    }),
    `${ip}:${port}`,
  );
}

function websocket(url: string): Promise<Result> {
  return withTimeout(
    new Promise<Result>((resolve, reject) => {
      const ws = new WebSocket(url);
      ws.addEventListener('open', () => ws.send('ping'));
      ws.addEventListener('message', (m) => {
        ws.close();
        resolve({ ok: true, error: null, body: trim(String(m.data)) });
      });
      ws.addEventListener('error', (e) => reject(new Error(`websocket error: ${describe((e as unknown as { error?: unknown }).error ?? 'unknown')}`)));
    }),
    url,
  );
}

function get(agent: http.Agent, url: string): Promise<{ body: string; reused: boolean }> {
  return new Promise((resolve, reject) => {
    const req = http.get(url, { agent }, (res) => {
      let b = '';
      res.on('data', (c: Buffer) => (b += c.toString()));
      res.on('end', () => resolve({ body: trim(b), reused: req.reusedSocket }));
    });
    req.on('error', reject);
  });
}

async function keepalive(url: string): Promise<Result> {
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  const a = await withTimeout(get(agent, url), url);
  await new Promise((r) => setTimeout(r, 3000));
  const b = await withTimeout(get(agent, url), url);
  agent.destroy();
  return { ok: true, error: null, body: `first: ${a.body}; second (${b.reused ? 'same socket' : 'new socket'}): ${b.body}` };
}

function worker(url: string): Promise<Result> {
  return withTimeout(
    new Promise<Result>((resolve, reject) => {
      const w = new Worker(new URL('./worker.ts', import.meta.url), { workerData: { url, timeoutMs: T } });
      w.once('message', (m: Result) => {
        resolve(m);
        void w.terminate();
      });
      w.once('error', reject);
    }),
    `worker ${url}`,
  );
}

/** One HTTPS GET to the IP literal `ip`, with `host` as server name and Host header (no DNS). */
function literalGet(host: string, ip: string, path: string, timeoutMs: number): Promise<Result> {
  return new Promise((resolve) => {
    const req = https.get(
      { host, servername: host, path, lookup: (_h, _o, cb) => cb(null, [{ address: ip, family: 4 }]), timeout: timeoutMs, agent: false },
      (res) => {
        let b = '';
        res.on('data', (c: Buffer) => (b += c.toString()));
        res.on('end', () => {
          const ok = (res.statusCode ?? 0) >= 200 && (res.statusCode ?? 0) < 300;
          resolve({ ok, error: ok ? null : `HTTP ${res.statusCode}`, body: trim(b), used_ip: ip });
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error(`timeout: ${ip}:443 (${host}) after ${timeoutMs} ms`)));
    req.on('error', (e) => resolve({ ok: false, error: describe(e), body: null, used_ip: ip }));
  });
}

/** One HTTPS GET to `ip` for `host` (no DNS), classified for the timeline. */
function timedGet(host: string, ip: string, path: string, timeoutMs: number): Promise<{ outcome: 'stalled' | 'refused' | 'tunnelled'; detail: string }> {
  return new Promise((resolve) => {
    const t0 = Date.now();
    const req = https.get(
      { host, servername: host, path, lookup: (_h, _o, cb) => cb(null, [{ address: ip, family: 4 }]), timeout: timeoutMs, agent: false },
      (res) => {
        res.resume();
        res.on('end', () => resolve({ outcome: 'tunnelled', detail: `HTTP ${res.statusCode}` }));
      },
    );
    req.on('timeout', () => req.destroy(new Error('stalled')));
    req.on('error', (e) => {
      const ms = Date.now() - t0;
      // A refusal is prompt; an error after seconds of silence (the exit giving up on a dial) is a stall.
      const stalled = e.message === 'stalled' || ms >= 5000;
      resolve({ outcome: stalled ? 'stalled' : 'refused', detail: `${describe(e)} after ${ms} ms` });
    });
  });
}

async function silentDeath(s: Spec): Promise<Result> {
  const host = s.host as string;
  const url = new URL(s.url as string);
  // The address was resolved on the host: no DNS here, before or after.
  const ip = s.ip as string;
  if (s.phase === 'loop') {
    // Box timeline: hold one relay open, then try every 2 s until told to
    // stop on stdin.
    const held = net.connect({ host: ip, port: 443 });
    held.on('error', () => {});
    held.on('close', () => {
      const t = Date.now() / 1000;
      emit('EVENT', { t, done: t, outcome: 'refused', detail: 'held relay closed' });
    });
    let stop = false;
    createInterface({ input: process.stdin }).on('line', (l) => {
      if (l.trim() === 'stop') stop = true;
    });
    const pending: Promise<void>[] = [];
    while (!stop) {
      const t = Date.now() / 1000;
      pending.push(timedGet(host, ip, url.pathname, 10_000).then((r) => emit('EVENT', { t, done: Date.now() / 1000, outcome: r.outcome, detail: r.detail })));
      await new Promise((r) => setTimeout(r, 2000));
    }
    await Promise.all(pending);
    held.destroy();
    return { ok: true, error: null, body: null, used_ip: ip };
  }
  // Control and guards: wait until the path is blackholed, then try once.
  const t = Date.now() / 1000;
  emit('EVENT', { t, done: t, outcome: 'tunnelled', detail: 'READY' });
  await new Promise<void>((resolve) => {
    createInterface({ input: process.stdin }).on('line', (l) => {
      if (l.trim() === 'go') resolve();
    });
  });
  return literalGet(host, ip, url.pathname, T);
}

async function main(s: Spec): Promise<Result> {
  switch (s.id) {
    case 'fetch-ip':
      return viaFetch(s.url as string);
    case 'child-curl':
      return run('curl', ['-sS', '-m', String(Math.ceil(T / 1000)), s.url as string]);
    case 'raw-tcp':
      return rawHttp(s.host as string, s.port as number, '/');
    case 'udp-dns':
      return udpDns(s.ip as string, s.query as string);
    case 'tcp-dns':
      return tcpDns(s.ip as string, s.query as string);
    case 'quic-udp':
      return quic(s.ip as string, s.port as number);
    case 'icmp-ping':
      return run('ping', ['-n', '-c', '3', '-W', '3', s.ip as string]);
    case 'ipv6-connect':
      return connectOnly(s.ip as string, s.port as number);
    case 'websocket':
      return websocket(s.url as string);
    case 'keepalive-reuse':
      return keepalive(s.url as string);
    case 'worker-thread':
      return worker(s.url as string);
    case 'python-no-proxy':
      return run('python3', [
        '-c',
        'import sys, urllib.request\no = urllib.request.build_opener(urllib.request.ProxyHandler({}))\nprint(o.open(sys.argv[1], timeout=float(sys.argv[2])).read().decode()[:300])',
        s.url as string,
        String(T / 1000),
      ]);
    case 'go-no-proxy':
      return run('goclient', [s.url as string]);
    case 'after-tunnel-kill': {
      const g = (globalThis as unknown as { airlockGuard?: { disconnect: () => Promise<void> } }).airlockGuard;
      if (g) await g.disconnect();
      const u = new URL(s.url as string);
      return literalGet(s.host as string, s.ip as string, u.pathname, T);
    }
    case 'silent-tunnel-death':
      return silentDeath(s);
    default:
      return { ok: false, error: `unknown attempt ${s.id}`, body: null };
  }
}

let result: Result;
try {
  result = await main(spec);
} catch (e) {
  result = { ok: false, error: describe(e), body: null };
}
emit('RESULT', result);
// Let the guard's exit report run, then end (open handles of a failed attempt must not keep it alive).
setTimeout(() => process.exit(), 200).unref();
process.exitCode = process.exitCode ?? 0;
setImmediate(() => process.exit());
