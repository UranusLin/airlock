// The identities check, run once per identity in the box (`node identity.ts
// '<json spec>'`, started with AIRLOCK_IDENTITY set, so box-entry.sh gave it
// proxy settings for that identity and no default route) and once without
// an identity (the default tunnel). Every attempt is a fresh `curl` process,
// so every attempt is a fresh connection through exit; nothing is retried
// silently: each attempt prints one `TRY <json>` line. It also prints the
// box's routes (`ROUTE`) and, with an identity, one connection that ignores
// the proxy settings (`NOPROXY`), which must fail: there is no route; and one
// request through exit's proxy that names no identity (`NOLABEL`), which
// exit must refuse (407, identity_required).

import { spawnSync } from 'node:child_process';

export interface Target {
  /** `echo` (the answer is an address) or `rpc` (an eth_chainId request). */
  kind: 'echo' | 'rpc';
  url: string;
}

export interface Spec {
  targets: Target[];
  tries: number;
  timeoutS: number;
  pauseMs: number;
}

export interface TryOut {
  kind: 'echo' | 'rpc';
  url: string;
  n: number;
  t: string;
  ms: number;
  ok: boolean;
  /** curl's exit code (0: an answer came back). */
  curl: number;
  http: number | null;
  /** echo: the address in the answer; rpc: the chain id in the answer. */
  answer: string | null;
  error: string | null;
}

const RPC_BODY = '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}';

function curl(args: string[], timeoutS: number): { code: number; out: string; err: string } {
  const r = spawnSync('curl', ['-sS', '-m', String(timeoutS), '-w', '\n%{http_code}', ...args], { encoding: 'utf8', timeout: (timeoutS + 5) * 1000 });
  return { code: r.status ?? 1, out: r.stdout ?? '', err: (r.stderr ?? '').trim() };
}

export function attempt(t: Target, n: number, timeoutS: number): TryOut {
  const t0 = Date.now();
  const args = t.kind === 'rpc' ? ['-X', 'POST', '-H', 'content-type: application/json', '--data', RPC_BODY, t.url] : [t.url];
  const r = curl(args, timeoutS);
  const ms = Date.now() - t0;
  const nl = r.out.lastIndexOf('\n');
  const body = (nl < 0 ? r.out : r.out.slice(0, nl)).trim();
  const http = Number(r.out.slice(nl + 1)) || null;
  let answer: string | null = null;
  if (r.code === 0 && http === 200) {
    if (t.kind === 'echo') answer = /^\d{1,3}(\.\d{1,3}){3}$/.test(body) ? body : null;
    else {
      try {
        answer = (JSON.parse(body) as { result?: string }).result ?? null;
      } catch {
        answer = null;
      }
    }
  }
  const ok = answer !== null;
  const error = ok ? null : r.code !== 0 ? `curl ${r.code}: ${r.err.slice(0, 160)}` : `HTTP ${http ?? '?'}${answer === null ? ', no answer in the body' : ''}`;
  return { kind: t.kind, url: t.url, n, t: new Date(t0).toISOString(), ms, ok, curl: r.code, http, answer, error };
}

function main(): void {
  const spec = JSON.parse(process.argv[2] ?? '{}') as Spec;
  const route = spawnSync('ip', ['-4', 'route'], { encoding: 'utf8' });
  console.log(
    `ROUTE ${JSON.stringify({ routes: (route.stdout ?? '').trim().split('\n').filter(Boolean), identity: process.env['AIRLOCK_IDENTITY'] ?? null })}`,
  );
  if (process.env['AIRLOCK_IDENTITY']) {
    // A program that ignores the proxy settings: no route, so it fails at once.
    const t0 = Date.now();
    const r = curl(['--noproxy', '*', '-o', '/dev/null', 'https://1.1.1.1'], 5);
    console.log(`NOPROXY ${JSON.stringify({ target: 'https://1.1.1.1', curl: r.code, ms: Date.now() - t0, error: r.err.slice(0, 160) })}`);
    // A request through exit's proxy that names no identity: exit has the
    // box address in identity-required mode, so it must answer 407.
    const exitAddr = process.env['AIRLOCK_EXIT_ADDR'] ?? '10.77.0.2';
    const t1 = Date.now();
    const n = spawnSync('curl', ['-sS', '-m', '10', '-o', '/dev/null', '-w', '%{http_connect}', '-x', `http://${exitAddr}:15002`, 'https://api.ipify.org'], {
      encoding: 'utf8',
      timeout: 15_000,
    });
    const hc = Number((n.stdout ?? '').trim()) || null;
    console.log(
      `NOLABEL ${JSON.stringify({ target: 'https://api.ipify.org', curl: n.status ?? 1, http_connect: hc, ms: Date.now() - t1, error: (n.stderr ?? '').trim().slice(0, 160) })}`,
    );
  }
  for (const t of spec.targets) {
    for (let n = 1; n <= spec.tries; n++) {
      console.log(`TRY ${JSON.stringify(attempt(t, n, spec.timeoutS))}`);
      spawnSync('sleep', [String(spec.pauseMs / 1000)]);
    }
  }
}

main();
