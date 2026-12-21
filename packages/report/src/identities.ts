// `airlock measure` (and `airlock measure --identities`): circuit isolation,
// measured. For each of two identities, exit is asked for the identity's own
// tunnel (`POST /identity/<label>`) and the CLI waits for it, recording the
// setup time and every build attempt exit counted; then one box run per
// identity (AIRLOCK_IDENTITY set: proxy settings for it, no default route)
// asks an echo service and one BSC testnet RPC host, several times each,
// every attempt a fresh connection; and one box run without an identity asks
// the echo service through the default tunnel. Writes runs/<id>/identities.json
// and identities.md. The echo's answers are mixnet exit addresses; whether
// two identities were seen at different addresses is measured, not assumed.

import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import { inBox, knownNym, scrubber, withOuterCapture } from '@airlock/agent';
import type { OuterSummary, StageDeps } from '@airlock/agent';
import { gitState, REAL_IO, sanitize } from '@airlock/escape';
import type { FlowLine } from '@airlock/escape';

import { hostEcho } from './measure.js';

export const IDENTITY_LABELS = ['measure-a', 'measure-b'] as const;
export const ID_TRIES = 3;
export const ID_TIMEOUT_S = 40;
export const ID_PAUSE_MS = 1000;
export const ID_READY_MS = 300_000;
export const ID_ECHO = 'https://api.ipify.org';
export const ID_RPC = 'https://bsc-testnet-rpc.publicnode.com';

const PK = '/opt/airlock/pk';
/** The address box/identity.ts tries without the proxy (`https://1.1.1.1`). */
export const NOPROXY_IP = '1.1.1.1';

export interface IdTry {
  kind: 'echo' | 'rpc';
  url: string;
  n: number;
  t: string;
  ms: number;
  ok: boolean;
  curl: number;
  http: number | null;
  answer: string | null;
  error: string | null;
}

export interface IdTunnel {
  /** `default` or the identity's label. */
  label: string;
  identity: string | null;
  /** The identity's tunnel went ready within the wait (the default: was ready). */
  ready: boolean;
  /** Why it did not (the wait's error), else null. */
  wait_error: string | null;
  setup_ms: number | null;
  first_probe_ms: number | null;
  total_ms: number | null;
  /** Build attempts exit counted for this tunnel when it went ready, and those that failed. */
  builds: number | null;
  build_failures: number | null;
  /** The Nym exit (IPR address) as exit's /state names it, and its gateway. */
  ipr_connected: string | null;
  gateway: string | null;
  /** /state for this tunnel after every box run: did it stay up, did it rebuild. */
  at_end: { state: string; builds: number; build_failures: number; error: string | null; ipr_connected: string | null } | null;
}

export interface IdRun {
  label: string;
  identity: string | null;
  exit_code: number | null;
  routes: string[];
  /** With an identity: a connection that ignores the proxy settings (must fail: no route). */
  noproxy: { target: string; curl: number; ms: number; error: string } | null;
  /** With an identity: a request through exit's CONNECT proxy that names no identity (must be refused: identity_required, 407). Absent in format 1. */
  nolabel?: { target: string; curl: number; http_connect: number | null; ms: number; error: string } | null;
  tries: IdTry[];
  /**
   * Flow-log lines written while the box ran, judged by the `identity` field
   * exit itself wrote (exit's own record of which tunnel it used).
   * `identity_required` refusals were carried by no tunnel and are counted
   * apart (format 2); `refused_lines` lists every refusal with its reason.
   */
  flows: {
    lines: number;
    tunnelled: number;
    refused: number;
    on_own_tunnel: number;
    elsewhere: number;
    identity_required?: number;
    refused_lines?: Array<{ seq: number; via: string; reason: string | null; host: string | null; ip: string | null; port: number }>;
    flow_seqs: number[];
  };
  /**
   * Exit's outer interface for the whole box run. Format 2: the destination
   * list with classes and the capture status (the shape of a run's
   * outer-destinations.json), so the verdict can be re-derived
   * ({@link outerVerdict}). Format 1 kept the verdict only.
   */
  outer: Partial<OuterSummary> & { result: OuterSummary['result']; other: string[] };
}

/** PASS only if the capture read back and no destination is `other`. */
export function outerVerdict(o: Partial<OuterSummary>): OuterSummary['result'] {
  if (!o.destinations || !o.capture || !o.capture.ok) return 'FAIL';
  return o.destinations.some((d) => d.class === 'other') ? 'FAIL' : 'PASS';
}

export interface IdentitiesFile {
  /** 2 from the review of Tasks 8 and 9: outer destinations per box run, the unlabelled request, refusals with reasons. */
  format: 'airlock-identities/1' | 'airlock-identities/2';
  run_id: string;
  started: string;
  finished: string;
  settings: { labels: string[]; tries: number; timeout_s: number; pause_ms: number; echo: string; rpc: string; ready_wait_ms: number; client: string };
  tunnels: IdTunnel[];
  /**
   * Exit's outer interface while exit built the identity tunnels (each build
   * reads the Nym API's directory over the clearnet to pin an exit). Format
   * 2; null if not captured.
   */
  builds_outer?: OuterSummary | null;
  runs: IdRun[];
  /** Distinct echo answers per tunnel label (mixnet exit addresses). */
  addresses: Record<string, string[]>;
  /** Each address seen: in the Nym API's node directory or not. */
  in_directory: Record<string, boolean>;
  comparison: {
    /** null when an identity has no echo answer. */
    identities_differ: boolean | null;
    shared_between_identities: string[];
    shared_with_default: string[];
    gateways_differ: boolean | null;
  };
  notes: string[];
  seq_from: number;
  seq_to: number;
  code_commit: string;
  code_dirty: boolean;
}

/** Reads the box program's ROUTE / NOPROXY / NOLABEL / TRY lines. */
export function parseIdLines(lines: string[]): { routes: string[]; noproxy: IdRun['noproxy']; nolabel: NonNullable<IdRun['nolabel']> | null; tries: IdTry[] } {
  const out: { routes: string[]; noproxy: IdRun['noproxy']; nolabel: NonNullable<IdRun['nolabel']> | null; tries: IdTry[] } = {
    routes: [],
    noproxy: null,
    nolabel: null,
    tries: [],
  };
  for (const l of lines) {
    const sp = l.indexOf(' ');
    if (sp < 0) continue;
    const tag = l.slice(0, sp);
    let v: Record<string, unknown>;
    try {
      v = JSON.parse(l.slice(sp + 1)) as Record<string, unknown>;
    } catch {
      continue;
    }
    if (tag === 'ROUTE') out.routes = (v['routes'] as string[]) ?? [];
    else if (tag === 'NOPROXY') out.noproxy = v as IdRun['noproxy'];
    else if (tag === 'NOLABEL') out.nolabel = v as unknown as NonNullable<IdRun['nolabel']>;
    else if (tag === 'TRY') out.tries.push(v as unknown as IdTry);
  }
  return out;
}

/**
 * The box run's flow lines, judged by the `identity` field exit wrote: every
 * TCP line of an identity run should carry that identity; of the default
 * run, none. Lines refused `identity_required` were carried by no tunnel and
 * are counted apart.
 */
export function flowSummary(flows: FlowLine[], identity: string | null): IdRun['flows'] {
  const tcp = flows.filter((l) => l.proto === 'tcp');
  const required = (l: FlowLine) => l.verdict === 'refused' && l.reason === 'identity_required';
  const judged = tcp.filter((l) => !required(l));
  const own = (l: FlowLine) => ((l as FlowLine & { identity?: string }).identity ?? null) === identity;
  return {
    lines: flows.length,
    tunnelled: tcp.filter((l) => l.verdict === 'tunnelled').length,
    refused: tcp.filter((l) => l.verdict === 'refused').length,
    on_own_tunnel: judged.filter(own).length,
    elsewhere: judged.filter((l) => !own(l)).length,
    identity_required: tcp.filter(required).length,
    refused_lines: tcp.filter((l) => l.verdict === 'refused').map((l) => ({ seq: l.seq, via: l.via, reason: l.reason, host: l.host, ip: l.ip, port: l.port })),
    flow_seqs: flows.map((l) => l.seq),
  };
}

export function gatewayOf(address: string | null): string | null {
  if (!address) return null;
  const at = address.lastIndexOf('@');
  return at < 0 ? null : address.slice(at + 1) || null;
}

/** Distinct echo answers per run label. */
export function addressesBy(runs: IdRun[]): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const r of runs) out[r.label] = [...new Set(r.tries.filter((t) => t.kind === 'echo' && t.ok && t.answer).map((t) => t.answer as string))].sort();
  return out;
}

export function compare(addresses: Record<string, string[]>, tunnels: IdTunnel[], labels: readonly string[]): IdentitiesFile['comparison'] {
  const [a, b] = labels.map((l) => addresses[l] ?? []);
  const both = a && b && a.length > 0 && b.length > 0;
  const shared = both ? a.filter((x) => b.includes(x)) : [];
  const def = addresses['default'] ?? [];
  const sharedDefault = [...new Set(labels.flatMap((l) => (addresses[l] ?? []).filter((x) => def.includes(x))))].sort();
  const gws = labels.map((l) => tunnels.find((t) => t.label === l)?.gateway ?? null);
  return {
    identities_differ: both ? shared.length === 0 : null,
    shared_between_identities: shared,
    shared_with_default: sharedDefault,
    gateways_differ: gws.every((g) => g !== null) ? new Set(gws).size === gws.length : null,
  };
}

function rate(tries: IdTry[], kind: 'echo' | 'rpc'): string {
  const t = tries.filter((x) => x.kind === kind);
  return `${t.filter((x) => x.ok).length} of ${t.length}`;
}

/** The report's Identities section (also written alone as identities.md). */
export function renderIdentities(f: IdentitiesFile): string {
  const out: string[] = ['## Identities', ''];
  out.push(
    `Circuit isolation, measured in this run: ${f.settings.labels.length} identities, each on its own tunnel (exit builds it on first use to a Nym exit no other tunnel holds, picked from the Nym API's directory and pinned), each asking ${f.settings.echo} and ${f.settings.rpc} (\`eth_chainId\`) ${f.settings.tries} times, every attempt a fresh connection (${f.settings.client}); and the default tunnel asking the echo service for comparison. Every attempt is listed in \`identities.json\`.`,
    '',
  );
  const rows = f.tunnels.map((t) => {
    const r = f.runs.find((x) => x.label === t.label);
    const setup =
      t.total_ms !== null
        ? `${t.total_ms} ms (build ${t.setup_ms} + probe ${t.first_probe_ms ?? 0})`
        : t.ready
          ? 'ready before this check'
          : `not ready: ${t.wait_error ?? 'unknown'}`;
    const builds = t.builds !== null ? `${t.builds} (${t.build_failures} failed)` : '';
    const end = t.at_end ? `${t.at_end.state}, ${t.at_end.builds} build${t.at_end.builds === 1 ? '' : 's'} (${t.at_end.build_failures} failed)` : '';
    return [
      t.label,
      setup,
      builds,
      end,
      `\`${t.gateway ? `…@${t.gateway.slice(0, 12)}…` : 'unknown'}\``,
      r ? rate(r.tries, 'echo') : 'not run',
      r && r.tries.some((x) => x.kind === 'rpc') ? rate(r.tries, 'rpc') : '',
      (f.addresses[t.label] ?? []).join(', ') || 'none',
      r
        ? `${r.flows.on_own_tunnel} on its own, ${r.flows.elsewhere} elsewhere${r.flows.identity_required ? `, ${r.flows.identity_required} refused identity_required` : ''}`
        : '',
    ];
  });
  out.push(
    table(
      [
        'Tunnel',
        'Setup',
        'Builds until ready',
        'After the checks',
        'Exit gateway',
        'Echo answered',
        'RPC answered',
        'Address(es) the echo saw',
        "TCP flow lines (by exit's own log)",
      ],
      rows,
    ),
    '',
    "The last column restates exit's own record: the `identity` field exit wrote on each flow line. The independent evidence that the tunnels differ is the addresses the echo service saw and the exit gateways.",
    '',
  );
  const refusals = f.runs.flatMap((r) =>
    (r.flows.refused_lines ?? []).map((x) => `${r.label} seq ${x.seq}: ${x.reason ?? 'no reason'} (${x.via}, ${x.host ?? x.ip ?? '?'}:${x.port})`),
  );
  if (f.format !== 'airlock-identities/1')
    out.push(refusals.length ? `Refused flow lines, with the reason exit logged: ${refusals.join('; ')}.` : 'No flow line was refused.', '');
  const c = f.comparison;
  const [la, lb] = f.settings.labels;
  const addr = (l: string | undefined) => (l ? (f.addresses[l] ?? []).join(', ') || 'none' : 'none');
  out.push(
    c.identities_differ === null
      ? `Addresses: not compared, an identity got no echo answer (${la}: ${addr(la)}; ${lb}: ${addr(lb)}).`
      : c.identities_differ
        ? `Addresses: separate tunnels, and in this run the echo saw ${la} at ${addr(la)} and ${lb} at ${addr(lb)}: different.`
        : `Addresses: separate tunnels, but in this run the echo saw the same address for both identities (${c.shared_between_identities.join(', ')}).`,
    '',
  );
  if (c.shared_with_default.length) out.push(`An identity was seen at the default tunnel's address too: ${c.shared_with_default.join(', ')}.`, '');
  const nodir = Object.entries(f.in_directory)
    .filter(([, v]) => !v)
    .map(([k]) => k);
  out.push(nodir.length ? `Not in the Nym API's node directory: ${nodir.join(', ')}.` : "Every address seen is in the Nym API's node directory.", '');
  const np = f.runs.filter((r) => r.noproxy);
  if (np.length)
    out.push(
      `A connection that ignores the proxy settings, from each identity's box: ${np.map((r) => `${r.label} curl exit ${r.noproxy?.curl} after ${r.noproxy?.ms} ms`).join('; ')} (no default route: nothing to fall back on).`,
      '',
    );
  const nl = f.runs.filter((r) => r.nolabel);
  if (nl.length) {
    const said = (r: IdRun) => {
      const x = r.nolabel!;
      return x.http_connect === 407
        ? `${r.label}: refused (CONNECT answered 407)`
        : `${r.label}: CONNECT answered ${x.http_connect ?? 'nothing'}, curl exit ${x.curl}`;
    };
    out.push(`A request through exit's proxy that names no identity, from each identity's box (identity-required mode): ${nl.map(said).join('; ')}.`, '');
  }
  const outerLine = (label: string, o: Partial<OuterSummary>) => {
    if (!o.destinations || !o.by_class) return `${label}: verdict ${o.result ?? '?'} recorded, destinations not kept`;
    const bc = o.by_class;
    const cap = o.capture
      ? o.capture.ok
        ? `capture read (${o.capture.packets} packets)`
        : `capture not readable (${o.capture.error ?? 'unknown'})`
      : 'capture status not recorded';
    return `${label}: ${o.destinations.length} destinations (nym-gateway ${bc['nym-gateway']}, nym-api ${bc['nym-api']}, nym-client-resolver ${bc['nym-client-resolver']}, other ${bc.other}), ${cap}: ${outerVerdict(o)}`;
  };
  if (f.format === 'airlock-identities/1') {
    out.push(
      `Exit's outer interface during each box run: ${f.runs.map((r) => `${r.label} ${r.outer.result}`).join(', ')} (a recorded verdict only: the destination list was not kept in this format).`,
      '',
    );
  } else {
    out.push(
      `Exit's outer interface during each box run (destinations and capture status in \`identities.json\`; PASS only if the capture read back and nothing is \`other\`): ${f.runs.map((r) => outerLine(r.label, r.outer)).join('; ')}.`,
      '',
    );
    out.push(
      f.builds_outer
        ? `While exit built the identity tunnels (each build reads the Nym API's directory over the clearnet to pin an exit): ${outerLine('builds', f.builds_outer)}.`
        : 'While exit built the identity tunnels: not captured.',
      '',
    );
  }
  out.push(`Limits: ${f.notes.join('; ')}.`, '');
  return `${out.join('\n')}`;
}

/** identities.md: the Identities section on its own, under a title naming the run and the code (re-made by scripts/check-rerender.mjs from identities.json alone). */
export function identitiesMarkdown(f: IdentitiesFile): string {
  return `# Identities: Airlock\n\nRun \`${f.run_id}\`, code \`${f.code_commit.slice(0, 12)}\`${f.code_dirty ? ' (with uncommitted changes)' : ''}; generated by \`airlock measure --identities\`.\n\n${renderIdentities(f).replace(/^## Identities\n\n/, '')}`;
}

function cell(v: string): string {
  return v.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}

function table(head: string[], rows: string[][]): string {
  return [`| ${head.map(cell).join(' | ')} |`, `| ${head.map(() => '---').join(' | ')} |`, ...rows.map((r) => `| ${r.map(cell).join(' | ')} |`)].join('\n');
}

export const NOTES = [
  'two tunnels ending at different exits is not guaranteed by construction: the Nym client is pinned to a distinct exit gateway per identity, and the address an echo service sees is what was measured, once, in this run',
  'separate tunnels are not unlinkability: the entry gateways see this machine for every tunnel, timing can correlate them, and the RPC provider sees what is asked',
  "names the box's own resolver looks up (port 53) always go through the default tunnel's DNS over HTTPS, whatever the identity; with an identity, proxied requests carry the name to exit, which resolves it through that identity's tunnel",
  'with an identity the box has no default route, and exit holds the box address in identity-required mode while the box runs: a request that names no identity, and a program that ignores the proxy settings, are refused (identity_required), never carried by the default tunnel; plain-HTTP requests through the HTTP proxy are refused (CONNECT only)',
  "an identity is a label the program in the box chooses, not access control: a program can name another identity's label; identities separate the flows of a cooperating agent onto different tunnels, they do not isolate mutually distrusting programs in one box",
  "each identity build reads the Nym API's exit directory over the clearnet from this machine, to pin an exit (captured: builds_outer)",
];

interface ControlLike {
  request(method: 'GET' | 'POST' | 'DELETE', path: string): Promise<{ status: number; body: string }>;
}

async function state(c: ControlLike): Promise<Record<string, unknown> | null> {
  try {
    const r = await c.request('GET', '/state');
    return r.status === 200 ? (JSON.parse(r.body) as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

type View = {
  state: string;
  setup_ms: number;
  first_probe_ms: number | null;
  error: string | null;
  builds: number;
  build_failures: number;
  ipr_connected: string | null;
};

/** Asks exit for `label`'s tunnel and waits until it is ready (or `limitMs`). */
export async function readyIdentity(d: Pick<StageDeps, 'control' | 'now' | 'sleep' | 'err'>, label: string, limitMs: number): Promise<IdTunnel> {
  const base: IdTunnel = {
    label,
    identity: label,
    ready: false,
    wait_error: null,
    setup_ms: null,
    first_probe_ms: null,
    total_ms: null,
    builds: null,
    build_failures: null,
    ipr_connected: null,
    gateway: null,
    at_end: null,
  };
  const ask = async (): Promise<string | null> => {
    const r = await d.control.request('POST', `/identity/${label}`);
    return r.status === 202 ? null : `exit refused it: HTTP ${r.status} ${r.body.trim().slice(0, 120)}`;
  };
  const refused = await ask();
  if (refused) return { ...base, wait_error: refused };
  const deadline = d.now() + limitMs;
  let last = '';
  let v: View | undefined;
  while (d.now() < deadline) {
    v = ((await state(d.control))?.['identities'] as Record<string, View> | undefined)?.[label];
    if (!v) {
      // exit released the slot after a failed first build: ask again (exit
      // keeps counting the label's earlier attempts in builds/build_failures).
      d.err(`identities: ${label}: slot released after a failed build; asking again`);
      const again = await ask();
      if (again) return { ...base, wait_error: again };
    } else {
      const line = `identities: ${label}: ${v.state}${v.error ? ` (${v.error})` : ''}, build ${v.builds}`;
      if (line !== last) d.err(line);
      last = line;
      if (v.state === 'ready') {
        return {
          ...base,
          ready: true,
          setup_ms: v.setup_ms,
          first_probe_ms: v.first_probe_ms,
          total_ms: v.setup_ms + (v.first_probe_ms ?? 0),
          builds: v.builds,
          build_failures: v.build_failures,
          ipr_connected: v.ipr_connected,
          gateway: gatewayOf(v.ipr_connected),
        };
      }
    }
    await d.sleep(2000);
  }
  return {
    ...base,
    wait_error: `not ready after ${Math.round(limitMs / 1000)} s (${v ? `${v.state}${v.error ? `, ${v.error}` : ''}` : 'not in /state'})`,
    builds: v?.builds ?? null,
    build_failures: v?.build_failures ?? null,
  };
}

export interface IdentitiesOpts {
  out: string;
  id: string;
  labels?: readonly string[];
  tries?: number;
}

export async function runIdentities(d: StageDeps & { hostEcho?: (service: string) => Promise<string | null> }, o: IdentitiesOpts): Promise<IdentitiesFile> {
  const labels = o.labels ?? IDENTITY_LABELS;
  const tries = o.tries ?? ID_TRIES;
  const dir = join(o.out, o.id);
  mkdirSync(dir, { recursive: true });
  const git = await gitState(d.io ?? REAL_IO, d.root);
  const started = new Date(d.now()).toISOString();
  await d.ensureReady(300_000);
  const mounts: Array<[string, string]> = [[join(d.root, 'packages', 'report', 'box'), `${PK}/report/box`]];
  const spec = (withRpc: boolean) =>
    JSON.stringify({
      targets: [{ kind: 'echo', url: ID_ECHO }, ...(withRpc ? [{ kind: 'rpc', url: ID_RPC }] : [])],
      tries,
      timeoutS: ID_TIMEOUT_S,
      pauseMs: ID_PAUSE_MS,
    });

  const tunnels: IdTunnel[] = [];
  const s0 = await state(d.control);
  tunnels.push({
    label: 'default',
    identity: null,
    ready: s0?.['state'] === 'ready',
    wait_error: null,
    setup_ms: null,
    first_probe_ms: null,
    total_ms: null,
    builds: null,
    build_failures: null,
    ipr_connected: (s0?.['ipr_connected'] as string | null) ?? null,
    gateway: gatewayOf((s0?.['ipr_connected'] as string | null) ?? null),
    at_end: null,
  });
  // Exit's outer interface is captured while it builds the identity tunnels
  // (each build reads the Nym API's directory over the clearnet).
  const built = await withOuterCapture(d, 'airlock-identity-builds', async () => {
    const out: IdTunnel[] = [];
    for (const l of labels) {
      d.err(`identities: asking exit for ${l}'s own tunnel`);
      out.push(await readyIdentity(d, l, ID_READY_MS));
    }
    return out;
  });
  tunnels.push(...built.value);
  const buildsOuter = built.outer;

  const runs: IdRun[] = [];
  const allFlows: FlowLine[] = [];
  const outers: OuterSummary[] = [buildsOuter];
  let seqFrom = Number.POSITIVE_INFINITY;
  for (const t of tunnels) {
    if (!t.ready) {
      d.err(`identities: ${t.label}: not run (${t.wait_error ?? 'not ready'})`);
      continue;
    }
    d.err(`identities: ${t.label}: in the box${t.identity ? ` with AIRLOCK_IDENTITY=${t.identity}` : ' (default tunnel)'}`);
    const r = await inBox(d, {
      name: `airlock-identity-${t.label}`,
      mounts,
      passByName: [],
      env: t.identity ? { AIRLOCK_IDENTITY: t.identity } : {},
      argv: ['node', `${PK}/report/box/identity.ts`, spec(t.identity !== null)],
      timeoutMs: (tries * 2 + 2) * (ID_TIMEOUT_S + 5) * 1000 + 60_000,
      onLine: (l) => {
        if (l.startsWith('TRY ')) {
          const x = JSON.parse(l.slice(4)) as IdTry;
          d.err(`identities: ${t.label}: ${x.kind} #${x.n} ${x.ok ? `${x.ms} ms` : `failed (${(x.error ?? '').slice(0, 80)})`}`);
        }
      },
    });
    const p = parseIdLines(r.lines);
    seqFrom = Math.min(seqFrom, r.since + 1);
    allFlows.push(...r.flows);
    outers.push(r.outer);
    runs.push({
      label: t.label,
      identity: t.identity,
      exit_code: r.code,
      routes: p.routes,
      noproxy: p.noproxy,
      nolabel: p.nolabel,
      tries: p.tries,
      flows: flowSummary(r.flows, t.identity),
      outer: r.outer,
    });
  }

  const s1 = await state(d.control);
  for (const t of tunnels) {
    const v = (t.identity ? (s1?.['identities'] as Record<string, View> | undefined)?.[t.identity] : (s1 as unknown as View | null)) ?? null;
    if (v) t.at_end = { state: v.state, builds: v.builds, build_failures: v.build_failures, error: v.error, ipr_connected: v.ipr_connected };
  }

  const addresses = addressesBy(runs);
  const known = await knownNym(d);
  const in_directory: Record<string, boolean> = {};
  for (const a of Object.values(addresses).flat()) in_directory[a] = known.gateways.has(a);

  // This machine's address, in memory only: anything equal to it is written as 203.0.113.7.
  let direct: string | null = null;
  try {
    direct = await (d.hostEcho ?? hostEcho)(ID_ECHO);
  } catch {
    direct = null;
  }
  const file: IdentitiesFile = {
    format: 'airlock-identities/2',
    run_id: o.id,
    started,
    finished: new Date(d.now()).toISOString(),
    settings: {
      labels: [...labels],
      tries,
      timeout_s: ID_TIMEOUT_S,
      pause_ms: ID_PAUSE_MS,
      echo: ID_ECHO,
      rpc: ID_RPC,
      ready_wait_ms: ID_READY_MS,
      client:
        "curl in the box, through the proxy settings box-entry.sh sets for AIRLOCK_IDENTITY (HTTPS_PROXY: exit's CONNECT listener, the identity in Proxy-Authorization)",
    },
    tunnels,
    builds_outer: buildsOuter,
    runs,
    addresses,
    in_directory,
    comparison: compare(addresses, tunnels, labels),
    notes: NOTES,
    seq_from: Number.isFinite(seqFrom) ? seqFrom : 0,
    seq_to: allFlows.reduce((m, l) => Math.max(m, l.seq), 0),
    code_commit: git.commit,
    code_dirty: git.dirty,
  };
  // Addresses allowed in the file: every flow line's, and every classed
  // destination of every capture (the builds' and each box run's).
  const union = { destinations: outers.flatMap((x) => x.destinations), other: outers.flatMap((x) => x.other) } as unknown as OuterSummary;
  const scrub = scrubber(allFlows, union, direct ? [direct] : []);
  for (const a of Object.keys(in_directory)) if (a !== direct) scrub.allow.add(a);
  // The fixed target of the box program's NOPROXY attempt (box/identity.ts):
  // without this the scrubber writes it as 203.0.113.7, which reads as this
  // machine's address (runs up to 20261221-151340 did; their CORRECTIONS.md).
  if (direct !== NOPROXY_IP) scrub.allow.add(NOPROXY_IP);
  const text = sanitize(JSON.stringify(file, null, 2), scrub);
  writeFileSync(join(dir, 'identities.json'), `${text}\n`);
  const parsed = JSON.parse(text) as IdentitiesFile;
  writeFileSync(join(dir, 'identities.md'), sanitize(identitiesMarkdown(parsed), scrub));
  return parsed;
}
