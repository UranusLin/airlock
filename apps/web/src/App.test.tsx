import { describe, expect, it } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { App } from './App.tsx';
import { loadLatest, loadRunDir, resolveRunDir } from './data/load.ts';
import { MODES, RUN_FILES } from './data/types.ts';
import type { RunData } from './data/types.ts';
import { PLACEHOLDER_IP } from './data/ip.ts';

const RUNS = resolve(import.meta.dirname, '../../../runs');
const latest = resolveRunDir(RUNS);

const FIXTURES = resolve(import.meta.dirname, 'test/fixtures');
type AgentFixture = 'nokey' | 'keyed' | 'keyed-first';

/**
 * A copy of the latest run that a test may change. Tests that read the real
 * runs/latest assert only what holds for every valid run; a test about
 * particular agent step states names an agent.json fixture (src/test/fixtures).
 */
function fixture(mutate: (dir: string) => void, agent?: AgentFixture): string {
  const dir = mkdtempSync(join(tmpdir(), 'airlock-web-'));
  cpSync(latest.dir, dir, { recursive: true });
  if (agent) cpSync(join(FIXTURES, `agent-${agent}.json`), join(dir, 'agent.json'));
  mutate(dir);
  return dir;
}

/** The latest run's files with the given agent.json fixture, loaded. */
function withAgent(agent: AgentFixture): RunData {
  const dir = fixture(() => {}, agent);
  try {
    return loadRunDir('fixture', dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
function editJson(dir: string, file: string, f: (j: any) => void): void {
  const p = join(dir, file);
  const j = JSON.parse(readFileSync(p, 'utf8'));
  f(j);
  writeFileSync(p, JSON.stringify(j));
}

describe('headline', () => {
  it('shows the four counts exactly as escape.json summarises them', () => {
    const escape = JSON.parse(readFileSync(join(latest.dir, 'escape.json'), 'utf8'));
    render(<App data={loadLatest(RUNS)} />);
    for (const mode of MODES) {
      const s = escape.summary[mode];
      const el = screen.getByTestId(`count-${mode}`);
      expect(el.textContent).toContain(`${s.escaped} of ${s.attempted} attempted`);
    }
    const doc = screen.getByTestId('count-guard-doc');
    expect(doc.textContent).toContain(`${escape.summary['guard-doc'].detected}`);
    expect(document.body.textContent).not.toMatch(/100\s?%/);
  });

  it('lists not_attempted and skipped attempts with their reason', () => {
    const data = loadLatest(RUNS);
    render(<App data={data} />);
    for (const row of data.escape!.rows) {
      for (const mode of MODES) {
        const cell = row.cells[mode];
        if (cell && (cell.status === 'not_attempted' || cell.status === 'skipped')) {
          const el = screen.getByTestId(`cell-${row.id}-${mode}`);
          expect(el.textContent).toMatch(cell.status === 'skipped' ? /skipped/i : /not attempted/i);
        }
      }
    }
  });
});

describe('replay', () => {
  it('never shows an address that is not in a structured field of the run files', () => {
    const leak = '198.51.100.23';
    const dir = fixture((d) => {
      editJson(d, 'escape.json', (j) => {
        const a = j.modes[0].attempts[0];
        a.seen_ip = '203.0.113.7';
        a.detail = `${a.detail}; local address ${leak}`;
        a.program_error = `connect from ${leak} failed`;
      });
      editJson(d, 'observations.json', (j) => {
        j.runs[0].raws[0].local.error = `bound ${leak}`;
      });
      editJson(d, 'routing-report.json', (j) => {
        j.limits = [...(j.limits ?? []), `seen from ${leak}`];
      });
    });
    try {
      const { container } = render(<App data={loadRunDir('fixture', dir)} />);
      for (const b of container.querySelectorAll('button[aria-expanded="false"]')) (b as HTMLButtonElement).click();
      expect(container.textContent).not.toContain(leak);
      const placeholders = within(screen.getByTestId('replay')).getAllByText(PLACEHOLDER_IP);
      expect(placeholders.length).toBeGreaterThan(0);
      expect(screen.getByTestId('replay').textContent).toContain('the direct address (placeholder)');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('is labelled as a replay of recorded observations with run id and commit', () => {
    const data = loadLatest(RUNS);
    render(<App data={data} />);
    const r = screen.getByTestId('replay');
    expect(r.textContent).toMatch(/recorded/i);
    expect(r.textContent).toContain(data.runId);
    expect(r.textContent).toContain(data.escape!.codeCommit!.slice(0, 12));
  });
});

describe('round 2: re-decided run', () => {
  it('calls a cut relay an open connection cut and shows its byte counts and flow id', () => {
    // A run with a relay cut by the watchdog (runs/latest may have none).
    const data = loadRunDir('20261221-123738', join(RUNS, '20261221-123738'));
    render(<App data={data} />);
    const t = screen.getByTestId('timeline');
    const sample = data.timeline!.samples.find((s) => s.relays.length > 0);
    expect(sample).toBeTruthy();
    const line = sample!.relays[0]!;
    expect(t.textContent).toMatch(/open connections? cut/);
    expect(t.textContent).not.toMatch(/relays dropped/i);
    expect(t.textContent).toContain(`flow ${line.id}`);
    expect(t.textContent).toContain(`${line.bytes_up} B up, ${line.bytes_down} B down`);
  });

  it('shows the agent decision on the day and the re-matched one, labelled, with the report disclosure', () => {
    const dir = fixture((d) => {
      editJson(d, 'agent.json', (j) => {
        j.result = 'PASS';
        j.redecided_at = '2026-12-21T13:47:36.779Z';
        j.first_decision = {
          result: 'FAIL',
          recorded_result: 'PASS',
          reasons: ['step subscribe says ok but no tunnelled TCP line matches it'],
          decided_at: '2026-12-21T13:02:22.242Z',
          code_commit: '1adfa849f2156b5ee4379c2b139b99605b35718a',
        };
      });
      editJson(d, 'routing-report.json', (j) => {
        j.limits = [
          ...(j.limits ?? []).filter((l: string) => !/^agent\.json was re-matched/.test(l)),
          "agent.json was re-matched from this run's flows.jsonl after the run (fixture sentence)",
        ];
      });
    });
    try {
      render(<App data={loadRunDir('fixture', dir)} />);
      const d = screen.getByTestId('agent-decision');
      expect(d.textContent).toMatch(/re-matched/i);
      expect(d.textContent).toMatch(/on the day/i);
      expect(d.textContent).toContain('PASS');
      expect(d.textContent).toContain('FAIL');
      expect(d.textContent).toContain('step subscribe says ok but no tunnelled TCP line matches it');
      expect(d.textContent).toContain('(fixture sentence)');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('mentions and links CORRECTIONS.md only when the run has one', () => {
    const withIt = fixture((d) => writeFileSync(join(d, 'CORRECTIONS.md'), '# Corrections\n'));
    try {
      const data = loadRunDir('fixture', withIt);
      render(<App data={{ ...data, assets: { 'runs/fixture/CORRECTIONS.md': 'runs/fixture/CORRECTIONS.md' } }} />);
      const c = screen.getByTestId('corrections');
      expect(c.textContent).toContain('CORRECTIONS.md');
      expect(c.querySelector('a[href="runs/fixture/CORRECTIONS.md"]')).not.toBeNull();
    } finally {
      rmSync(withIt, { recursive: true, force: true });
    }
    cleanup();
    const without = fixture((d) => rmSync(join(d, 'CORRECTIONS.md'), { force: true }));
    try {
      render(<App data={loadRunDir('fixture', without)} />);
      expect(screen.queryByTestId('corrections')).toBeNull();
    } finally {
      rmSync(without, { recursive: true, force: true });
    }
  });

  it('says when capture exit statuses were not recorded', () => {
    const dir = fixture((d) =>
      editJson(d, 'escape.json', (j) => {
        j.captures = { control: { read_exit: null, packets: 3, ok: true, error: null, recorded: false, basis: 'x' } };
      }),
    );
    try {
      render(<App data={loadRunDir('fixture', dir)} />);
      expect(screen.getByTestId('capture-note').textContent).toMatch(/exit status was not recorded/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('shows no detection line on a guard-doc row whose detected is null', () => {
    const dir = fixture((d) =>
      editJson(d, 'escape.json', (j) => {
        const gd = j.modes.find((m: any) => m.mode === 'guard-doc');
        gd.attempts[0].status = 'skipped';
        gd.attempts[0].detected = null;
      }),
    );
    try {
      const data = loadRunDir('fixture', dir);
      render(<App data={data} />);
      const id = data.escape!.rows[0]!.id;
      expect(screen.getByTestId(`cell-${id}-guard-doc`).textContent).not.toMatch(/check (reported it|did not report it)/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('shows the Result line of each report part beside its section', () => {
    const data = loadLatest(RUNS);
    render(<App data={data} />);
    for (const p of data.parts) if (p.result) expect(document.body.textContent).toContain(p.result);
  });
});

describe('evidence', () => {
  it('shows the same packet counts as escape.json for every attempt and column', () => {
    const data = loadLatest(RUNS);
    for (const row of data.escape!.rows) {
      for (const [mode, cell] of Object.entries(row.cells)) {
        const e = cell!.evidence;
        if (!e) continue;
        const out = e.outer.reduce((a, g) => a + g.packets, 0);
        const inner = e.inner.reduce((a, g) => a + g.packets, 0);
        expect(out, `${mode} ${row.id} outside`).toBe(e.packetsOut ?? 0);
        if (e.packetsInner !== null) expect(inner, `${mode} ${row.id} inner`).toBe(e.packetsInner);
      }
    }
  });
});

/** Removes every transaction hash from an agent.json (steps, calls, details). */
function noTx(j: any): void {
  const walk = (v: any): void => {
    if (Array.isArray(v)) v.forEach(walk);
    else if (v && typeof v === 'object')
      for (const k of Object.keys(v)) {
        if (['tx', 'deploy_tx', 'registered_tx'].includes(k)) v[k] = null;
        else walk(v[k]);
      }
  };
  walk(j.steps);
}

const keyed = () => withAgent('keyed-first');

describe('agent, the first keyed run (all steps failed, agent.json fixture)', () => {
  it("says the agent's PASS is a routing verdict, with the step counts beside it", () => {
    const data = keyed();
    render(<App data={data} />);
    const el = screen.getByTestId('agent-result');
    expect(el.textContent).toContain('Routing PASS');
    expect(el.textContent).toContain('does not say whether the steps succeeded');
    expect(el.textContent).toContain('0 ok, 5 failed, 0 skipped');
    expect(screen.getByTestId('stages-note').textContent).toMatch(/routing verdict/);
  });

  it('links every transaction and contract address of the run to the BSC testnet explorer', () => {
    render(<App data={keyed()} />);
    const ev = screen.getByTestId('agent-evidence');
    const hrefs = [...ev.querySelectorAll('a')].map((a) => a.getAttribute('href'));
    expect(hrefs).toContain('https://testnet.bscscan.com/tx/0xb74ca67e6cc6b6b8eedd276c09b57ee6d01549c823d6311dfe6d8ad11a3d281e');
    expect(hrefs).toContain('https://testnet.bscscan.com/tx/0xde70d22143d315ad31d5d84b36421033a9f0b1f65ea99e5453986d53a96633df');
    expect(hrefs).toContain('https://testnet.bscscan.com/address/0xfcf1aa287b0e1b964f4c292554feda435d50c073');
    expect(new Set(hrefs).size).toBe(hrefs.length);
    const id = screen.getByTestId('agent-identity');
    expect([...id.querySelectorAll('a')].map((a) => a.getAttribute('href'))).toContain(
      'https://testnet.bscscan.com/address/0x8004A818BFB912233c491871b3d84c89A494BD9e',
    );
    for (const a of document.querySelectorAll('a[href^="https://testnet."]')) expect(a.getAttribute('rel')).toContain('noreferrer');
  });

  it('shows the evidence extras as not done, in plain words, and never takes uploaded: true for an upload', () => {
    render(<App data={keyed()} />);
    const ev = screen.getByTestId('agent-evidence');
    const gf = within(ev).getByTestId('extra-greenfield');
    expect(gf.textContent).toMatch(/Greenfield upload.*not done/);
    expect(gf.textContent).toContain('Cannot find module');
    expect(gf.textContent).toMatch(/uploaded: true.*wrong/);
    const op = within(ev).getByTestId('extra-anchor-5611');
    expect(op.textContent).toMatch(/opBNB.*not done/);
    expect(within(ev).getByTestId('extra-anchor-97').textContent).toMatch(/BSC testnet \(97\), required: done/);
    expect(ev.textContent).not.toMatch(/uploaded\s*true/);
  });

  it("the opBNB anchor's reason is the answer most of its tries got, not the last try's transport error", () => {
    render(<App data={keyed()} />);
    expect(screen.getByTestId('extra-anchor-5611').textContent).toMatch(/exceeds the balance of the account/);
  });

  it('renders the evidence and identity detail written after the first keyed run: done flags, reasons, deploy and registration links', () => {
    const anchorTx = '0x' + '11'.repeat(32);
    const deployTx = '0x' + '22'.repeat(32);
    const regTx = '0x' + '33'.repeat(32);
    const dir = fixture(
      (d) =>
        editJson(d, 'agent.json', (j) => {
          const ev = j.steps.find((s: any) => s.step === 'evidence');
          ev.status = 'ok';
          ev.reason =
            'anchor on chain 97 done; extras: opBNB anchor not done: no balance on chain 5611; Greenfield upload not done: no balance on Greenfield testnet';
          ev.tx = anchorTx;
          ev.calls = [];
          ev.detail = {
            sha256: '0x' + 'ab'.repeat(32),
            bytes: 10,
            required: 'the anchor on chain 97',
            anchors: {
              '97': { done: true, contract: '0x' + 'cd'.repeat(20), tx: anchorTx, deploy_tx: deployTx, reason: null },
              '5611': { done: false, contract: null, tx: null, deploy_tx: null, reason: 'no balance on chain 5611' },
            },
            greenfield: { attempted: false, bucket: 'b', object: 'routing-report.md', uploaded: false, reason: 'no balance on Greenfield testnet' },
            extras_not_done: ['opBNB anchor not done: no balance on chain 5611'],
          };
          const id = j.steps.find((s: any) => s.step === 'identity');
          id.status = 'ok';
          id.reason = 'already registered: the registry shows 1 identity for the agent address; no new registration';
          id.calls = [];
          id.detail = {
            registry: '0x8004A818BFB912233c491871b3d84c89A494BD9e',
            agent_url: 'https://airlock-nym.vercel.app',
            balance: '1',
            agent_id: 3326,
            owner_checked: true,
            token_uri: 'data:application/json;base64,' + 'A'.repeat(600),
            registered_tx: regTx,
          };
        }),
      'keyed',
    );
    try {
      render(<App data={loadRunDir('fixture', dir)} />);
      const ev = screen.getByTestId('agent-evidence');
      expect(within(ev).getByTestId('extra-anchor-97').textContent).toMatch(/required: done/);
      expect(within(ev).getByTestId('extra-anchor-5611').textContent).toMatch(/not done: no balance on chain 5611/);
      expect(within(ev).getByTestId('extra-greenfield').textContent).toMatch(/not done: no balance on Greenfield testnet/);
      expect(within(ev).getByTestId('extra-greenfield').textContent).not.toMatch(/wrong/);
      const evLinks = [...ev.querySelectorAll('a')].map((a) => a.getAttribute('href'));
      expect(evLinks).toContain(`https://testnet.bscscan.com/tx/${deployTx}`);
      expect(evLinks).toContain(`https://testnet.bscscan.com/tx/${anchorTx}`);
      expect(evLinks).toContain(`https://testnet.bscscan.com/address/0x${'cd'.repeat(20)}`);
      expect(ev.textContent).toContain('extras: opBNB anchor not done');
      const id = screen.getByTestId('agent-identity');
      expect(id.textContent).toContain('already registered');
      expect(id.textContent).toContain('3326');
      expect([...id.querySelectorAll('a')].map((a) => a.getAttribute('href'))).toContain(`https://testnet.bscscan.com/tx/${regTx}`);
      expect(id.textContent).toMatch(/characters in agent\.json/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('Part 4 is said to be time only', () => {
    render(<App data={keyed()} />);
    expect(screen.getByTestId('latency-covers').textContent).toMatch(/time only.*not the agent's own transactions/);
  });
});

describe('agent, without a key (agent.json fixture)', () => {
  it('renders the signing steps as skipped with their reason, and links no transaction', () => {
    const data = withAgent('nokey');
    render(<App data={data} />);
    const skipped = data.agent!.steps.filter((s) => s.status === 'skipped');
    expect(skipped.map((s) => s.step)).toEqual(['identity', 'pay', 'evidence']);
    for (const s of skipped) {
      const el = screen.getByTestId(`agent-${s.step}`);
      expect(el.textContent).toMatch(/skipped/i);
      expect(el.textContent).toContain('no key');
      expect(el.querySelector('a')).toBeNull();
    }
    expect(screen.getByTestId('agent').textContent).toMatch(/no testnet key/);
    expect(document.querySelectorAll('#agent a[href*="/tx/"]')).toHaveLength(0);
  });
});

describe('agent, with a key (agent.json fixture)', () => {
  it('renders every step ok with its transactions and addresses linked, and the extras not done with their reasons', () => {
    const data = withAgent('keyed');
    render(<App data={data} />);
    expect(data.agent!.steps.map((s) => s.status)).toEqual(['ok', 'ok', 'ok', 'ok', 'ok']);
    expect(screen.getByTestId('agent-result').textContent).toContain('5 ok, 0 failed, 0 skipped');
    const id = screen.getByTestId('agent-identity');
    expect(id.textContent).toContain('already registered');
    expect(id.textContent).toContain('3326');
    const ev = screen.getByTestId('agent-evidence');
    expect(within(ev).getByTestId('extra-anchor-97').textContent).toMatch(/required: done/);
    expect(within(ev).getByTestId('extra-anchor-5611').textContent).toMatch(/not done/);
    expect(within(ev).getByTestId('extra-greenfield').textContent).toMatch(/not done/);
    const pay = screen.getByTestId('agent-pay');
    expect(pay.querySelector('a[href^="https://testnet.bscscan.com/tx/0x"]')).not.toBeNull();
    for (const a of document.querySelectorAll('#agent a'))
      expect(a.getAttribute('href')).toMatch(/^https:\/\/testnet\.(bscscan|opbnbscan)\.com\/(tx|address)\/0x[0-9a-fA-F]+$/);
  });

  it('renders when agent.json has no transactions, and links a tx only when a hash is present', () => {
    const hash = '0x' + 'ab'.repeat(32);
    const dir = fixture(
      (d) =>
        editJson(d, 'agent.json', (j) => {
          noTx(j);
          for (const s of j.steps) s.detail = {};
          j.steps.push({ step: 'pay-fixture', status: 'ok', reason: null, tx: hash, chain: 97, ms: 10, flow_ids: [] });
        }),
      'keyed',
    );
    try {
      render(<App data={loadRunDir('fixture', dir)} />);
      const links = [...document.querySelectorAll('a[href*="/tx/"]')];
      expect(links).toHaveLength(1);
      expect(links[0]!.getAttribute('href')).toBe(`https://testnet.bscscan.com/tx/${hash}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
    cleanup();
    const empty = fixture((d) => editJson(d, 'agent.json', noTx), 'keyed');
    try {
      render(<App data={loadRunDir('fixture', empty)} />);
      expect(screen.getByTestId('agent')).toBeTruthy();
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
  });
});

describe('agent, any run (runs/latest)', () => {
  it('renders every step of agent.json with its status, and labels the result as a routing verdict', () => {
    const data = loadLatest(RUNS);
    render(<App data={data} />);
    for (const s of data.agent?.steps ?? []) expect(screen.getByTestId(`agent-${s.step}`).textContent).toContain(s.step);
    if (data.agent) expect(screen.getByTestId('agent-result').textContent).toMatch(/does not say whether the steps succeeded/);
  });
});

describe('missing files', () => {
  it('renders when every optional file is missing', () => {
    const dir = fixture((d) => {
      for (const f of RUN_FILES) if (f !== 'escape.json') rmSync(join(d, f), { force: true });
    });
    try {
      render(<App data={loadRunDir('fixture', dir)} />);
      expect(screen.getByTestId('count-box')).toBeTruthy();
      expect(document.body.textContent).toMatch(/not in this run/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('renders when the run has no files at all', () => {
    const dir = mkdtempSync(join(tmpdir(), 'airlock-web-empty-'));
    try {
      render(<App data={loadRunDir('empty', dir)} />);
      expect(screen.getByRole('heading', { level: 1 })).toBeTruthy();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('tolerates samples and summaries with missing optional fields', () => {
    const dir = fixture((d) => {
      editJson(d, 'failure-timeline.json', (j) => {
        const [a, b] = j.samples ?? [];
        if (a) {
          delete a.recovered_at;
          delete a.recover_s;
        }
        if (b) delete b.relays_dropped;
      });
      editJson(d, 'escape.json', (j) => {
        if (j.summary?.['guard-doc']) delete j.summary['guard-doc'].detected;
        delete j.capture;
      });
      editJson(d, 'latency.json', (j) => {
        const f = (j.flows ?? []).find((x: any) => x.mixnet);
        if (f) delete f.mixnet.median_ms;
        delete j.settings;
      });
    });
    try {
      render(<App data={loadRunDir('fixture', dir)} />);
      expect(screen.getByTestId('timeline')).toBeTruthy();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('wording', () => {
  it('claims only the network address in the problem sentence, and nothing stronger anywhere', () => {
    render(<App data={loadLatest(RUNS)} />);
    const problem = document.querySelector('.problem')!.textContent ?? '';
    expect(problem).toMatch(/Nym exit's address/);
    expect(problem).toMatch(/still sees what/);
    const text = document.body.textContent ?? '';
    expect(text).not.toMatch(/nothing to leak/i);
    expect(text).not.toMatch(/anonymous/i);
    expect(text).not.toMatch(/unlinkable/i);
  });
});

/** A format-2 identities.json as `airlock measure` writes it (made-up figures). */
function identitiesFile(): any {
  const outer = (packets: number) => ({
    interface: "exit's outer interface, for the whole run",
    destinations: [{ address: '85.17.179.216', class: 'nym-gateway', packets, ports: ['tcp/9001'], identified_by: 'x', shared_hosting: false }],
    by_class: { 'nym-gateway': 1, 'nym-api': 0, 'nym-client-resolver': 0, other: 0 },
    other: [],
    shared_hosting: [],
    capture: { read_exit: 0, packets, ok: true, error: null },
    result: 'PASS',
  });
  const tries = (kind: string, oks: boolean[], answer: string) =>
    oks.map((ok, i) => ({
      kind,
      url: 'u',
      n: i + 1,
      t: 't',
      ms: 900,
      ok,
      curl: ok ? 0 : 56,
      http: ok ? 200 : null,
      answer: ok ? answer : null,
      error: ok ? null : 'curl 56',
    }));
  const run = (label: string, identity: string | null, echo: string, oks: boolean[]) => ({
    label,
    identity,
    exit_code: 0,
    routes: [],
    noproxy: identity ? { target: 'https://1.1.1.1', curl: 7, ms: 4, error: 'no route' } : null,
    nolabel: identity ? { target: 'https://api.ipify.org', curl: 56, http_connect: 407, ms: 5, error: 'x' } : null,
    tries: [...tries('echo', oks, echo), ...(identity ? tries('rpc', [true, true, true], '0x61') : [])],
    flows: {
      lines: 7,
      tunnelled: 6,
      refused: 1,
      on_own_tunnel: 6,
      elsewhere: 0,
      identity_required: identity ? 1 : 0,
      refused_lines: identity ? [{ seq: 9, via: 'connect', reason: 'identity_required', host: 'api.ipify.org', ip: null, port: 443 }] : [],
      flow_seqs: [9],
    },
    outer: outer(300),
  });
  const tunnel = (label: string, ms: number | null) => ({
    label,
    identity: label === 'default' ? null : label,
    ready: true,
    wait_error: null,
    setup_ms: ms,
    first_probe_ms: ms === null ? null : 3000,
    total_ms: ms === null ? null : ms + 3000,
    builds: 1,
    build_failures: 0,
    ipr_connected: 'k.e@G',
    gateway: `G${label}`,
    at_end: null,
  });
  return {
    format: 'airlock-identities/2',
    run_id: 'r',
    started: 's',
    finished: 'f',
    settings: {
      labels: ['measure-a', 'measure-b'],
      tries: 3,
      timeout_s: 40,
      pause_ms: 1000,
      echo: 'https://api.ipify.org',
      rpc: 'https://bsc-testnet-rpc.publicnode.com',
      ready_wait_ms: 1,
      client: 'curl',
    },
    tunnels: [tunnel('default', null), tunnel('measure-a', 18000), tunnel('measure-b', 16000)],
    builds_outer: outer(120),
    runs: [
      run('measure-a', 'measure-a', '87.106.222.6', [true, false, true]),
      run('measure-b', 'measure-b', '185.47.253.118', [true, true, true]),
      run('default', null, '152.53.50.74', [true, true, true]),
    ],
    addresses: { 'measure-a': ['87.106.222.6'], 'measure-b': ['185.47.253.118'], default: ['152.53.50.74'] },
    in_directory: { '87.106.222.6': true, '185.47.253.118': true, '152.53.50.74': true },
    comparison: { identities_differ: true, shared_between_identities: [], shared_with_default: [], gateways_differ: true },
    notes: ['separate tunnels are not unlinkability'],
    seq_from: 1,
    seq_to: 9,
    code_commit: 'c',
    code_dirty: false,
  };
}

describe('identities', () => {
  it('renders an Identities section from the run identities.json, figures as the file has them', () => {
    const dir = fixture((d) => writeFileSync(join(d, 'identities.json'), JSON.stringify(identitiesFile())));
    try {
      render(<App data={loadRunDir('fixture', dir)} />);
      const sec = screen.getByTestId('identities');
      const t = sec.textContent ?? '';
      expect(t).toContain('measure-a');
      expect(t).toContain('2 of 3'); // the failed echo attempt is counted
      expect(t).toContain('87.106.222.6');
      expect(t).toContain('185.47.253.118');
      expect(t).toContain('21.0 s'); // 18000 + 3000 ms
      expect(t).toMatch(/by exit's own log/);
      expect(t).toMatch(/not access control/);
      expect(t).toMatch(/407/);
      expect(t).toMatch(/PASS/);
      expect(t).not.toMatch(/unlinkable|anonymous/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('renders no Identities section when the run has no identities.json', () => {
    const dir = fixture((d) => rmSync(join(d, 'identities.json'), { force: true }));
    try {
      render(<App data={loadRunDir('fixture', dir)} />);
      expect(screen.queryByTestId('identities')).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
