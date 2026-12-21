import { describe, expect, it } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { App } from './App.tsx';
import { loadLatest, loadRunDir, resolveRunDir } from './data/load.ts';
import { MODES, RUN_FILES } from './data/types.ts';
import { PLACEHOLDER_IP } from './data/ip.ts';

const RUNS = resolve(import.meta.dirname, '../../../runs');
const latest = resolveRunDir(RUNS);

/** A copy of the latest run that a test may change. */
function fixture(mutate: (dir: string) => void): string {
  const dir = mkdtempSync(join(tmpdir(), 'airlock-web-'));
  cpSync(latest.dir, dir, { recursive: true });
  mutate(dir);
  return dir;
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

describe('agent', () => {
  it('renders skipped steps as skipped with the reason', () => {
    // forced in a fixture, so the test holds for a run made with a key too
    const dir = fixture((d) =>
      editJson(d, 'agent.json', (j) => {
        j.steps[0] = { ...j.steps[0], status: 'skipped', reason: 'no key', skipped: 'no key', tx: null };
      }),
    );
    try {
      const data = loadRunDir('fixture', dir);
      render(<App data={data} />);
      const skipped = data.agent!.steps.filter((s) => s.status === 'skipped');
      expect(skipped.length).toBeGreaterThan(0);
      for (const s of skipped) {
        const el = screen.getByTestId(`agent-${s.step}`);
        expect(el.textContent).toMatch(/skipped/i);
        expect(el.textContent).toContain(s.reason!);
        expect(el.querySelector('a[href*="/tx/"]')).toBeNull();
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('renders when agent.json has no transactions, and links a tx only when a hash is present', () => {
    const hash = '0x' + 'ab'.repeat(32);
    const dir = fixture((d) =>
      editJson(d, 'agent.json', (j) => {
        for (const s of j.steps) s.tx = null;
        j.steps.push({ step: 'pay-fixture', status: 'ok', reason: null, tx: hash, chain: 97, ms: 10, flow_ids: [] });
      }),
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
    const empty = fixture((d) => editJson(d, 'agent.json', (j) => { for (const s of j.steps) s.tx = null; }));
    try {
      render(<App data={loadRunDir('fixture', empty)} />);
      expect(screen.getByTestId('agent')).toBeTruthy();
    } finally {
      rmSync(empty, { recursive: true, force: true });
    }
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
        if (a) delete a.recovered_at, delete a.recover_s;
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
