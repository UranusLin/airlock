import { expect, test } from '@playwright/test';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { findIpv4 } from '../src/data/ip.ts';
import { resolveRunDir } from '../src/data/load.ts';

const DIST = resolve(import.meta.dirname, '../dist');
const RUNS = resolve(import.meta.dirname, '../../../runs');

// Strings in the bundled Nym client that look like IPv4 addresses and are not
// addresses of any machine: listed by name so a new one fails the test.
const LIBRARY_EXCEPTIONS = new Set<string>([]);

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? files(p) : [p];
  });
}

test('the build is of the run runs/latest points at', () => {
  const { runId, dir } = resolveRunDir(RUNS);
  const built = join(DIST, 'runs', runId, 'escape.json');
  expect(existsSync(built), `dist has no runs/${runId}: rebuild`).toBe(true);
  expect(readFileSync(built, 'utf8')).toBe(readFileSync(join(dir, 'escape.json'), 'utf8'));
});

test('the built page shows no IPv4 address that is not in the run files', () => {
  const { dir } = resolveRunDir(RUNS);
  const allowed = new Set<string>();
  for (const f of readdirSync(dir)) {
    const p = join(dir, f);
    if (statSync(p).isFile()) for (const ip of findIpv4(readFileSync(p, 'utf8'))) allowed.add(ip);
  }
  const text = files(DIST).filter((p) => /\.(html|js|css|json|jsonl|md|diff|txt)$/.test(p) || p.endsWith('_headers'));
  expect(text.some((p) => p.endsWith('index.html'))).toBe(true);
  const strays: string[] = [];
  let seen = 0;
  for (const p of text) {
    for (const ip of findIpv4(readFileSync(p, 'utf8'))) {
      seen += 1;
      if (!allowed.has(ip) && !LIBRARY_EXCEPTIONS.has(ip)) strays.push(`${p.slice(DIST.length + 1)}: ${ip}`);
    }
  }
  // the scan is not vacuous: the page's own data carries addresses from the run
  expect(seen).toBeGreaterThan(0);
  const main = text
    .filter((p) => /assets\/index-.*\.js$/.test(p))
    .map((p) => readFileSync(p, 'utf8'))
    .join('');
  expect(main).toContain('203.0.113.7');
  expect(strays).toEqual([]);
});
