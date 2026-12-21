import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { HEADERS_FILE } from './csp.ts';

// vercel.json (repository root) carries a hand copy of the headers that
// csp.ts generates into _headers; this keeps the two identical.

type VercelHeader = { key: string; value: string };
type VercelConfig = {
  buildCommand: string;
  outputDirectory: string;
  headers: { source: string; headers: VercelHeader[] }[];
};

const vercel = JSON.parse(readFileSync(resolve(import.meta.dirname, '../../../vercel.json'), 'utf8')) as VercelConfig;

function fromHeadersFile(text: string): VercelHeader[] {
  return text
    .split('\n')
    .slice(1)
    .map((l) => l.trim())
    .filter((l) => l !== '')
    .map((l) => {
      const at = l.indexOf(': ');
      return { key: l.slice(0, at), value: l.slice(at + 2) };
    });
}

describe('vercel.json', () => {
  it('builds the page into apps/web/dist', () => {
    expect(vercel.buildCommand).toBe('pnpm --filter @airlock/web build');
    expect(vercel.outputDirectory).toBe('apps/web/dist');
  });

  it('serves exactly the headers of _headers, on every path', () => {
    expect(HEADERS_FILE.split('\n')[0]).toBe('/*');
    expect(vercel.headers).toHaveLength(1);
    expect(vercel.headers[0]!.source).toBe('/(.*)');
    expect(vercel.headers[0]!.headers).toEqual(fromHeadersFile(HEADERS_FILE));
  });

  it('keeps the policy as csp.ts defines it', () => {
    const csp = vercel.headers[0]!.headers.find((h) => h.key === 'Content-Security-Policy')!.value;
    expect(csp).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(csp).toMatch(/connect-src 'self' wss: /);
    expect(csp).toContain("frame-ancestors 'none'");
  });
});
