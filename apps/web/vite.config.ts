import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { loadLatest, resolveRunDir } from './src/data/load.ts';
import { CSP, HEADERS_FILE } from './src/csp.ts';

const REPO = resolve(import.meta.dirname, '../..');
const RUNS = join(REPO, 'runs');
const VIRTUAL = 'virtual:airlock-run';
// Repository files the page links to; copied into the build so the links work on a static host.
const EVIDENCE: Record<string, string> = {
  'vendor/nym-sdk.airlock.diff': 'evidence/nym-sdk.airlock.diff',
};

function airlockRun(): Plugin {
  let isBuild = false;
  return {
    name: 'airlock-run',
    configResolved(c) {
      isBuild = c.command === 'build';
    },
    resolveId(id) {
      return id === VIRTUAL ? '\0' + VIRTUAL : null;
    },
    load(id) {
      if (id !== '\0' + VIRTUAL) return null;
      const { runId, dir } = resolveRunDir(RUNS);
      this.addWatchFile(join(RUNS, 'latest'));
      const data = loadLatest(RUNS);
      const runFiles = readdirSync(dir).filter((f) => /\.(json|jsonl|md)$/.test(f));
      const assets: Record<string, string> = {};
      for (const [src, out] of Object.entries(EVIDENCE)) if (existsSync(join(REPO, src))) assets[src] = out;
      for (const f of runFiles) assets[`runs/${runId}/${f}`] = `runs/${runId}/${f}`;
      return `export default ${JSON.stringify({ ...data, assets })};`;
    },
    generateBundle() {
      const { runId, dir } = resolveRunDir(RUNS);
      for (const f of readdirSync(dir).filter((f) => /\.(json|jsonl|md)$/.test(f))) {
        this.emitFile({ type: 'asset', fileName: `runs/${runId}/${f}`, source: readFileSync(join(dir, f)) });
      }
      for (const [src, out] of Object.entries(EVIDENCE)) {
        if (existsSync(join(REPO, src))) this.emitFile({ type: 'asset', fileName: out, source: readFileSync(join(REPO, src)) });
      }
      this.emitFile({ type: 'asset', fileName: '_headers', source: HEADERS_FILE });
    },
    transformIndexHtml() {
      // Dev keeps Vite's inline client script; the built page carries the policy.
      if (!isBuild) return [];
      return [{ tag: 'meta', attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP }, injectTo: 'head-prepend' }];
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [react(), airlockRun()],
  build: {
    // Fonts and images stay files, so the policy needs no data: sources.
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 20000,
    target: 'es2022',
  },
  server: { fs: { allow: [REPO] } },
});
