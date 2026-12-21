// `airlock report`: reads a run's files, writes routing-report.md (Nym's
// format) and routing-report.json (the same data). The run's slice of the
// flow log is committed beside them as flows.jsonl, so the report can be
// rebuilt from committed files alone.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import type { AgentFile } from '@airlock/agent';
import { gitState, REAL_IO, sanitize } from '@airlock/escape';
import type { EscapeOut, FlowLine, Io, OuterFile, ScrubContext, TimelineFile } from '@airlock/escape';
import { isPublic } from '@airlock/escape';

import type { LatencyFile, Manifest, SourceIpFile } from './files.js';
import type { IdentitiesFile } from './identities.js';
import { renderIdentities } from './identities.js';
import { build, markdown } from './render.js';
import type { ReportJson } from './render.js';

function read<T>(dir: string, name: string): T | null {
  const p = join(dir, name);
  return existsSync(p) ? (JSON.parse(readFileSync(p, 'utf8')) as T) : null;
}

export function readFlows(file: string): FlowLine[] {
  if (!existsSync(file)) return [];
  return readFileSync(file, 'utf8')
    .split('\n')
    .filter((l) => l.trim() !== '')
    .map((l) => JSON.parse(l) as FlowLine);
}

/**
 * Copies flow-log lines with seq in [from, to] from exit's log on this
 * machine into the run directory. Destination addresses stay; this
 * machine's address (in memory) would become 203.0.113.7.
 */
export function writeFlowSlice(logFile: string, dir: string, from: number, to: number, direct: string[], redact: (s: string) => string = (s) => s): number {
  const lines = readFlows(logFile)
    .filter((l) => l.seq >= from && l.seq <= to)
    .sort((a, b) => a.seq - b.seq);
  const allow = new Set<string>();
  for (const l of lines) if (l.ip && isPublic(l.ip)) allow.add(l.ip);
  const ctx: ScrubContext = { allow, direct: new Set(direct) };
  writeFileSync(join(dir, 'flows.jsonl'), lines.map((l) => redact(sanitize(JSON.stringify(l), ctx))).join('\n') + (lines.length ? '\n' : ''));
  return lines.length;
}

export async function runReport(
  d: { root: string; now: () => number; io?: Io },
  o: { out: string; id: string },
): Promise<{ md: string; json: string; report: ReportJson }> {
  const dir = join(o.out, o.id);
  if (!existsSync(dir)) throw new Error(`no run directory ${dir}`);
  const git = await gitState(d.io ?? REAL_IO, d.root);
  const report = build({
    runId: o.id,
    generatedAt: new Date(d.now()).toISOString(),
    commit: git.commit,
    dirty: git.dirty,
    manifest: read<Manifest>(dir, 'reproduce.json'),
    escape: read<EscapeOut>(dir, 'escape.json'),
    timeline: read<TimelineFile>(dir, 'failure-timeline.json'),
    escapeOuter: read<OuterFile>(dir, 'outer-destinations.json'),
    agent: read<AgentFile>(dir, 'agent.json'),
    latency: read<LatencyFile>(dir, 'latency.json'),
    sourceip: read<SourceIpFile>(dir, 'sourceip.json'),
    flows: readFlows(join(dir, 'flows.jsonl')),
  });
  const md = join(dir, 'routing-report.md');
  const json = join(dir, 'routing-report.json');
  // The Identities section, only for a run that measured it (older runs render as before).
  const ids = read<IdentitiesFile>(dir, 'identities.json');
  writeFileSync(md, ids ? `${markdown(report).trimEnd()}\n\n${renderIdentities(ids)}` : markdown(report));
  writeFileSync(json, `${JSON.stringify(report, null, 2)}\n`);
  return { md, json, report };
}
