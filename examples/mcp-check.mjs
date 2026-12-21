#!/usr/bin/env node
// Checks an MCP host recipe without the host: reads one of the example
// configurations (examples/claude-code.mcp.json, examples/cursor.mcp.json),
// puts this clone's path in place of /ABSOLUTE/PATH/TO/airlock, starts the
// server's command exactly as a host would (stdio, from another working
// directory), sends `initialize`, `notifications/initialized` and
// `tools/list`, and prints one JSON result. Every line the server writes to
// stdout must be JSON-RPC (a host would choke on anything else).
//
//   node examples/mcp-check.mjs examples/claude-code.mcp.json [out.json]

import { spawn } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const clone = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const [configPath, outPath] = process.argv.slice(2);
if (!configPath) {
  console.error('usage: node examples/mcp-check.mjs <config.json> [out.json]');
  process.exit(64);
}
const config = JSON.parse(readFileSync(configPath, 'utf8').replaceAll('/ABSOLUTE/PATH/TO/airlock', clone));
const [name, server] = Object.entries(config.mcpServers)[0];
const started = Date.now();
const child = spawn(server.command, server.args, { cwd: tmpdir(), env: { ...process.env, ...(server.env ?? {}) }, stdio: ['pipe', 'pipe', 'pipe'] });

const result = {
  config: configPath,
  server: name,
  command: [server.command, ...server.args.map((a) => a.replace(clone, '<clone>'))],
  cwd: '<a temporary directory, not the clone>',
  started: new Date(started).toISOString(),
  stdout_lines: 0,
  non_json_stdout_lines: [],
  initialize: null,
  tools: null,
  error: null,
  ms: null,
};

let buf = '';
const waiting = new Map();
child.stdout.on('data', (d) => {
  buf += d.toString('utf8');
  let nl;
  while ((nl = buf.indexOf('\n')) >= 0) {
    const line = buf.slice(0, nl).trim();
    buf = buf.slice(nl + 1);
    if (!line) continue;
    result.stdout_lines++;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      result.non_json_stdout_lines.push(line.slice(0, 200));
      continue;
    }
    if (msg.id !== undefined && waiting.has(msg.id)) {
      waiting.get(msg.id)(msg);
      waiting.delete(msg.id);
    }
  }
});
let stderrTail = '';
child.stderr.on('data', (d) => {
  stderrTail = (stderrTail + d.toString('utf8')).slice(-2000);
});

function send(msg) {
  child.stdin.write(`${JSON.stringify(msg)}\n`);
}
function call(id, method, params, ms) {
  return new Promise((ok, fail) => {
    const t = setTimeout(() => fail(new Error(`${method}: no answer in ${ms / 1000} s`)), ms);
    waiting.set(id, (m) => {
      clearTimeout(t);
      ok(m);
    });
    send({ jsonrpc: '2.0', id, method, params });
  });
}

try {
  const init = await call(
    1,
    'initialize',
    { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'airlock-mcp-check', version: '1' } },
    240_000,
  );
  if (init.error) throw new Error(`initialize: ${JSON.stringify(init.error)}`);
  result.initialize = { protocolVersion: init.result.protocolVersion, serverInfo: init.result.serverInfo };
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const list = await call(2, 'tools/list', {}, 60_000);
  if (list.error) throw new Error(`tools/list: ${JSON.stringify(list.error)}`);
  result.tools = { count: list.result.tools.length, names: list.result.tools.map((t) => t.name).sort() };
} catch (e) {
  result.error = `${e.message}; stderr: ${stderrTail.split('\n').filter(Boolean).slice(-3).join(' | ')}`;
}
result.ms = Date.now() - started;
child.stdin.end();
const done = new Promise((ok) => child.on('exit', (code) => ok(code)));
const code = await Promise.race([done, new Promise((ok) => setTimeout(() => ok('killed'), 20_000))]);
if (code === 'killed') child.kill('SIGTERM');
result.server_exit = code;
const text = `${JSON.stringify(result, null, 2)}\n`;
if (outPath) writeFileSync(outPath, text);
process.stdout.write(text);
process.exit(result.error || result.non_json_stdout_lines.length ? 1 : 0);
