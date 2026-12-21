// A minimal MCP client over stdio (newline-delimited JSON-RPC 2.0), enough
// to drive the unmodified BNB Chain MCP server: initialize, tools/call.
// The server is a child process; its environment never holds the key unless
// a step passes one on purpose (the Greenfield upload, as PRIVATE_KEY).

import { spawn } from 'node:child_process';
import type { ChildProcessWithoutNullStreams } from 'node:child_process';
import { createInterface } from 'node:readline';

export const MCP_DEFAULT = { cmd: 'node', args: ['/opt/airlock/node_modules/@bnb-chain/mcp/dist/index.js'] };

/** The server the box image pins (box/tools/package-lock.json). */
export const MCP_PACKAGE = { name: '@bnb-chain/mcp', version: '1.6.0' } as const;

/**
 * Versions whose gnfd_create_file cannot work anywhere but on the package's
 * build machine (docs/bnb-stack.md): with one of these pinned, the Greenfield
 * upload is not attempted at all.
 */
export const UPLOAD_BROKEN: ReadonlySet<string> = new Set(['1.6.0']);
export const UPLOAD_BROKEN_REASON = `not attempted: ${MCP_PACKAGE.name} ${MCP_PACKAGE.version} cannot upload a file (its gnfd_create_file looks for a module at a path from the machine that built the package; docs/bnb-stack.md)`;

export interface ToolResult {
  /** The text content, joined. */
  text: string;
  /** The server marked it an error, the text is an error message, or the text is a JSON object whose `status` is "error" or "failed". */
  isError: boolean;
}

/**
 * Judges one tools/call result. The only place an MCP answer is judged (the
 * agent's steps and the latency sampler both go through `callTool`).
 * @bnb-chain/mcp 1.6.0 never sets `isError`: a thrown error comes back as the
 * text "Error <operation>: …", and an operation that fails without throwing
 * (gnfd_create_file, for one) comes back as an ordinary result whose text is
 * `{"status": "error", "message": …}`. All three are failures.
 */
export function judgeToolResult(r: { content?: Array<{ type: string; text?: string }>; isError?: boolean }): ToolResult {
  const text = (r.content ?? []).map((c) => c.text ?? '').join('\n');
  let status: unknown = null;
  try {
    const v = JSON.parse(text) as unknown;
    if (v && typeof v === 'object' && !Array.isArray(v)) status = (v as { status?: unknown }).status;
  } catch {
    // not JSON
  }
  const statusFailed = typeof status === 'string' && /^(error|failed|failure)$/i.test(status);
  return { text, isError: Boolean(r.isError) || /^\s*(error|failed)\b/i.test(text) || statusFailed };
}

export class McpClient {
  private child: ChildProcessWithoutNullStreams;
  private next = 1;
  private pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  private errTail = '';
  private exited: string | null = null;

  constructor(cmd: { cmd: string; args: string[] }, env: Record<string, string>) {
    this.child = spawn(cmd.cmd, cmd.args, { env, stdio: ['pipe', 'pipe', 'pipe'] });
    createInterface({ input: this.child.stdout }).on('line', (l) => this.onLine(l));
    this.child.stderr.on('data', (b: Buffer) => {
      this.errTail = (this.errTail + b.toString()).slice(-2000);
    });
    this.child.on('exit', (code, sig) => {
      this.exited = `the MCP server exited (${sig ?? code})`;
      for (const p of this.pending.values()) p.reject(new Error(this.exited));
      this.pending.clear();
    });
    this.child.stdin.on('error', () => {});
  }

  private onLine(l: string): void {
    let m: { id?: number; result?: unknown; error?: { message?: string } };
    try {
      m = JSON.parse(l) as typeof m;
    } catch {
      return;
    }
    if (typeof m.id !== 'number') return;
    const p = this.pending.get(m.id);
    if (!p) return;
    this.pending.delete(m.id);
    if (m.error) p.reject(new Error(m.error.message ?? 'MCP error'));
    else p.resolve(m.result);
  }

  request(method: string, params: unknown, signal?: AbortSignal): Promise<unknown> {
    if (this.exited) return Promise.reject(new Error(this.exited));
    const id = this.next++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      signal?.addEventListener('abort', () => {
        // The answer, if it ever comes, is dropped; the server goes on.
        this.pending.delete(id);
        reject(signal.reason instanceof Error ? signal.reason : new Error('aborted'));
      });
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  notify(method: string, params?: unknown): void {
    this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method, ...(params === undefined ? {} : { params }) })}\n`);
  }

  async initialize(signal?: AbortSignal): Promise<{ serverInfo?: { name?: string; version?: string }; protocolVersion?: string }> {
    const r = (await this.request(
      'initialize',
      { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'airlock-agent', version: '0.1.0' } },
      signal,
    )) as {
      serverInfo?: { name?: string; version?: string };
      protocolVersion?: string;
    };
    this.notify('notifications/initialized');
    return r;
  }

  async callTool(name: string, args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolResult> {
    const r = (await this.request('tools/call', { name, arguments: args }, signal)) as { content?: Array<{ type: string; text?: string }>; isError?: boolean };
    return judgeToolResult(r);
  }

  stderr(): string {
    return this.errTail;
  }

  close(): void {
    this.child.stdin.end();
    this.child.kill('SIGTERM');
  }
}
