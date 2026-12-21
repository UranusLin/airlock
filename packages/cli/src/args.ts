// Command-line parsing for `airlock`. No library: the grammar is small and
// the errors should name the exact flag.

/** Where `airlock run` runs the command. */
export type Mode = 'box' | 'control' | 'guard-doc' | 'guard-strict';

/** The escape suite's modes, in the order they run. */
export const ESCAPE_MODES = ['control', 'guard-doc', 'guard-strict', 'box'] as const;
export type EscapeMode = (typeof ESCAPE_MODES)[number];

export type Command =
  | { kind: 'help' }
  | { kind: 'up'; build: boolean; ipr?: string }
  | { kind: 'down' }
  | { kind: 'status' }
  | { kind: 'flows'; since: number; follow: boolean }
  | { kind: 'run'; mode: Mode; argv: string[]; identity?: string }
  | { kind: 'escape'; modes: EscapeMode[]; out: string; samples: number }
  | { kind: 'redecide'; id: string; out: string }
  | { kind: 'agent'; out: string; id?: string; steps?: AgentStep[]; redecide?: boolean }
  | { kind: 'measure'; out: string; id?: string; want: number; cap: number; only?: 'identities' }
  | { kind: 'report'; out: string; id?: string }
  | { kind: 'reproduce'; out: string; id?: string; from?: ReproduceStage; samples: number }
  | {
      kind: 'survey';
      builds: number;
      watchS: number;
      everyS: number;
      ipr?: string;
      out: string;
      keep: boolean;
    };

/** The agent's steps, in the order they run. */
export const AGENT_STEPS = ['identity', 'mcp-reads', 'subscribe', 'pay', 'evidence'] as const;
export type AgentStep = (typeof AGENT_STEPS)[number];

/** `airlock reproduce` stages, in order. */
export const REPRODUCE_STAGES = ['up', 'escape', 'agent', 'measure', 'report', 'evidence', 'down'] as const;
export type ReproduceStage = (typeof REPRODUCE_STAGES)[number];

export class UsageError extends Error {}

const RUN_ID = /^[0-9A-Za-z][0-9A-Za-z._-]*$/;
function runId(flag: string, v: string | undefined): string {
  const id = value(flag, v);
  if (!RUN_ID.test(id)) throw new UsageError(`${flag} needs a run id (a directory name under the output directory), not ${id}`);
  return id;
}

export const USAGE = `usage: airlock <command>

  up [--build] [--ipr <address>]   start exit, wait until the tunnel is ready, print the setup time
  down                              stop and remove the containers
  status                            print exit's /state
  flows [--since <seq>] [--follow]  print flow-log lines after a seq cursor
  run [--control|--guard doc|--guard strict] -- <cmd...>
                                    run a command once in the box (default), in the
                                    control container (NOT tunnelled), or in a guard container
                                    (NOT tunnelled; doc: Nym's documented Node bypass check,
                                    detects only; strict: Airlock's enforcing port of the guard)
  run --identity <label> -- <cmd...>
                                    run in the box on identity <label>'s own tunnel (also
                                    AIRLOCK_IDENTITY): waits until that tunnel is ready; while the box
                                    runs, requests from it that name no identity are refused; the box
                                    gets proxy settings for it and no default route. A label, not
                                    access control (docs/exit.md)
  escape [--modes control,guard-doc,guard-strict,box] [--samples <n>] [--out <dir>]
                                    run the escape suite in each mode, decided by packet capture;
                                    writes runs/<id>/escape.json, observations.json and, for the box,
                                    outer-destinations.json and failure-timeline.json (n samples, default 3)
  escape --redecide <id> [--out <dir>]
                                    rebuild a run's verdicts from its committed observations.json
  agent --redecide <id> [--out <dir>]
                                    re-match a run's agent steps to its committed flows.jsonl
                                    (agent.json marked reassembled)
  agent [--run <id>] [--steps identity,mcp-reads,subscribe,pay,evidence] [--out <dir>]
                                    run the BNB testnet agent in the box (deterministic, no LLM); writes
                                    runs/<id>/agent.json. Signing steps need AIRLOCK_AGENT_PK in the
                                    environment (passed to the box by name; never logged) and are
                                    skipped ("no key") without it
  measure [--run <id>] [--want <n>] [--cap <n>] [--out <dir>]
                                    latency of each flow through the box (mixnet) and in the control
                                    container (direct) until n successes (default 20, at most --cap 60
                                    attempts), and the echo service's view of both paths; writes
                                    runs/<id>/latency.json and sourceip.json (only 203.0.113.7 is written
                                    for the direct address); then the identities check (below)
  measure --identities [--run <id>] [--out <dir>]
                                    only the identities check: two identities, each on its own tunnel,
                                    ask an echo service and a BSC testnet RPC host; writes
                                    runs/<id>/identities.json and identities.md
  report [--run <id>] [--out <dir>]
                                    the routing report in Nym's format from a run's files: writes
                                    runs/<id>/routing-report.md and routing-report.json (default run:
                                    runs/latest)
  reproduce [--from <stage> --run <id>] [--samples <n>] [--out <dir>]
                                    up, escape (all modes), agent, measure, report, evidence (with a
                                    key), down, into one runs/<id>/; updates runs/latest. Resumable:
                                    --from up|escape|agent|measure|report|evidence|down --run <id>
  survey [--builds <n>] [--watch <s>] [--every <s>] [--ipr <address>] [--out <dir>] [--keep]
                                    build tunnels one after another and record how long each lasts

The exit is pinned with --ipr or AIRLOCK_IPR; a pinned exit that is offline fails, never falls back.

Exit codes: a command run in a container passes its own code through (128+n if
signal n ended it); 64 usage; 70 Docker failed before the command started;
75 exit not ready; 128+n airlock interrupted by signal n; 1 other errors.`;

function int(flag: string, v: string | undefined, min: number): number {
  if (v === undefined || !/^\d+$/.test(v)) {
    throw new UsageError(`${flag} needs a whole number`);
  }
  const n = Number(v);
  if (n < min) {
    throw new UsageError(`${flag} must be at least ${min}`);
  }
  return n;
}

/** An identity label: [a-z0-9_-]{1,32} (exit refuses anything else). */
export const IDENTITY_LABEL = /^[a-z0-9_-]{1,32}$/;

export function label(v: string): string {
  if (!IDENTITY_LABEL.test(v) || v === 'default') {
    throw new UsageError(
      `--identity needs a label of 1 to 32 characters from a-z, 0-9, _ and - (not "default", which is the default tunnel), not ${JSON.stringify(v)}`,
    );
  }
  return v;
}

function value(flag: string, v: string | undefined): string {
  if (v === undefined || v === '' || v.startsWith('--')) {
    throw new UsageError(`${flag} needs a value`);
  }
  return v;
}

export function parseArgs(argv: string[]): Command {
  const [cmd, ...rest] = argv;
  switch (cmd) {
    case undefined:
    case 'help':
    case '--help':
    case '-h':
      return { kind: 'help' };
    case 'up': {
      let build = false;
      let ipr: string | undefined;
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === '--build') build = true;
        else if (a === '--ipr') ipr = value(a, rest[++i]);
        else throw new UsageError(`up: unknown argument ${a}`);
      }
      return ipr === undefined ? { kind: 'up', build } : { kind: 'up', build, ipr };
    }
    case 'down':
    case 'status':
      if (rest.length > 0) throw new UsageError(`${cmd}: unexpected argument ${rest[0]}`);
      return { kind: cmd };
    case 'flows': {
      let since = 0;
      let follow = false;
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === '--since') since = int(a, rest[++i], 0);
        else if (a === '--follow' || a === '-f') follow = true;
        else throw new UsageError(`flows: unknown argument ${a}`);
      }
      return { kind: 'flows', since, follow };
    }
    case 'run': {
      const sep = rest.indexOf('--');
      if (sep < 0) throw new UsageError('run: put the command after --, e.g. airlock run -- curl -s https://api.ipify.org');
      const flags = rest.slice(0, sep);
      const command = rest.slice(sep + 1);
      if (command.length === 0) throw new UsageError('run: no command after --');
      const modes: Mode[] = [];
      let identity: string | undefined;
      for (let i = 0; i < flags.length; i++) {
        const f = flags[i];
        if (f === '--identity') identity = label(value(f, flags[++i]));
        else if (f === '--control') modes.push('control');
        else if (f === '--guard') {
          const v = flags[++i];
          if (v !== 'doc' && v !== 'strict') throw new UsageError('run: --guard needs doc or strict');
          modes.push(v === 'doc' ? 'guard-doc' : 'guard-strict');
        } else throw new UsageError(`run: unknown argument ${f}`);
      }
      if (modes.length > 1) throw new UsageError('run: choose one of --control, --guard doc, --guard strict');
      if (identity !== undefined && modes.length > 0) throw new UsageError('run: --identity is for the box only (the other modes are not tunnelled)');
      return identity === undefined ? { kind: 'run', mode: modes[0] ?? 'box', argv: command } : { kind: 'run', mode: 'box', argv: command, identity };
    }
    case 'escape': {
      const all = ESCAPE_MODES;
      let modes: EscapeMode[] = [...all];
      let out = 'runs';
      let samples = 3;
      let redecide: string | undefined;
      let other = false;
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === '--modes') {
          other = true;
          const want = value(a, rest[++i])
            .split(',')
            .map((m) => m.trim());
          for (const m of want) if (!(all as readonly string[]).includes(m)) throw new UsageError(`escape: unknown mode ${m} (${all.join(', ')})`);
          modes = all.filter((m) => want.includes(m));
        } else if (a === '--samples') {
          other = true;
          samples = int(a, rest[++i], 1);
        } else if (a === '--redecide') {
          redecide = value(a, rest[++i]);
          if (!/^[0-9A-Za-z][0-9A-Za-z._-]*$/.test(redecide))
            throw new UsageError(`escape: --redecide needs a run id (a directory name under the output directory), not ${redecide}`);
        } else if (a === '--out') out = value(a, rest[++i]);
        else throw new UsageError(`escape: unknown argument ${a}`);
      }
      if (redecide !== undefined) {
        if (other) throw new UsageError('escape: --redecide takes no other option than --out');
        return { kind: 'redecide', id: redecide, out };
      }
      return { kind: 'escape', modes, out, samples };
    }
    case 'agent': {
      let out = 'runs';
      let id: string | undefined;
      let steps: AgentStep[] | undefined;
      let redecide = false;
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === '--run') id = runId(a, rest[++i]);
        else if (a === '--redecide') {
          id = runId(a, rest[++i]);
          redecide = true;
        } else if (a === '--out') out = value(a, rest[++i]);
        else if (a === '--steps') {
          const want = value(a, rest[++i])
            .split(',')
            .map((x) => x.trim());
          for (const w of want)
            if (!(AGENT_STEPS as readonly string[]).includes(w)) throw new UsageError(`agent: unknown step ${w} (${AGENT_STEPS.join(', ')})`);
          steps = AGENT_STEPS.filter((x) => want.includes(x));
        } else throw new UsageError(`agent: unknown argument ${a}`);
      }
      if (redecide && steps !== undefined) throw new UsageError('agent: --redecide takes no --steps');
      return { kind: 'agent', out, ...(id === undefined ? {} : { id }), ...(steps === undefined ? {} : { steps }), ...(redecide ? { redecide } : {}) };
    }
    case 'measure':
    case 'report':
    case 'reproduce': {
      let out = 'runs';
      let id: string | undefined;
      let want = 20;
      let cap = 60;
      let samples = 3;
      let from: ReproduceStage | undefined;
      let only: 'identities' | undefined;
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === '--run') id = runId(a, rest[++i]);
        else if (cmd === 'measure' && a === '--identities') only = 'identities';
        else if (a === '--out') out = value(a, rest[++i]);
        else if (cmd === 'measure' && a === '--want') want = int(a, rest[++i], 1);
        else if (cmd === 'measure' && a === '--cap') cap = int(a, rest[++i], 1);
        else if (cmd === 'reproduce' && a === '--samples') samples = int(a, rest[++i], 1);
        else if (cmd === 'reproduce' && a === '--from') {
          const v = value(a, rest[++i]);
          if (!(REPRODUCE_STAGES as readonly string[]).includes(v)) throw new UsageError(`reproduce: unknown stage ${v} (${REPRODUCE_STAGES.join(', ')})`);
          from = v as ReproduceStage;
        } else throw new UsageError(`${cmd}: unknown argument ${a}`);
      }
      const idPart = id === undefined ? {} : { id };
      if (cmd === 'measure') {
        if (cap < want) throw new UsageError('measure: --cap must be at least --want');
        return { kind: 'measure', out, want, cap, ...idPart, ...(only ? { only } : {}) };
      }
      if (cmd === 'report') return { kind: 'report', out, ...idPart };
      if (from !== undefined && id === undefined) throw new UsageError('reproduce: --from needs --run <id> (the run to resume)');
      return { kind: 'reproduce', out, samples, ...idPart, ...(from === undefined ? {} : { from }) };
    }
    case 'survey': {
      let builds = 10;
      let watchS = 180;
      let everyS = 10;
      let ipr: string | undefined;
      let out = 'runs';
      let keep = false;
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === '--builds') builds = int(a, rest[++i], 1);
        else if (a === '--watch') watchS = int(a, rest[++i], 1);
        else if (a === '--every') everyS = int(a, rest[++i], 1);
        else if (a === '--ipr') ipr = value(a, rest[++i]);
        else if (a === '--out') out = value(a, rest[++i]);
        else if (a === '--keep') keep = true;
        else throw new UsageError(`survey: unknown argument ${a}`);
      }
      const base = { kind: 'survey' as const, builds, watchS, everyS, out, keep };
      return ipr === undefined ? base : { ...base, ipr };
    }
    default:
      throw new UsageError(`unknown command ${cmd}`);
  }
}
