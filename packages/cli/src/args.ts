// Command-line parsing for `airlock`. No library: the grammar is small and
// the errors should name the exact flag.

/** Where `airlock run` runs the command. */
export type Mode = 'box' | 'control' | 'guard';

export type Command =
  | { kind: 'help' }
  | { kind: 'up'; build: boolean; ipr?: string }
  | { kind: 'down' }
  | { kind: 'status' }
  | { kind: 'flows'; since: number; follow: boolean }
  | { kind: 'run'; mode: Mode; argv: string[] }
  | { kind: 'escape'; modes: Array<'control' | 'guard' | 'box'>; out: string }
  | {
      kind: 'survey';
      builds: number;
      watchS: number;
      everyS: number;
      ipr?: string;
      out: string;
      keep: boolean;
    };

export class UsageError extends Error {}

export const USAGE = `usage: airlock <command>

  up [--build] [--ipr <address>]   start exit, wait until the tunnel is ready, print the setup time
  down                              stop and remove the containers
  status                            print exit's /state
  flows [--since <seq>] [--follow]  print flow-log lines after a seq cursor
  run [--control|--guard] -- <cmd...>
                                    run a command once in the box (default), in the
                                    control container (NOT tunnelled), or in the guard container
  escape [--modes control,guard,box] [--out <dir>]
                                    run the escape suite in each mode, decided by packet capture;
                                    writes runs/<id>/escape.json (and failure-timeline.json for the box)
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
      for (const f of flags) {
        if (f === '--control') modes.push('control');
        else if (f === '--guard') modes.push('guard');
        else throw new UsageError(`run: unknown argument ${f}`);
      }
      if (modes.length > 1) throw new UsageError('run: choose one of --control, --guard');
      return { kind: 'run', mode: modes[0] ?? 'box', argv: command };
    }
    case 'escape': {
      const all = ['control', 'guard', 'box'] as const;
      let modes: Array<(typeof all)[number]> = [...all];
      let out = 'runs';
      for (let i = 0; i < rest.length; i++) {
        const a = rest[i];
        if (a === '--modes') {
          const want = value(a, rest[++i]).split(',').map((m) => m.trim());
          for (const m of want) if (!(all as readonly string[]).includes(m)) throw new UsageError(`escape: unknown mode ${m} (control, guard, box)`);
          modes = all.filter((m) => want.includes(m));
        } else if (a === '--out') out = value(a, rest[++i]);
        else throw new UsageError(`escape: unknown argument ${a}`);
      }
      return { kind: 'escape', modes, out };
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
