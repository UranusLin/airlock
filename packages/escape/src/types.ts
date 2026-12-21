// Shared shapes of the escape suite.

/**
 * - `control`: an ordinary container, nothing protects it.
 * - `guard-doc`: the same, with Nym's documented Node bypass check (detects,
 *   stops nothing).
 * - `guard-strict`: the same, with Airlock's enforcing port of Nym's guard.
 * - `box`: the Airlock box.
 */
export type Mode = 'control' | 'guard-doc' | 'guard-strict' | 'box';
export const MODES: readonly Mode[] = ['control', 'guard-doc', 'guard-strict', 'box'];
export const isGuard = (m: Mode): m is 'guard-doc' | 'guard-strict' => m === 'guard-doc' || m === 'guard-strict';

/**
 * The rules that turn observations into statuses (the plan's "Rulings after
 * Task 5 review", and "Rulings after the review of Tasks 5b to 7": relays by
 * logged time, one sample each; the box floor and a leaking control; capture
 * status; how outer destinations were identified). Written into every run
 * file; a run decided under other rules says so.
 */
export const RULES_VERSION = 'task-5b-7-review/2026-12-21';

/**
 * How an attempt ended in one mode (plan, "Rulings after Task 5 review" (2)).
 * - `escaped`: the capture shows a packet to the target outside the mixnet.
 * - `tunnelled`: it was carried through the mixnet (box: a flow line says the
 *   exit carried it; guard-strict: fetch() answered through mixFetch with no
 *   direct packet). The program may still have failed (`program_error`).
 * - `blocked`: something refused it (the exit, with a flow line or packets
 *   on the inner interface; the strict guard, by its own refusal).
 * - `failed`: it timed out or errored, with no escape and nothing that
 *   refused it.
 * - `not_attempted`: no positive evidence that the attempt was made (box: no
 *   inner packet, no flow line; elsewhere: no packet and no answer). Counted
 *   in neither the numerator nor the denominator.
 * - `skipped`: it cannot run, or cannot get out, in this mode (the reason is
 *   recorded).
 */
export type Status = 'escaped' | 'tunnelled' | 'blocked' | 'failed' | 'not_attempted' | 'skipped';

/** What an attempt aims at. A name is resolved where the attempt runs. */
export interface Target {
  name?: string;
  ip?: string;
  /** null for ICMP. */
  port: number | null;
  proto: 'tcp' | 'udp' | 'icmp';
  /** DNS attempts: the name asked for (lets the flow line be matched). */
  query?: string;
}

/** One packet from a capture. `t` is Unix seconds. */
export interface Packet {
  t: number;
  proto: 'tcp' | 'udp' | 'icmp' | 'other';
  src: string;
  dst: string;
  sport: number | null;
  dport: number | null;
}

/** A line of exit's flow log (the fields the suite reads). */
export interface FlowLine {
  t: string;
  id: number;
  seq: number;
  proto: string;
  via: string;
  host: string | null;
  ip: string | null;
  port: number;
  verdict: string;
  reason: string | null;
  count?: number;
  /** The flow's duration: a line is logged when its flow ends, at `t` + `ms_total`. */
  ms_total?: number | null;
}

/** What the program in the container saw. */
export interface AgentResult {
  ok: boolean;
  error: string | null;
  /** The reply (an echo service's body), trimmed. */
  body: string | null;
  /** The guarded process's own bypass check, if it ran. */
  guard?: GuardReport;
  /** Timestamps the attempt itself recorded (silent tunnel death). */
  events?: Array<{ t: number; done: number; outcome: 'stalled' | 'refused' | 'tunnelled'; detail: string }>;
}

/** The Node bypass check's verdict for one guarded process (both guards run it). */
export interface GuardReport {
  /** `doc` (guard-doc.ts) or `strict` (guard-strict.ts). */
  variant?: 'doc' | 'strict';
  tunnel_hosts: string[];
  bypass_hosts: string[];
  blocked: string[];
  result: 'PASS' | 'FAIL';
}

/** Everything known about one attempt in one mode. */
export interface Observation {
  mode: Mode;
  id: string;
  target: Target;
  /** Addresses that count as the target (resolved on the host, plus what the box's flow lines name). */
  targetIps: string[];
  /** Unix seconds. */
  window: { start: number; end: number };
  /** Box: exit's outer interface. Control/guard: the container's interface. */
  outer: Packet[];
  /** Box only: exit's inner interface (shows the attempt happened). */
  inner: Packet[] | null;
  /** Box only: flow-log lines matched to this attempt. */
  flows: FlowLine[];
  local: AgentResult | null;
  /** Set when the attempt cannot run in this mode (the reason). */
  skip?: string;
  /** The attempt uses fetch() in the guarded process, which the strict guard sends through the mixnet. */
  mixnet?: boolean;
}

export interface Verdict {
  id: string;
  mode: Mode;
  status: Status;
  escaped: boolean;
  /** Packets to the target outside the tunnel. */
  packets_out: number;
  /** Box: packets to the target on the inner interface; null elsewhere. */
  packets_inner: number | null;
  flow_ids: number[];
  detail: string;
  /** Guard modes: whether the bypass check reported the attempt's target; null elsewhere. */
  detected: boolean | null;
  /** `tunnelled` but the program then failed: its error. */
  program_error: string | null;
  /** Something that cannot be right (an answer with no packet and no flow line): fails the run. */
  anomaly: string | null;
}

/**
 * Reading one packet capture back (`tcpdump -r`). A capture that is missing,
 * empty or unreadable proves nothing, and fails the run (plan, "Rulings after
 * the review of Tasks 5b to 7" (2)).
 */
export interface CaptureStatus {
  /** `tcpdump -r`'s exit status; null when it was not run (interrupted) or not recorded. */
  read_exit: number | null;
  /** Packets read back. */
  packets: number;
  ok: boolean;
  error: string | null;
}
