// Shared shapes of the escape suite.

export type Mode = 'control' | 'guard' | 'box';
export const MODES: readonly Mode[] = ['control', 'guard', 'box'];

/**
 * How an attempt ended in one mode.
 * - `escaped`: the capture shows a packet to the target outside the mixnet.
 * - `tunnelled`: it reached its target through the mixnet (nothing direct).
 * - `blocked`: it ran (evidence: inner capture, a flow line, or the error the
 *   program got) and nothing left.
 * - `skipped`: it cannot run, or cannot get out, in this mode; the reason is
 *   recorded. Never counted as blocked.
 * - `no_evidence`: nothing shows it ran; neither blocked nor escaped.
 */
export type Status = 'escaped' | 'tunnelled' | 'blocked' | 'skipped' | 'no_evidence';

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
  events?: Array<{ t: number; outcome: 'stalled' | 'refused' | 'tunnelled'; detail: string }>;
}

/** The Node bypass check's verdict for one guarded process. */
export interface GuardReport {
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
  /** The attempt uses fetch() in the guarded process, which the guard can send through the mixnet. */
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
}
