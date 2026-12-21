// The trimmed view of one run that the page renders. Built at build time from
// runs/<id>/*.json by load.ts; every field the page shows comes from there.
// Optional files load as null and their sections say the file is missing.

export const MODES = ['control', 'guard-doc', 'guard-strict', 'box'] as const;
export type ModeId = (typeof MODES)[number];

export const RUN_FILES = [
  'escape.json',
  'observations.json',
  'failure-timeline.json',
  'outer-destinations.json',
  'routing-report.json',
  'latency.json',
  'agent.json',
  'sourceip.json',
  'reproduce.json',
  'identities.json',
] as const;
export type RunFile = (typeof RUN_FILES)[number];

export type Status = 'escaped' | 'tunnelled' | 'blocked' | 'failed' | 'not_attempted' | 'skipped' | 'unknown';

export interface ModeSummary {
  escaped: number;
  attempted: number;
  tunnelled: number | null;
  blocked: number | null;
  failed: number | null;
  not_attempted: number | null;
  skipped: number | null;
  detected: number | null;
}

export interface FlowLine {
  t: string | null;
  id: number | null;
  proto: string | null;
  host: string | null;
  ip: string | null;
  port: number | null;
  verdict: string | null;
  reason: string | null;
  bytes_up: number | null;
  bytes_down: number | null;
  ms_total: number | null;
}

export interface PacketGroup {
  dst: string;
  port: number | null;
  proto: string;
  packets: number;
}

export interface Evidence {
  /** where the capture was taken, from escape.json "capture" */
  capture: string | null;
  packetsOut: number | null;
  packetsInner: number | null;
  /** packets to the attempt's target in its window, outer side (escape) */
  outer: PacketGroup[];
  /** box only: packets that reached exit's inner interface in the window */
  inner: PacketGroup[];
  flowLines: FlowLine[];
  moreFlowLines: number;
  window: { start: number; end: number } | null;
  programOk: boolean | null;
  programError: string | null;
}

export interface Cell {
  status: Status;
  detected: boolean | null;
  seenIp: string | null;
  detail: string;
  programError: string | null;
  retries: number | null;
  evidence: Evidence | null;
}

export interface AttemptRow {
  id: string;
  what: string;
  target: string;
  cells: Partial<Record<ModeId, Cell>>;
}

export interface EscapeView {
  headline: string | null;
  result: string | null;
  note: string | null;
  summary: Partial<Record<ModeId, ModeSummary>>;
  modes: ModeId[];
  rows: AttemptRow[];
  startedAt: string | null;
  finishedAt: string | null;
  codeCommit: string | null;
  rulesVersion: string | null;
  reassembled: boolean | null;
}

export interface TimelineSample {
  sample: number;
  blackholeAt: string;
  declaredFailedAt: string | null;
  liftedAt: string | null;
  recoveredAt: string | null;
  detectS: number | null;
  recoverS: number | null;
  relaysDropped: number | null;
  /** flow ids of the relays cut, where the run records them */
  relayIds: number[];
  /** the flow-log lines of those relays, from observations.json */
  relays: FlowLine[];
  byPhase: Record<string, Record<string, number>> | null;
}

export interface Stats {
  n: number;
  min: number;
  median: number;
  max: number;
}

export interface TimelineView {
  samples: TimelineSample[];
  detect: Stats | null;
  recover: Stats | null;
  detectLimitS: number | null;
  discarded: number | null;
  /** the report's own sentence about the detection window, if present */
  windowText: string | null;
  /** the bound in seconds as the report states it ("bound about N s") */
  boundS: number | null;
}

export interface FlowRow {
  dest: string;
  proto: string;
  route: string;
  tunnelled: number | null;
  refused: number | null;
  reasons: Record<string, number>;
  stages: string[];
}

export interface ClearnetRow {
  cls: string;
  addresses: string[];
  packets: number | null;
  ports: string[];
  reason: string;
  seenIn: string[];
}

export interface FlowsView {
  rows: FlowRow[];
  clearnet: ClearnetRow[];
  lines: number | null;
  result: string | null;
  pass: boolean | null;
}

export interface LatencySample {
  ms: number;
  ok: boolean;
  timeout: boolean;
}

export interface LatencyPath {
  samples: LatencySample[];
  attempts: number | null;
  successes: number | null;
  failures: number | null;
  timeouts: number | null;
  medianMs: number | null;
  p95Ms: number | null;
}

export interface LatencyFlow {
  id: string;
  what: string;
  skipped: string | null;
  mixnet: LatencyPath | null;
  direct: LatencyPath | null;
}

export interface LatencyView {
  flows: LatencyFlow[];
  want: number | null;
  cap: number | null;
  timeoutMs: number | null;
  pacing: string | null;
  connections: string | null;
  directPath: string | null;
  setupMs: number | null;
  buildMs: number | null;
  firstProbeMs: number | null;
}

export interface AgentCall {
  name: string;
  chain: string | null;
  ok: boolean | null;
  tries: number;
  errors: string[];
}

/** A transaction or an address on chain, with what it is. */
export interface ChainRef {
  kind: 'tx' | 'address';
  value: string;
  chain: number | null;
  label: string;
}

/** One part of a step's outcome that the step records separately (evidence: the required anchor and the extras). */
export interface StepPart {
  id: string;
  label: string;
  done: boolean;
  text: string;
}

export interface AgentStep {
  step: string;
  status: 'ok' | 'skipped' | 'failed' | 'unknown';
  reason: string | null;
  /** Transactions and addresses from the step, its calls and its detail, each once. */
  refs: ChainRef[];
  parts: StepPart[];
  chain: number | null;
  ms: number | null;
  attempts: number | null;
  failures: number | null;
  timeouts: number | null;
  flowLines: number;
  refused: number;
  dests: string[];
  calls: AgentCall[];
  detail: Record<string, string>;
}

export interface AgentDecision {
  /** what the match made on the day gives under the current rule */
  result: string | null;
  /** what was recorded on the day */
  recordedResult: string | null;
  reasons: string[];
  decidedAt: string | null;
  codeCommit: string | null;
}

export interface AgentView {
  key: boolean | null;
  result: string | null;
  reassembled: boolean | null;
  redecidedAt: string | null;
  firstDecision: AgentDecision | null;
  /** the report's Limits sentence about the re-match, if it has one */
  disclosure: string | null;
  summary: Record<string, number>;
  steps: AgentStep[];
  flowsTotal: number | null;
  flowsTunnelled: number | null;
  flowsRefused: number | null;
}

export interface SourceIpView {
  service: string | null;
  mixnet: string | null;
  direct: string | null;
  differ: boolean | null;
  mixnetIsNymNode: boolean | null;
}

export interface PartResult {
  part: string;
  result: string | null;
  pass: boolean | null;
}

export interface OuterDest {
  address: string;
  cls: string;
  packets: number | null;
}

export interface IdentityTunnelView {
  label: string;
  ready: boolean;
  waitError: string | null;
  totalMs: number | null;
  buildMs: number | null;
  probeMs: number | null;
  builds: number | null;
  buildFailures: number | null;
  gateway: string | null;
}

export interface IdentityRunView {
  label: string;
  identity: string | null;
  echo: { ok: number; total: number };
  rpc: { ok: number; total: number } | null;
  addresses: string[];
  onOwn: number | null;
  elsewhere: number | null;
  identityRequired: number | null;
  /** every refused flow line: seq, reason, destination */
  refusals: string[];
  /** CONNECT without a label from this box: the status exit answered */
  nolabel: number | null;
  noproxyCurl: number | null;
  outer: { destinations: number | null; other: number; captureOk: boolean | null; result: string | null };
}

export interface IdentitiesView {
  format: string;
  echo: string | null;
  rpc: string | null;
  tries: number | null;
  tunnels: IdentityTunnelView[];
  runs: IdentityRunView[];
  differ: boolean | null;
  gatewaysDiffer: boolean | null;
  notInDirectory: string[];
  buildsOuter: { destinations: number | null; other: number; captureOk: boolean | null; result: string | null } | null;
  notes: string[];
}

export interface RunData {
  runId: string;
  files: Record<RunFile, boolean>;
  reportCommit: string | null;
  reportGeneratedAt: string | null;
  machine: string | null;
  node: string | null;
  escape: EscapeView | null;
  timeline: TimelineView | null;
  flows: FlowsView | null;
  outer: OuterDest[] | null;
  latency: LatencyView | null;
  agent: AgentView | null;
  sourceIp: SourceIpView | null;
  /** identities.json, when the run has one */
  identities: IdentitiesView | null;
  parts: PartResult[];
  limits: string[];
  reproduce: { started: string | null; finished: string | null; key: boolean | null; stages: { name: string; status: string; note: string | null }[] } | null;
  /** every structured address in the run files; free text is redacted against it */
  knownAddresses: string[];
  /** the run directory has a CORRECTIONS.md */
  corrections: boolean;
  /** set when the run's capture statuses say tcpdump's exit status was not recorded */
  captureNote: string | null;
  /** repository path -> path in the build, for files the page links to */
  assets?: Record<string, string>;
}
