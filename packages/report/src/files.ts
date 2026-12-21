// The run files the report reads and the measurement writes.

import type { OuterSummary } from '@airlock/agent';

import type { FlowResult } from './latency.js';

export const STAGES = ['up', 'escape', 'agent', 'measure', 'report', 'evidence', 'down'] as const;
export type Stage = (typeof STAGES)[number];

export interface StageState {
  status: 'pending' | 'running' | 'done' | 'failed' | 'skipped';
  started?: string;
  finished?: string;
  /** Flow-log seq range of the lines written during the stage. */
  seq_from?: number;
  seq_to?: number;
  note?: string;
  /** report stage: whether every part said PASS. */
  pass?: boolean;
}

export interface TunnelSetup {
  setup_ms: number;
  first_probe_ms: number | null;
  total_ms: number;
  generation: number;
  at: string;
}

/** runs/<id>/reproduce.json */
export interface Manifest {
  format: 'airlock-reproduce/1';
  run_id: string;
  started: string;
  finished: string | null;
  key: boolean;
  tunnel_setup: TunnelSetup | null;
  stages: Record<Stage, StageState>;
  /** Each resume after `down`: the stage it resumed from, and the tunnel the earlier stages ran on (a resume starts a new tunnel and records its setup as `tunnel_setup`). */
  resumes?: Array<{ from: Stage; at: string; previous_tunnel_setup: TunnelSetup | null }>;
}

/** runs/<id>/sourceip.json */
export interface SourceIpFile {
  format: 'airlock-sourceip/1';
  run_id: string;
  service: string | null;
  /** The address the echo service saw through the mixnet (a Nym exit's). */
  mixnet: string | null;
  /** Always the documentation address: the real one is compared in memory and never written. */
  direct: '203.0.113.7' | null;
  /** Compared in memory, before sanitising. */
  differ: boolean;
  /** The mixnet address is in the Nym API's node directory. */
  mixnet_is_nym_node: boolean;
  tries: Array<{ path: 'mixnet' | 'direct'; service: string; ok: boolean; ms: number; error: string | null }>;
  checked_at: string;
}

/** runs/<id>/latency.json */
export interface LatencyFile {
  format: 'airlock-latency/1';
  run_id: string;
  started: string;
  finished: string;
  node: { mixnet: string | null; direct: string | null };
  settings: {
    want: number;
    cap: number;
    timeout_ms: number;
    pause_ms: number;
    fast_fail_pause_ms: number;
    pacing: string;
    connections: string;
    direct_path: string;
  };
  /** The sampler's exit code on each path (null: it never ended on its own). */
  exit_codes: { mixnet: number | null; direct: number | null };
  tunnel_setup: TunnelSetup | null;
  flows: FlowResult[];
  /** exit's outer interface while the box sampled. */
  outer_destinations: OuterSummary;
  seq_from: number;
  seq_to: number;
  code_commit: string;
  code_dirty: boolean;
}
