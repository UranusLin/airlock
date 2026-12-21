// Part 2: the echo service's answer through the mixnet (from inside the box)
// and directly (from this machine). The two are compared in memory; only
// the documentation address 203.0.113.7 is ever written for the direct one,
// and no hash of it.

import { DIRECT } from '@airlock/escape';

import type { SourceIpFile } from './files.js';

export function sourceIpRecord(
  runId: string,
  service: string | null,
  mixnet: string | null,
  direct: string | null,
  nymNodes: ReadonlySet<string>,
  tries: SourceIpFile['tries'],
  at: string,
): SourceIpFile {
  const differ = mixnet !== null && direct !== null && mixnet !== direct;
  // A mixnet answer equal to the direct one is the machine's own address: it is not written either.
  const shownMixnet = mixnet === null ? null : mixnet === direct ? DIRECT : mixnet;
  return {
    format: 'airlock-sourceip/1',
    run_id: runId,
    service,
    mixnet: shownMixnet,
    direct: direct === null ? null : DIRECT,
    differ,
    mixnet_is_nym_node: mixnet !== null && mixnet !== direct && nymNodes.has(mixnet),
    tries,
    checked_at: at,
  };
}
