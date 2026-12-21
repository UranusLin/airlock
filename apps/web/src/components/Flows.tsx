import type { AgentView, FlowsView, SourceIpView } from '../data/types.ts';
import { n, shortCommit, utc } from '../format.ts';
import { Ip, Missing, Text } from './Text.tsx';
import { StepMark } from './StatusMark.tsx';

/** Block explorers of the two testnets; links are plain navigation (the page's CSP governs fetches, not links). */
const EXPLORER: Record<number, string> = {
  97: 'https://testnet.bscscan.com',
  5611: 'https://testnet.opbnbscan.com',
};

export function Flows({ flows, known }: { flows: FlowsView | null; known: ReadonlySet<string> }) {
  if (!flows) return <Missing file="routing-report.json" />;
  return (
    <div className="flows">
      <table className="stack-table flow-table">
        <caption>
          {flows.lines !== null ? `${n(flows.lines)} flow-log lines from the box` : 'Flow-log lines from the box'}, grouped by destination, then everything
          exit's outer interface carried
        </caption>
        <thead>
          <tr>
            <th scope="col">Destination</th>
            <th scope="col">Proto</th>
            <th scope="col">Route</th>
            <th scope="col">Lines</th>
            <th scope="col">Seen in</th>
            <th scope="col">Reason</th>
          </tr>
        </thead>
        <tbody>
          {flows.rows.map((r, i) => {
            const reasons = Object.entries(r.reasons)
              .map(([k, v]) => `${k} ×${v}`)
              .join(', ');
            return (
              <tr key={i} className={r.route === 'mixnet' ? '' : 'row-refused'}>
                <th scope="row" data-label="Destination">
                  <Text text={r.dest} known={known} />
                </th>
                <td data-label="Proto">{r.proto}</td>
                <td data-label="Route">{r.route}</td>
                <td data-label="Lines">{r.refused ? `${n(r.tunnelled)} carried, ${n(r.refused)} refused` : n(r.tunnelled)}</td>
                <td data-label="Seen in">{r.stages.join(', ')}</td>
                <td data-label="Reason" className={reasons ? undefined : 'reason-none'}>
                  {reasons || <span className="dim">none</span>}
                </td>
              </tr>
            );
          })}
          {flows.clearnet.map((c, i) => (
            <tr key={`c${i}`} className="row-clearnet">
              <th scope="row" data-label="Destination">
                <span className="tag">{c.cls}</span>{' '}
                {c.addresses.map((a, j) => (
                  <span key={a}>
                    {j ? ', ' : ''}
                    <Ip ip={a} />
                  </span>
                ))}
              </th>
              <td data-label="Proto">{c.ports.join(', ')}</td>
              <td data-label="Route">clearnet</td>
              <td data-label="Lines">{n(c.packets)} packets</td>
              <td data-label="Seen in">{c.seenIn.join(', ')}</td>
              <td data-label="Reason" className="wide">
                <Text text={c.reason} known={known} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {flows.result ? (
        <p className="result-line">
          <span className="result-key">Result:</span> <Text text={flows.result} known={known} />
        </p>
      ) : null}
    </div>
  );
}

export function SourceIp({ sip }: { sip: SourceIpView | null }) {
  if (!sip) return <Missing file="sourceip.json" />;
  return (
    <table className="stack-table sip-table">
      <caption>Source address seen by {sip.service ? <code>{sip.service}</code> : 'the echo service'}, recorded in this run</caption>
      <thead>
        <tr>
          <th scope="col">Path</th>
          <th scope="col">Address</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <th scope="row" data-label="Path">
            Mixnet, from inside the box
          </th>
          <td data-label="Address">
            {sip.mixnet ? <Ip ip={sip.mixnet} /> : 'not recorded'}
            {sip.mixnetIsNymNode ? <span className="dim"> (a Nym node in the Nym API's directory)</span> : null}
          </td>
        </tr>
        <tr>
          <th scope="row" data-label="Path">
            Direct, this machine
          </th>
          <td data-label="Address">{sip.direct ? <Ip ip={sip.direct} /> : 'not recorded'}</td>
        </tr>
      </tbody>
    </table>
  );
}

export function Agent({ agent, known }: { agent: AgentView | null; known: ReadonlySet<string> }) {
  if (!agent) return <Missing file="agent.json" />;
  return (
    <div className="agent" data-testid="agent">
      <p className="result-line" data-testid="agent-result">
        <span className="result-key">Routing {agent.result ?? 'not recorded'}:</span> where the agent's traffic went (through the mixnet, or refused by exit;
        and each step that ran has its flow-log lines). It does not say whether the steps succeeded: {n(agent.summary['ok'] ?? null)} ok,{' '}
        {n(agent.summary['failed'] ?? null)} failed, {n(agent.summary['skipped'] ?? null)} skipped.
      </p>
      <p>
        {agent.key === false ? 'This run had no testnet key, so the steps that sign were skipped and say so. ' : ''}
        {agent.flowsTotal !== null
          ? `The agent's run produced ${n(agent.flowsTotal)} flow-log lines: ${n(agent.flowsTunnelled)} carried through the mixnet, ${n(agent.flowsRefused)} refused.`
          : ''}
      </p>
      {agent.firstDecision || agent.reassembled ? (
        <div className="decision" data-testid="agent-decision">
          <table className="stack-table decision-table">
            <caption>How this agent run was decided</caption>
            <thead>
              <tr>
                <th scope="col">Decision</th>
                <th scope="col">Routing result</th>
                <th scope="col">When, code</th>
              </tr>
            </thead>
            <tbody>
              {agent.firstDecision ? (
                <tr>
                  <th scope="row" data-label="Decision">
                    Matched on the day
                  </th>
                  <td data-label="Result">
                    recorded <span className="verdict">{agent.firstDecision.recordedResult ?? 'not recorded'}</span>; under the current rule{' '}
                    <span className="verdict">{agent.firstDecision.result ?? 'not recorded'}</span>
                    {agent.firstDecision.reasons.length ? (
                      <span className="dim">
                        {' '}
                        (<Text text={agent.firstDecision.reasons.join('; ')} known={known} />)
                      </span>
                    ) : null}
                  </td>
                  <td data-label="When, code" className="nowrap">
                    {utc(agent.firstDecision.decidedAt, true)}, <code>{shortCommit(agent.firstDecision.codeCommit)}</code>
                  </td>
                </tr>
              ) : null}
              <tr>
                <th scope="row" data-label="Decision">
                  {agent.reassembled ? 'Re-matched from flows.jsonl after the run (shown below)' : 'As recorded (shown below)'}
                </th>
                <td data-label="Result">
                  <span className="verdict">{agent.result ?? 'not recorded'}</span>
                </td>
                <td data-label="When, code" className="nowrap">
                  {agent.redecidedAt ? utc(agent.redecidedAt, true) : ''}
                </td>
              </tr>
            </tbody>
          </table>
          {agent.disclosure ? (
            <p className="result-line">
              <span className="result-key">From the report:</span> <Text text={agent.disclosure} known={known} />
            </p>
          ) : null}
        </div>
      ) : null}
      <ol className="steps">
        {agent.steps.map((s) => (
          <li key={s.step} className={`step step-${s.status}`} data-testid={`agent-${s.step}`}>
            <div className="step-head">
              <code className="step-name">{s.step}</code>
              <StepMark status={s.status} />
              {s.reason ? <span className="step-reason">{s.reason}</span> : null}
            </div>
            {s.status !== 'skipped' ? (
              <p className="step-facts">
                {n(s.attempts)} {s.attempts === 1 ? 'try' : 'tries'}, {n(s.failures)} failed, {n(s.timeouts)} timed out;{' '}
                {n(s.ms !== null ? s.ms / 1000 : null, ' s')}; {s.flowLines} flow-log lines through the mixnet{s.refused ? `, ${s.refused} refused` : ''}
              </p>
            ) : null}
            {s.parts.length ? (
              <ul className="step-parts">
                {s.parts.map((p) => (
                  <li key={p.id} data-testid={`extra-${p.id}`} className={p.done ? 'part-done' : 'part-not-done'}>
                    <span className="part-label">{p.label}:</span> <Text text={p.text} known={known} />
                  </li>
                ))}
              </ul>
            ) : null}
            {s.refs.length ? (
              <ul className="txs">
                {s.refs.map((r) => {
                  const base = r.chain !== null ? EXPLORER[r.chain] : undefined;
                  return (
                    <li key={`${r.kind}:${r.value}`}>
                      <span className="dim">{r.label}</span>{' '}
                      {base ? (
                        <a href={`${base}/${r.kind}/${r.value}`} rel="noreferrer">
                          <code>{r.value}</code>
                        </a>
                      ) : (
                        <code>{r.value}</code>
                      )}{' '}
                      {r.chain !== null ? <span className="dim">chain {r.chain}</span> : null}
                    </li>
                  );
                })}
              </ul>
            ) : null}
            {s.calls.length ? (
              <table className="stack-table calls">
                <caption className="visually-hidden">Calls made in step {s.step}</caption>
                <thead>
                  <tr>
                    <th scope="col">Call</th>
                    <th scope="col">Chain</th>
                    <th scope="col">Result</th>
                    <th scope="col">Tries</th>
                  </tr>
                </thead>
                <tbody>
                  {s.calls.map((c, i) => (
                    <tr key={i}>
                      <th scope="row" data-label="Call">
                        <code>{c.name}</code>
                      </th>
                      <td data-label="Chain">{c.chain ?? ''}</td>
                      <td data-label="Result">
                        {c.ok === true ? 'answered' : c.ok === false ? 'no answer' : 'not recorded'}
                        {c.errors.length ? (
                          <span className="dim">
                            {' '}
                            ({c.ok ? 'earlier try' : 'errors'}: <Text text={c.errors.join('; ')} known={known} />)
                          </span>
                        ) : null}
                      </td>
                      <td data-label="Tries">{c.tries}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : null}
            {Object.keys(s.detail).length && s.status !== 'skipped' ? (
              <dl className="fine-dl">
                {Object.entries(s.detail).map(([k, v]) => (
                  <div key={k} className="fine-dl-row">
                    <dt>{k.replace(/_/g, ' ')}</dt>
                    <dd>
                      <Text text={v} known={known} />
                    </dd>
                  </div>
                ))}
              </dl>
            ) : null}
          </li>
        ))}
      </ol>
      <p className="fine">Explorer links (BSC testnet, opBNB testnet) appear only for transaction hashes and contract addresses recorded in agent.json.</p>
    </div>
  );
}
