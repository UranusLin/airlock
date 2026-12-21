// The Identities section: read from the run's identities.json (written by
// `airlock measure`); rendered only when the run has one.

import type { IdentitiesView } from '../data/types.ts';
import { Ip, Text } from './Text.tsx';

const secs = (ms: number | null) => (ms === null ? null : `${(ms / 1000).toFixed(1)} s`);

function outerText(o: { destinations: number | null; other: number; captureOk: boolean | null; result: string | null }): string {
  if (o.destinations === null) return `${o.result ?? 'no verdict'} (recorded verdict only)`;
  const cap = o.captureOk === null ? 'capture status not recorded' : o.captureOk ? 'capture read' : 'capture not readable';
  return `${o.result ?? 'no verdict'}: ${o.destinations} destinations, ${o.other} other, ${cap}`;
}

export function Identities({ ids, known }: { ids: IdentitiesView; known: ReadonlySet<string> }) {
  const [la, lb] = ids.runs.filter((r) => r.identity).map((r) => r.label);
  return (
    <div className="identities" data-testid="identities">
      <p className="lede">
        Two identities, each on its own tunnel to a Nym exit no other tunnel holds, each asking {ids.echo ? <code>{ids.echo}</code> : 'an echo service'}
        {ids.rpc ? (
          <>
            {' '}
            and <code>{ids.rpc}</code>
          </>
        ) : null}{' '}
        {ids.tries ?? ''} times, every attempt a fresh connection; the default tunnel asked the echo service for comparison.
      </p>
      <p className="aside">
        An identity is a label the program in the box chooses, not access control: identities separate the flows of a cooperating agent onto different tunnels;
        they do not isolate mutually distrusting programs in one box. A request from an identity's box that names no identity is refused by exit.
      </p>
      <table className="stack-table identities-table">
        <caption>Each tunnel and what was seen through it, in this run</caption>
        <thead>
          <tr>
            <th scope="col">Tunnel</th>
            <th scope="col">Setup</th>
            <th scope="col">Echo answered</th>
            <th scope="col">RPC answered</th>
            <th scope="col">Address the echo saw</th>
            <th scope="col">TCP flow lines, by exit's own log</th>
            <th scope="col">Exit's outer interface</th>
          </tr>
        </thead>
        <tbody>
          {ids.tunnels.map((t) => {
            const r = ids.runs.find((x) => x.label === t.label);
            const setup =
              t.totalMs !== null
                ? `${secs(t.totalMs)} (build ${secs(t.buildMs)}, probe ${secs(t.probeMs) ?? '0.0 s'})`
                : t.ready
                  ? 'ready before the check'
                  : `not ready: ${t.waitError ?? 'unknown'}`;
            const builds = t.builds !== null ? `; ${t.builds} build${t.builds === 1 ? '' : 's'}, ${t.buildFailures ?? 0} failed` : '';
            return (
              <tr key={t.label}>
                <th scope="row" data-label="Tunnel">
                  <code>{t.label}</code>
                </th>
                <td data-label="Setup">
                  <Text text={`${setup}${builds}`} known={known} />
                </td>
                <td data-label="Echo answered">{r ? `${r.echo.ok} of ${r.echo.total}` : 'not run'}</td>
                <td data-label="RPC answered">{r?.rpc ? `${r.rpc.ok} of ${r.rpc.total}` : ''}</td>
                <td data-label="Address the echo saw">
                  {r && r.addresses.length
                    ? r.addresses.map((a, i) => (
                        <span key={a}>
                          {i ? ', ' : ''}
                          <Ip ip={a} />
                        </span>
                      ))
                    : 'none'}
                </td>
                <td data-label="TCP flow lines">
                  {r && r.onOwn !== null
                    ? `${r.onOwn} on its own, ${r.elsewhere ?? 0} elsewhere${r.identityRequired ? `, ${r.identityRequired} refused identity_required` : ''}`
                    : ''}
                </td>
                <td data-label="Outer interface">{r ? outerText(r.outer) : ''}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <p>
        {ids.differ === null
          ? 'Addresses not compared: an identity got no echo answer.'
          : ids.differ
            ? `Separate tunnels, and in this run the echo saw ${la} and ${lb} at different addresses${ids.notInDirectory.length ? '' : ", each in the Nym API's node directory"}.`
            : 'Separate tunnels, but in this run the echo saw the same address for both identities.'}{' '}
        The flow-line column restates exit's own record of which tunnel it used; the independent evidence is the addresses and the exit gateways
        {ids.gatewaysDiffer === null ? '' : ids.gatewaysDiffer ? ', which differ' : ', which do not all differ'}.
      </p>
      {ids.runs.some((r) => r.nolabel !== null) ? (
        <p>
          A request through exit's proxy that names no identity, from each identity's box:{' '}
          {ids.runs
            .filter((r) => r.identity && r.nolabel !== null)
            .map((r) => `${r.label}: ${r.nolabel === 407 ? 'refused, 407' : `answered ${r.nolabel}`}`)
            .join('; ')}
          .
        </p>
      ) : null}
      {ids.runs.some((r) => r.refusals.length) ? (
        <p>
          Refused flow lines, with the reason exit logged:{' '}
          {ids.runs
            .flatMap((r) => r.refusals.map((x) => `${r.label} ${x}`))
            .map((x, i) => (
              <span key={i}>
                {i ? '; ' : ''}
                <Text text={x} known={known} />
              </span>
            ))}
          .
        </p>
      ) : null}
      {ids.buildsOuter ? <p>Exit's outer interface while it built the identity tunnels: {outerText(ids.buildsOuter)}.</p> : null}
      {ids.notes.length ? (
        <ul className="limits">
          {ids.notes.map((n, i) => (
            <li key={i}>
              <Text text={n} known={known} />
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
