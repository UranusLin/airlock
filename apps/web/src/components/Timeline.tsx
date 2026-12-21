import { useRef } from 'react';
import type { Stats, TimelineSample, TimelineView } from '../data/types.ts';
import { Missing, n, utc } from '../format.tsx';
import { usePlayOnView } from './usePlayOnView.ts';

function secs(from: string, to: string | null): number | null {
  if (!to) return null;
  const a = Date.parse(from);
  const b = Date.parse(to);
  return Number.isNaN(a) || Number.isNaN(b) ? null : (b - a) / 1000;
}

function statLine(label: string, s: Stats | null) {
  if (!s) return null;
  return (
    <tr>
      <th scope="row">{label}</th>
      <td>{n(s.min)} s</td>
      <td>{n(s.median)} s</td>
      <td>{n(s.max)} s</td>
      <td>{s.n}</td>
    </tr>
  );
}

function Strip({ s, max, bound, index }: { s: TimelineSample; max: number; bound: number | null; index: number }) {
  const failed = secs(s.blackholeAt, s.declaredFailedAt);
  const lifted = secs(s.blackholeAt, s.liftedAt);
  const recovered = secs(s.blackholeAt, s.recoveredAt);
  const pct = (v: number) => `${Math.max(0, Math.min(100, (v / max) * 100))}%`;
  const detect = s.detectS ?? failed;
  const edge = (v: number) => (v / max > 0.85 ? ' at-end' : v / max < 0.1 ? ' at-start' : '');
  return (
    <li className="strip" style={{ ['--i' as string]: index }}>
      <div className="strip-head">
        <span className="strip-name">Sample {s.sample}</span>
        <span className="strip-facts">
          blackhole at {utc(s.blackholeAt)}; declared failed after <strong>{n(detect, ' s')}</strong>; a request completed
          again <strong>{n(s.recoverS, ' s')}</strong> after the blackhole was lifted
        </span>
        <span className="strip-cut">
          open connections cut when it was declared failed: <strong>{n(s.relaysDropped)}</strong>
          {s.relays.length
            ? s.relays.map((r) => (
                <span key={r.id ?? 0} className="strip-relay">
                  {' '}
                  (flow {r.id}, {r.host ?? 'destination not logged'}
                  {r.port ? `:${r.port}` : ''}, opened {utc(r.t)}, {n(r.bytes_up)} B up, {n(r.bytes_down)} B down)
                </span>
              ))
            : s.relayIds.length
              ? ` (flow ${s.relayIds.join(', ')})`
              : ''}
        </span>
      </div>
      <div className="strip-labels strip-labels-top" aria-hidden="true">
        {failed !== null ? (
          <span className={`strip-label${edge(failed)}`} style={{ left: pct(failed) }}>
            failed {n(failed, ' s')}
          </span>
        ) : null}
      </div>
      <div className="strip-track" aria-hidden="true">
        {failed !== null ? <span className="seg seg-dead" style={{ left: 0, width: pct(failed) }} /> : null}
        {lifted !== null && recovered !== null ? (
          <span className="seg seg-recover" style={{ left: pct(lifted), width: pct(recovered - lifted) }} />
        ) : null}
        {bound !== null ? <span className="bound" style={{ left: pct(bound) }} /> : null}
        <span className="tick tick-start" style={{ left: 0 }} />
        {failed !== null ? <span className="tick" style={{ left: pct(failed) }} /> : null}
        {lifted !== null ? <span className="tick tick-minor" style={{ left: pct(lifted) }} /> : null}
        {recovered !== null ? <span className="tick" style={{ left: pct(recovered) }} /> : null}
      </div>
      <div className="strip-labels" aria-hidden="true">
        {recovered !== null ? (
          <span className={`strip-label${edge(recovered)}`} style={{ left: pct(recovered) }}>
            recovered {n(recovered, ' s')}
          </span>
        ) : (
          <span className="strip-label at-end" style={{ left: pct(max) }}>
            recovery not recorded
          </span>
        )}
      </div>
    </li>
  );
}

export function Timeline({ timeline }: { timeline: TimelineView | null }) {
  const ref = useRef<HTMLDivElement>(null);
  const playing = usePlayOnView(ref);
  if (!timeline) return <Missing file="failure-timeline.json" />;
  const ends = timeline.samples.flatMap((s) =>
    [secs(s.blackholeAt, s.recoveredAt), secs(s.blackholeAt, s.declaredFailedAt), secs(s.blackholeAt, s.liftedAt)].filter(
      (x): x is number => x !== null,
    ),
  );
  if (timeline.boundS !== null) ends.push(timeline.boundS);
  const max = Math.max(30, Math.ceil(Math.max(0, ...ends) / 30) * 30);
  const ticks: number[] = [];
  for (let t = 0; t <= max; t += 30) ticks.push(t);
  return (
    <div ref={ref} className={`timeline ${playing ? 'is-playing' : ''}`} data-testid="timeline">
      <div className="timeline-legend" aria-hidden="true">
        <span>
          <span className="key key-dead" /> blackholed, not yet declared failed
        </span>
        <span>
          <span className="key key-recover" /> blackhole lifted, rebuilding until a request completes
        </span>
        {timeline.boundS !== null ? (
          <span>
            <span className="key key-bound" /> stated detection bound, {timeline.boundS} s
          </span>
        ) : null}
      </div>
      <ol className="strips" aria-label="Tunnel-failure samples, seconds from the blackhole">
        {timeline.samples.map((s, i) => (
          <Strip key={s.sample} s={s} max={max} bound={timeline.boundS} index={i} />
        ))}
      </ol>
      <div className="axis" aria-hidden="true">
        {ticks.map((t) => (
          <span key={t} className={`axis-tick${t === max ? ' is-last' : ''}`} style={{ left: `${(t / max) * 100}%` }}>
            {t}
          </span>
        ))}
        <span className="axis-unit">seconds after the blackhole began</span>
      </div>
      {(() => {
        const cut = timeline.samples.flatMap((x) => x.relays);
        if (!cut.length) return null;
        const empty = cut.every((r) => r.bytes_up === 0 && r.bytes_down === 0);
        return (
          <p className="strip-note">
            An open connection cut is a connection the box held open through the tunnel when exit declared the tunnel failed;
            exit closed it. The byte counts are from its flow-log line.
            {empty ? ' None of these had carried any data: 0 bytes each way.' : ''}
          </p>
        );
      })()}
      <div className="table-scroll">
        <table className="stats">
          <caption>Across {timeline.samples.length} samples, all shown</caption>
          <thead>
            <tr>
              <th scope="col" />
              <th scope="col">min</th>
              <th scope="col">median</th>
              <th scope="col">max</th>
              <th scope="col">n</th>
            </tr>
          </thead>
          <tbody>
            {statLine('Blackhole to declared failed', timeline.detect)}
            {statLine('Lifted to first completed request', timeline.recover)}
          </tbody>
        </table>
      </div>
      <p className="bound-text">
        {timeline.windowText ? (
          <>From the report: {timeline.windowText}.</>
        ) : (
          'The report in this run states no detection bound.'
        )}
        {timeline.detectLimitS !== null ? ` The suite fails a sample above ${timeline.detectLimitS} s.` : ''}
        {timeline.discarded ? ` ${timeline.discarded} sample(s) discarded.` : ''}
      </p>
    </div>
  );
}
