import type { LatencyFlow, LatencyPath, LatencyView } from '../data/types.ts';
import { Missing, n } from '../format.tsx';

function domain(flows: LatencyFlow[]): [number, number] {
  const all = flows.flatMap((f) => [...(f.mixnet?.samples ?? []), ...(f.direct?.samples ?? [])].map((s) => s.ms)).filter((v) => v > 0);
  if (!all.length) return [10, 10000];
  const lo = 10 ** Math.floor(Math.log10(Math.min(...all)));
  const hi = 10 ** Math.ceil(Math.log10(Math.max(...all)));
  return [lo, hi === lo ? lo * 10 : hi];
}

function ticks([lo, hi]: [number, number]): number[] {
  const out: number[] = [];
  for (let d = lo; d <= hi; d *= 10) {
    out.push(d);
    if (d * 3 < hi) out.push(d * 3);
  }
  return out;
}

function fmtMs(v: number): string {
  return v >= 1000 ? `${v / 1000} s` : `${v} ms`;
}

function Row({ name, path, x }: { name: string; path: LatencyPath | null; x: (v: number) => string }) {
  if (!path) {
    return (
      <div className="lat-row">
        <span className="lat-name">{name}</span>
        <span className="lat-track lat-empty">no samples</span>
        <span className="lat-text" />
      </div>
    );
  }
  const ok = path.samples.filter((s) => s.ok);
  const bad = path.samples.filter((s) => !s.ok);
  return (
    <div className="lat-row">
      <span className="lat-name">{name}</span>
      <span className="lat-track" role="img" aria-label={`${name}: ${ok.length} successful samples, ${bad.length} failed, median ${n(path.medianMs)} ms`}>
        {ok.map((s, i) => (
          <span key={i} className="lat-mark" style={{ left: x(s.ms) }} title={`${s.ms} ms`} />
        ))}
        {bad.map((s, i) => (
          <span key={`b${i}`} className="lat-fail" style={{ left: x(s.ms) }} title={`failed${s.timeout ? ' (timeout)' : ''} after ${s.ms} ms`}>
            ×
          </span>
        ))}
        {path.medianMs !== null ? <span className="lat-median" style={{ left: x(path.medianMs) }} title={`median ${path.medianMs} ms`} /> : null}
      </span>
      <span className="lat-text">
        median <strong>{n(path.medianMs)}</strong> ms, p95 {n(path.p95Ms)} ms; {n(path.successes)} of {n(path.attempts)} attempts succeeded
        {path.failures ? `, ${path.failures} failed` : ''}
        {path.timeouts ? `, ${path.timeouts} timed out` : ''}
      </span>
    </div>
  );
}

export function Latency({ latency }: { latency: LatencyView | null }) {
  if (!latency) return <Missing file="latency.json" />;
  const d = domain(latency.flows);
  const [lo, hi] = d;
  const x = (v: number) => `${((Math.log10(Math.max(v, lo)) - Math.log10(lo)) / (Math.log10(hi) - Math.log10(lo))) * 100}%`;
  const t = ticks(d);
  return (
    <div className="latency">
      <p>
        Every sample is drawn: one tick per successful request, <span aria-hidden="true">×</span> for a failed one, a taller
        bar at the median. All charts share one logarithmic axis in milliseconds.
        {latency.want !== null ? ` Each flow was sampled until ${latency.want} successes` : ''}
        {latency.cap !== null ? `, at most ${latency.cap} attempts` : ''}
        {latency.timeoutMs !== null ? `, ${n(latency.timeoutMs)} ms per attempt` : ''}
        {latency.want !== null ? '.' : ''}
        {latency.setupMs !== null
          ? ` Tunnel setup, once per tunnel and not per flow: ${n(latency.setupMs)} ms${
              latency.buildMs !== null && latency.firstProbeMs !== null
                ? ` (build ${n(latency.buildMs)} ms, first probe ${n(latency.firstProbeMs)} ms)`
                : ''
            }.`
          : ''}
      </p>
      <ul className="lat-flows">
        {latency.flows.map((f) => (
          <li key={f.id} className="lat-flow" data-testid={`latency-${f.id}`}>
            <h3 className="lat-title">
              <code>{f.id}</code> <span>{f.what}</span>
            </h3>
            {f.skipped ? (
              <p className="lat-skipped">
                <span className="status status-neutral">
                  <span className="status-label">skipped: {f.skipped}</span>
                </span>
              </p>
            ) : (
              <div className="lat-chart">
                <Row name="mixnet" path={f.mixnet} x={x} />
                <Row name="direct" path={f.direct} x={x} />
                <div className="lat-row lat-axis" aria-hidden="true">
                  <span className="lat-name" />
                  <span className="lat-track lat-axis-track">
                    {t.map((v) => (
                      <span key={v} className={`lat-tick${/^10*$/.test(String(v)) ? '' : ' minor'}`} style={{ left: x(v) }}>
                        {fmtMs(v)}
                      </span>
                    ))}
                  </span>
                  <span className="lat-text" />
                </div>
              </div>
            )}
          </li>
        ))}
      </ul>
      <dl className="fine-dl">
        {latency.connections ? (
          <>
            <dt>Connections</dt>
            <dd>{latency.connections}</dd>
          </>
        ) : null}
        {latency.pacing ? (
          <>
            <dt>Pacing</dt>
            <dd>{latency.pacing}</dd>
          </>
        ) : null}
        {latency.directPath ? (
          <>
            <dt>Direct path</dt>
            <dd>{latency.directPath}</dd>
          </>
        ) : null}
      </dl>
    </div>
  );
}
