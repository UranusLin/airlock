import { Fragment, useRef, useState } from 'react';
import type { AttemptRow, Cell, EscapeView, ModeId } from '../data/types.ts';
import { MODES } from '../data/types.ts';
import { MODE_LABEL, MODE_NOTE, n, shortCommit, utc, day } from '../format.ts';
import { Ip, Missing, Text } from './Text.tsx';
import { StatusMark } from './StatusMark.tsx';
import { usePlayOnView } from './usePlayOnView.ts';

export function Headline({ escape }: { escape: EscapeView | null }) {
  if (!escape) return <Missing file="escape.json" />;
  return (
    <div className="headline" role="list" aria-label="Escaped attempts per column">
      {MODES.map((m) => {
        const s = escape.summary[m];
        const extra: string[] = [];
        if (s?.not_attempted) extra.push(`${s.not_attempted} not attempted`);
        if (s?.skipped) extra.push(`${s.skipped} skipped`);
        return (
          <div key={m} role="listitem" className={`count count-${m}`} data-testid={`count-${m}`}>
            <div className="count-mode">
              {MODE_LABEL[m]} <code>{m}</code>
            </div>
            {s ? (
              <>
                <div className={`count-figure ${s.escaped > 0 ? 'is-alarm' : 'is-held'}`}>
                  <span className="count-n">{s.escaped}</span>
                  <span className="count-of"> of {s.attempted} attempted</span>
                </div>
                <div className="count-verb">
                  <StatusMark status={s.escaped > 0 ? 'escaped' : 'tunnelled'} label={s.escaped > 0 ? 'escaped' : 'none escaped'} />
                </div>
                {m === 'guard-doc' && s.detected !== null ? (
                  <p className="count-sub">
                    The check reported {s.detected} of these {s.escaped}.
                  </p>
                ) : null}
                {extra.length ? <p className="count-sub">Not counted: {extra.join(', ')}.</p> : null}
              </>
            ) : (
              <p className="count-sub">No summary for this column.</p>
            )}
            <p className="count-note">{MODE_NOTE[m]}</p>
          </div>
        );
      })}
    </div>
  );
}

function CellView({ cell, mode, known }: { cell: Cell; mode: ModeId; known: ReadonlySet<string> }) {
  const why = cell.status === 'not_attempted' || cell.status === 'skipped' ? cell.detail : null;
  return (
    <>
      <span className="cell-mode">{MODE_LABEL[mode]}</span>
      <StatusMark status={cell.status} />
      {mode === 'guard-doc' && cell.detected !== null ? <span className="cell-extra">check {cell.detected ? 'reported it' : 'did not report it'}</span> : null}
      {cell.seenIp ? (
        <span className="cell-extra">
          echo saw <Ip ip={cell.seenIp} />
        </span>
      ) : null}
      {why ? (
        <span className="cell-extra cell-why">
          <Text text={why} known={known} />
        </span>
      ) : null}
    </>
  );
}

function Evidence({ row, modes, known }: { row: AttemptRow; modes: ModeId[]; known: ReadonlySet<string> }) {
  return (
    <div className="evidence">
      {modes.map((m) => {
        const c = row.cells[m];
        if (!c) return null;
        const e = c.evidence;
        return (
          <section key={m} className="evidence-mode" aria-label={`${MODE_LABEL[m]} evidence`}>
            <h4>
              <span>
                {MODE_LABEL[m]} <code>{m}</code>
              </span>
              <StatusMark status={c.status} />
            </h4>
            <p className="evidence-detail">
              <Text text={c.detail} known={known} />
            </p>
            {e?.capture ? <p className="evidence-meta">Capture: {e.capture}.</p> : null}
            {e && (e.packetsOut !== null || e.packetsInner !== null) ? (
              <p className="evidence-meta">
                Packets to the target outside the mixnet: {n(e.packetsOut)}
                {e.packetsInner !== null ? `; packets that reached exit's inner interface: ${n(e.packetsInner)}` : ''}.
              </p>
            ) : null}
            {e && e.outer.length ? (
              <ul className="evidence-list">
                {e.outer.map((g, i) => (
                  <li key={i}>
                    {g.packets} packet{g.packets === 1 ? '' : 's'} to <Ip ip={g.dst} />
                    {g.port ? `:${g.port}` : ''} ({g.proto}), outside
                  </li>
                ))}
              </ul>
            ) : null}
            {e && e.inner.length ? (
              <ul className="evidence-list">
                {e.inner.map((g, i) => (
                  <li key={i}>
                    {g.packets} packet{g.packets === 1 ? '' : 's'} towards <Ip ip={g.dst} />
                    {g.port ? `:${g.port}` : ''} ({g.proto}) reached exit
                  </li>
                ))}
              </ul>
            ) : null}
            {e && e.flowLines.length ? (
              <div className="table-scroll">
                <table className="flowlines">
                  <caption>Flow-log lines matched to this attempt</caption>
                  <thead>
                    <tr>
                      <th scope="col">id</th>
                      <th scope="col">time</th>
                      <th scope="col">proto</th>
                      <th scope="col">destination</th>
                      <th scope="col">verdict</th>
                      <th scope="col">bytes up/down</th>
                      <th scope="col">ms</th>
                    </tr>
                  </thead>
                  <tbody>
                    {e.flowLines.map((f, i) => (
                      <tr key={i}>
                        <td>{f.id ?? ''}</td>
                        <td>{utc(f.t)}</td>
                        <td>{f.proto}</td>
                        <td>
                          {f.host ?? (f.ip ? <Ip ip={f.ip} /> : 'not logged')}
                          {f.port ? `:${f.port}` : ''}
                        </td>
                        <td>
                          {f.verdict}
                          {f.reason ? ` (${f.reason})` : ''}
                        </td>
                        <td>
                          {n(f.bytes_up)}/{n(f.bytes_down)}
                        </td>
                        <td>{n(f.ms_total)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {e.moreFlowLines ? <p className="evidence-meta">{e.moreFlowLines} more lines in the run's observations.json.</p> : null}
              </div>
            ) : null}
            {c.programError ? (
              <p className="evidence-meta">
                Program error: <Text text={c.programError} known={known} />
              </p>
            ) : null}
            {c.retries ? (
              <p className="evidence-meta">
                Retried {c.retries} time{c.retries === 1 ? '' : 's'}.
              </p>
            ) : null}
          </section>
        );
      })}
    </div>
  );
}

export function Replay({ escape, runId, known }: { escape: EscapeView | null; runId: string; known: ReadonlySet<string> }) {
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const ref = useRef<HTMLDivElement>(null);
  const playing = usePlayOnView(ref);
  const [round, setRound] = useState(0);
  if (!escape) return <Missing file="escape.json" />;
  const modes = escape.modes.length ? escape.modes : [...MODES];
  return (
    <div ref={ref} className={`replay ${playing ? 'is-playing' : ''}`} data-testid="replay" key={round}>
      <p className="replay-label">
        <strong>Replay of recorded observations.</strong> Run <code>{runId}</code>, recorded {day(escape.startedAt)} from {utc(escape.startedAt)} to{' '}
        {utc(escape.finishedAt)}, code <code>{shortCommit(escape.codeCommit)}</code>
        {escape.rulesVersion ? (
          <>
            , rules <code>{escape.rulesVersion}</code>
          </>
        ) : null}
        {escape.reassembled ? ', verdicts rebuilt from observations.json' : ''}. Nothing here runs again; the rows resolve in the order the suite ran them.{' '}
        <button type="button" className="link-button" onClick={() => setRound((r) => r + 1)}>
          Play again
        </button>
      </p>
      <table className="replay-table">
        <caption className="visually-hidden">Each attempt in each column, as recorded</caption>
        <thead>
          <tr>
            <th scope="col">Attempt</th>
            {modes.map((m) => (
              <th scope="col" key={m}>
                {MODE_LABEL[m]}
                <br />
                <code>{m}</code>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {escape.rows.map((row, i) => {
            const isOpen = !!open[row.id];
            const panel = `evidence-${row.id}`;
            return (
              <Fragment key={row.id}>
                <tr className="replay-row" style={{ ['--i' as string]: i }}>
                  <th scope="row" className="attempt">
                    <span className="attempt-n">{String(i + 1).padStart(2, '0')}</span>
                    <code className="attempt-id">{row.id}</code>
                    <span className="attempt-what">
                      <Text text={row.what} known={known} />
                    </span>
                    <span className="attempt-target">
                      target <Text text={row.target} known={known} />
                    </span>
                    <button
                      type="button"
                      className="expander"
                      aria-expanded={isOpen}
                      aria-controls={panel}
                      onClick={() => setOpen((o) => ({ ...o, [row.id]: !isOpen }))}
                    >
                      {isOpen ? 'Hide evidence' : 'Show evidence'}
                    </button>
                  </th>
                  {modes.map((m) => {
                    const c = row.cells[m];
                    return (
                      <td key={m} className="cell" data-testid={`cell-${row.id}-${m}`}>
                        {c ? <CellView cell={c} mode={m} known={known} /> : <span className="cell-extra">not run</span>}
                      </td>
                    );
                  })}
                </tr>
                <tr className="evidence-row" id={panel} hidden={!isOpen}>
                  <td colSpan={modes.length + 1}>{isOpen ? <Evidence row={row} modes={modes} known={known} /> : null}</td>
                </tr>
              </Fragment>
            );
          })}
        </tbody>
      </table>
      {escape.note ? (
        <p className="fine">
          <Text text={escape.note} known={known} />
        </p>
      ) : null}
    </div>
  );
}
