import { useEffect, useRef, useState } from 'react';
import { ECHO_ORIGIN, NYM_API } from '../csp.ts';
import { LIVE_TIMEOUT_MS, runLiveCheck, tunnelFailedBefore, type LiveResult } from './liveCheck.ts';

type Stage = 'loading' | 'tunnel' | 'request';
type State =
  | { kind: 'idle' }
  | { kind: 'connecting'; stage: Stage; started: number }
  | { kind: 'done'; result: LiveResult }
  | { kind: 'failed'; error: string; elapsedS: number };

const STAGE_TEXT: Record<Stage, string> = {
  loading: 'Loading the mixnet client (several megabytes)',
  tunnel: 'Building a tunnel through the mixnet',
  request: 'Asking the echo service through the tunnel',
};

export const LIVE_CHECK_ENABLED = import.meta.env.VITE_LIVE_CHECK !== 'off';

function Elapsed({ since }: { since: number }) {
  const [now, setNow] = useState(() => performance.now());
  useEffect(() => {
    const t = setInterval(() => setNow(performance.now()), 500);
    return () => clearInterval(t);
  }, []);
  return <span className="elapsed">{Math.floor((now - since) / 1000)} s</span>;
}

export function LiveCheck() {
  const [state, setState] = useState<State>({ kind: 'idle' });
  const running = useRef(false);

  async function start() {
    if (running.current) return;
    running.current = true;
    const started = performance.now();
    setState({ kind: 'connecting', stage: 'loading', started });
    try {
      const result = await runLiveCheck((stage) => setState({ kind: 'connecting', stage, started }));
      setState({ kind: 'done', result });
    } catch (e) {
      setState({ kind: 'failed', error: e instanceof Error ? e.message : String(e), elapsedS: Math.round((performance.now() - started) / 1000) });
    } finally {
      running.current = false;
    }
  }

  if (!LIVE_CHECK_ENABLED) {
    return (
      <div className="live" data-state="unavailable" data-testid="live">
        <p className="live-status">The live check is unavailable in this build.</p>
      </div>
    );
  }

  const busy = state.kind === 'connecting';
  const reloadOnly = state.kind === 'failed' && tunnelFailedBefore();
  return (
    <div className="live" data-state={state.kind} data-testid="live">
      <p>
        This part runs in your browser, not in the box. Press the button and your browser loads Nym's mix-fetch client, builds its own tunnel through the mixnet
        and asks <code>{ECHO_ORIGIN}</code> for the address it sees, once through the tunnel and once directly. The two answers are shown here and nowhere else:
        this page has no server of its own, keeps no analytics and sends nothing to us. Your browser contacts <code>{NYM_API}</code>, Nym gateways and the echo
        service. It can take 30 s or more and can fail when the mixnet drops packets; it gives up after {LIVE_TIMEOUT_MS / 1000} s.
      </p>
      <div className="live-controls">
        <button type="button" className="live-button" onClick={start} disabled={busy || reloadOnly} data-testid="live-start">
          {state.kind === 'idle' ? 'Run the live check' : busy ? 'Checking' : 'Run it again'}
        </button>
        <div className="live-status" role="status" aria-live="polite">
          {state.kind === 'idle' ? 'Not started.' : null}
          {state.kind === 'connecting' ? (
            <>
              {STAGE_TEXT[state.stage]}. <Elapsed since={state.started} />
            </>
          ) : null}
          {state.kind === 'failed' ? (
            <>
              Failed after {state.elapsedS} s: <code>{state.error}</code>.{' '}
              {reloadOnly ? 'The tunnel could not be built; reload the page to try with a new one.' : ''}
            </>
          ) : null}
          {state.kind === 'done' ? <LiveAnswer r={state.result} /> : null}
        </div>
      </div>
    </div>
  );
}

function LiveAnswer({ r }: { r: LiveResult }) {
  const differ = r.mixnet !== null && r.direct !== null ? r.mixnet !== r.direct : null;
  return (
    <div
      className="live-result"
      data-testid="live-result"
      data-differ={differ === null ? 'unknown' : String(differ)}
      data-mixnet-ok={String(r.mixnet !== null)}
    >
      <table className="stack-table">
        <caption className="visually-hidden">Addresses the echo service saw from your browser</caption>
        <tbody>
          <tr>
            <th scope="row" data-label="Path">
              Through the mixnet
            </th>
            <td data-label="Address">
              {r.mixnet ? (
                <code>{r.mixnet}</code>
              ) : (
                <>
                  no answer: <code>{r.mixnetError}</code>
                </>
              )}
              {r.mixnet ? <span className="dim"> a Nym exit; tunnel ready after {(r.setupMs / 1000).toFixed(1)} s</span> : null}
            </td>
          </tr>
          <tr>
            <th scope="row" data-label="Path">
              Directly
            </th>
            <td data-label="Address">
              {r.direct ? (
                <code>{r.direct}</code>
              ) : (
                <>
                  no answer: <code>{r.directError}</code>
                </>
              )}
              {r.direct ? <span className="dim"> your own address, as the service sees it</span> : null}
            </td>
          </tr>
        </tbody>
      </table>
      <p>
        {differ === true ? 'The two addresses differ: the echo service could not see your address on the mixnet request.' : null}
        {differ === false ? 'The two addresses are the same. The mixnet request did not hide your address in this check.' : null}
        {differ === null ? 'Only one of the two requests answered, so there is nothing to compare.' : null}
      </p>
    </div>
  );
}
