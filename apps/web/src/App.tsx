import { useMemo, type ReactNode } from 'react';
import type { RunData } from './data/types.ts';
import { LinkedText, Missing, Text } from './components/Text.tsx';
import { day, shortCommit, utc } from './format.ts';
import { Headline, Replay } from './components/Escape.tsx';
import { Timeline } from './components/Timeline.tsx';
import { Agent, Flows, SourceIp } from './components/Flows.tsx';
import { Latency } from './components/Latency.tsx';
import { Identities } from './components/Identities.tsx';
import { LiveCheck } from './live/LiveCheck.tsx';

const REPRODUCE = `pnpm install
pnpm build
pnpm reproduce`;

function minutes(a: string | null, b: string | null): string {
  if (!a || !b) return '';
  const m = (Date.parse(b) - Date.parse(a)) / 60000;
  return Number.isFinite(m) && m > 0 ? ` (${Math.round(m)} min)` : '';
}

function Section({ id, n, title, children }: { id: string; n: string; title: string; children: ReactNode }) {
  return (
    <section id={id} className="section" aria-labelledby={`${id}-h`}>
      <h2 id={`${id}-h`}>
        <span className="section-n">{n}</span> {title}
      </h2>
      {children}
    </section>
  );
}

function PartResult({ data, n, known }: { data: RunData; n: number; known: ReadonlySet<string> }) {
  const p = data.parts.find((x) => x.part.startsWith(`${n}.`));
  if (!p?.result) return null;
  return (
    <p className="result-line">
      <span className="result-key">Part {n} result:</span> <Text text={p.result} known={known} />
    </p>
  );
}

export function App({ data }: { data: RunData }) {
  const known = useMemo(() => new Set(data.knownAddresses), [data.knownAddresses]);
  const assets = data.assets ?? {};
  const esc = data.escape;
  const s = esc?.summary;
  const rawFiles = Object.entries(assets).filter(([k]) => k.startsWith('runs/'));
  return (
    <>
      <a className="skip" href="#counts-cap">
        Skip to the evidence
      </a>
      <header className="masthead">
        <div className="runbar">
          <span>Airlock</span>
          <span>Lab record</span>
          <span>
            Run <code>{data.runId}</code>
          </span>
          <span>{day(esc?.startedAt ?? data.reportGeneratedAt)}</span>
        </div>
        <h1>Airlock</h1>
        <p className="deck">An agent runtime for BNB Chain whose only way to the network is the Nym mixnet.</p>
        <p className="problem">
          Every time your agent reads the chain, its RPC provider sees the network address the request came from. Through Airlock it sees a Nym exit's address,
          not yours; it still sees what is asked.
        </p>
        <p className="counts-cap" id="counts-cap">
          Escape attempts that left outside the mixnet, by packet capture, out of those attempted:
        </p>
        <Headline escape={esc} />
        <dl className="record">
          <div>
            <dt>Run</dt>
            <dd>
              <code>{data.runId}</code>
            </dd>
          </div>
          <div>
            <dt>Escape suite</dt>
            <dd>{esc ? `${utc(esc.startedAt, true)} to ${utc(esc.finishedAt)}` : 'not in this run'}</dd>
          </div>
          <div>
            <dt>Code: escape / report</dt>
            <dd>
              <code>{shortCommit(esc?.codeCommit)}</code> / <code>{shortCommit(data.reportCommit)}</code>
            </dd>
          </div>
          <div>
            <dt>Machine</dt>
            <dd>{data.machine ?? 'not recorded'}</dd>
          </div>
          {data.parts.length ? (
            <div>
              <dt>Report parts 1 to 4</dt>
              <dd>
                {data.parts.map((p, i) => (
                  <span key={p.part} className={`verdict ${p.pass ? 'verdict-pass' : 'verdict-fail'}`} title={p.part}>
                    {i ? ' ' : ''}
                    {p.pass ? 'PASS' : p.pass === false ? 'FAIL' : 'none'}
                  </span>
                ))}
              </dd>
            </div>
          ) : null}
        </dl>
        {data.captureNote ? (
          <p className="record-note" data-testid="capture-note">
            {data.captureNote}
          </p>
        ) : null}
        {data.corrections ? (
          <p className="record-note" data-testid="corrections">
            This run has published corrections:{' '}
            {assets[`runs/${data.runId}/CORRECTIONS.md`] ? (
              <a href={assets[`runs/${data.runId}/CORRECTIONS.md`]}>
                <code>runs/{data.runId}/CORRECTIONS.md</code>
              </a>
            ) : (
              <code>runs/{data.runId}/CORRECTIONS.md</code>
            )}{' '}
            says what was published before, why it was wrong and what the files say now.
          </p>
        ) : null}
        <div className="intro">
          <p>
            The agent and every tool it starts (the unmodified BNB Chain MCP server, a child <code>curl</code>, a Python or Go program that ignores proxy
            settings) run in a container with no route out. The only exit is a second container that carries TCP through one Nym mixnet tunnel, answers DNS
            inside that tunnel, refuses everything else and logs every flow.
          </p>
          <p>
            This page shows one recorded run, read from the run's files when the page was built. Apart from the live check near the end, it is a viewer: the
            privacy belongs to the box, not to your browser.
          </p>
        </div>
      </header>

      <main>
        <Section id="escape" n="1" title={esc ? `${esc.rows.length} ways out, ${esc.modes.length} containers` : 'Ways out'}>
          <p className="lede">
            The same attempts to reach the internet ran in {esc ? esc.modes.length : 'four'} containers, counted at the top of the page. A packet capture
            decided each one: an attempt escaped if a packet left towards its target outside the mixnet. Counts are out of the attempts with evidence that they
            were made.
          </p>
          {s?.['guard-strict'] && s['guard-doc'] ? (
            <p className="aside">
              The strict guard is the comparison least favourable to Airlock. Nym's documented check stops less: it detects and does not stop.
            </p>
          ) : null}
          <PartResult data={data} n={3} known={known} />
          <h3 className="sub">Replay, one row per attempt</h3>
          <Replay escape={esc} runId={data.runId} known={known} />
        </Section>

        <Section id="timeline" n="2" title="When the tunnel dies silently">
          <p className="lede">
            exit's outer interface was blackholed from outside while a program in the box kept connecting. The watchdog has to notice on its own. Each strip is
            one sample, on the same time scale.
          </p>
          <Timeline timeline={data.timeline} />
        </Section>

        <Section id="flows" n="3" title="Every flow, and how it travelled">
          <p className="lede">
            A box flow is either carried through the mixnet or refused by exit, in which case it never left. The clearnet rows are the tunnel's own traffic,
            taken from a capture of exit's outer interface.
          </p>
          <Flows flows={data.flows} known={known} />
          <h3 className="sub">Who the echo service saw</h3>
          <SourceIp sip={data.sourceIp} />
          <PartResult data={data} n={2} known={known} />
        </Section>

        <Section id="latency" n="4" title="What the mixnet costs in time">
          <Latency latency={data.latency} />
          <PartResult data={data} n={4} known={known} />
          <p className="fine" data-testid="latency-covers">
            Part 4 measures time only: a flow passes with its successful samples on both paths. The signed-transaction flow times a broadcast and does not wait
            for it to be mined; it is not the agent's own transactions, which are in section 5 and are not judged by any Part.
          </p>
        </Section>

        <Section id="agent" n="5" title="The agent on BNB testnets">
          <p className="lede">
            A deterministic agent ran inside the box: reads through the unmodified BNB Chain MCP server, a WebSocket subscription on opBNB testnet, and the
            steps that need a key.
          </p>
          <Agent agent={data.agent} known={known} />
        </Section>

        {data.identities ? (
          <Section id="identities" n="6" title="Identities: a tunnel each">
            <Identities ids={data.identities} known={known} />
          </Section>
        ) : null}

        <Section id="live" n={data.identities ? '7' : '6'} title="Live check, in your browser">
          <LiveCheck />
        </Section>

        <Section id="reproduce" n={data.identities ? '8' : '7'} title="Run it yourself">
          <p className="lede">
            Docker, Node 22 or later and pnpm. No keys, no funds, no accounts. Every file this page reads is written again into a new{' '}
            <code>runs/&lt;id&gt;/</code>, and <code>runs/latest</code> then points at it.
          </p>
          <pre className="command">
            <code>{REPRODUCE}</code>
          </pre>
          {data.reproduce ? (
            <>
              <table className="stack-table stages">
                <caption>
                  How this run was made: {utc(data.reproduce.started, true)} to {utc(data.reproduce.finished)}
                  {minutes(data.reproduce.started, data.reproduce.finished)}, {data.reproduce.key ? 'with a key' : 'no key'}
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Stage</th>
                    <th scope="col">State</th>
                    <th scope="col">Note</th>
                  </tr>
                </thead>
                <tbody>
                  {data.reproduce.stages.map((st) => (
                    <tr key={st.name}>
                      <th scope="row" data-label="Stage">
                        <code>{st.name}</code>
                      </th>
                      <td data-label="State">{st.status}</td>
                      <td data-label="Note">{st.note ? <Text text={st.note} known={known} /> : ''}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="fine" data-testid="stages-note">
                The agent stage's PASS or FAIL is its routing verdict (where its traffic went), not whether its steps succeeded: those are in section 5.
              </p>
            </>
          ) : (
            <Missing file="reproduce.json" />
          )}
        </Section>

        <Section id="limits" n={data.identities ? '9' : '8'} title="Limits">
          {data.limits.length ? (
            <>
              <p className="lede">The routing report's Limits line, item by item:</p>
              <ul className="limits">
                {data.limits.map((l, i) => (
                  <li key={i}>
                    <LinkedText text={l} known={known} assets={assets} />
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <Missing file="routing-report.json" />
          )}
          <p className="aside">
            The direct address of the machine that made the run never appears in the run files or on this page. Where the files have it, they hold the
            documentation address <code>203.0.113.7</code> instead, shown here as the direct address (placeholder).
          </p>
          {rawFiles.length ? (
            <>
              <h3 className="sub">The run's files</h3>
              <ul className="files">
                {rawFiles.map(([k, href]) => (
                  <li key={k}>
                    <a href={href}>
                      <code>{k}</code>
                    </a>
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </Section>
      </main>
      <footer className="colophon">
        <p>Airlock, an entry for the Nym track of the BNB Privacy Hackathon. Testnets only. Apache-2.0. Built with AI coding assistants.</p>
        <p>
          Page built from <code>runs/{data.runId}/</code>. No analytics, no third-party scripts or fonts.
        </p>
      </footer>
    </>
  );
}
