import type { ReactNode } from 'react';
import { PLACEHOLDER_IP, PLACEHOLDER_LABEL, redact } from '../data/ip.ts';

/** An address as the page shows it: the placeholder always carries its label. */
export function Ip({ ip }: { ip: string }) {
  if (ip === PLACEHOLDER_IP) {
    return (
      <span className="ip ip-placeholder">
        <code>{PLACEHOLDER_IP}</code> <span className="ip-label">{PLACEHOLDER_LABEL}</span>
      </span>
    );
  }
  return <code className="ip">{ip}</code>;
}

/** Free text from the run files, redacted, with the placeholder labelled where it appears. */
export function Text({ text, known }: { text: string; known: ReadonlySet<string> }) {
  const clean = redact(text, known);
  const parts = clean.split(PLACEHOLDER_IP);
  const out: ReactNode[] = [];
  parts.forEach((p, i) => {
    out.push(p);
    if (i < parts.length - 1) out.push(<Ip key={i} ip={PLACEHOLDER_IP} />);
  });
  return <>{out}</>;
}

/** Renders the report's markdown links: http(s) links as links, repository paths as plain paths or as copies in the build. */
export function LinkedText({ text, known, assets }: { text: string; known: ReadonlySet<string>; assets: Record<string, string> }) {
  const out: ReactNode[] = [];
  const re = /\[([^\]]+)\]\(([^)]+)\)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(<Text key={k++} text={text.slice(last, m.index)} known={known} />);
    const label = m[1]!;
    const href = m[2]!;
    if (/^https:\/\//.test(href)) {
      out.push(
        <a key={k++} href={href} rel="noreferrer">
          {label}
        </a>,
      );
    } else {
      const repoPath = href.replace(/^(\.\.\/)+/, '');
      const copied = assets[repoPath];
      out.push(
        copied ? (
          <a key={k++} href={copied}>
            <code>{repoPath}</code>
          </a>
        ) : (
          <code key={k++}>{repoPath}</code>
        ),
      );
    }
    last = m.index + m[0].length;
  }
  if (last < text.length) out.push(<Text key={k} text={text.slice(last)} known={known} />);
  return <>{out}</>;
}

export function Missing({ file }: { file: string }) {
  return (
    <p className="missing">
      <code>{file}</code> is not in this run, so this part is empty.
    </p>
  );
}
