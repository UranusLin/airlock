// IPv4 handling for the page. The run files write the machine's own address as
// the documentation address 203.0.113.7; the page labels it as a placeholder.
// Free text from the run files is redacted against the set of addresses that
// appear in their structured fields, so an address that slipped into a message
// is not shown.

export const PLACEHOLDER_IP = '203.0.113.7';
export const PLACEHOLDER_LABEL = 'the direct address (placeholder)';
export const WITHHELD = '[address withheld]';

const IPV4 = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.]*\d)/g;

export function findIpv4(text: string): string[] {
  return text.match(IPV4) ?? [];
}

export function isIpv4(text: string): boolean {
  const m = findIpv4(text);
  return m.length === 1 && m[0] === text;
}

export function redact(text: string, known: ReadonlySet<string>): string {
  return text.replace(IPV4, (ip) => (ip === PLACEHOLDER_IP || known.has(ip) ? ip : WITHHELD));
}
