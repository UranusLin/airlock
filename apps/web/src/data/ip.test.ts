import { describe, expect, it } from 'vitest';
import { findIpv4, redact, WITHHELD } from './ip.ts';

describe('ip', () => {
  it('finds dotted quads and leaves versions and ports alone', () => {
    expect(findIpv4('to 104.26.13.205:443 (tcp)')).toEqual(['104.26.13.205']);
    expect(findIpv4('nym-sdk 4.0.0, node v24.22.1')).toEqual([]);
    expect(findIpv4('1.2.3.4.5')).toEqual([]);
  });
  it('redacts addresses outside the known set, keeping the placeholder', () => {
    const known = new Set(['1.1.1.1']);
    expect(redact('1.1.1.1 and 198.51.100.4 and 203.0.113.7', known)).toBe(`1.1.1.1 and ${WITHHELD} and 203.0.113.7`);
  });
});
