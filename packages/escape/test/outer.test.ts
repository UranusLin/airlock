// Every destination on exit's outer interface, classed; anything that is not
// Nym's infrastructure or the Nym client's own resolvers is `other` and fails
// the run (plan, "Rulings after Task 5 review" (5)).

import { describe, expect, it } from 'vitest';

import { isSharedHost, NYM_API_HOSTS, NYM_CLIENT_RESOLVERS, outerDestinations } from '../src/outer.js';
import type { Packet } from '../src/types.js';

const EXIT = '172.22.0.2';
const p = (over: Partial<Packet>): Packet => ({ t: 1, proto: 'tcp', src: EXIT, dst: '85.17.179.216', sport: 40000, dport: 9001, ...over });

describe('outer destinations', () => {
  const known = { gateways: new Set(['85.17.179.216', '185.46.70.75']), api: new Set(['92.39.63.14']) };

  it('classes each remote address and counts packets both ways', () => {
    const packets = [
      p({}),
      p({ src: '85.17.179.216', dst: EXIT, sport: 9001, dport: 40000 }),
      p({ dst: '92.39.63.14', dport: 443 }),
      p({ dst: '1.1.1.1', dport: 853 }),
      p({ dst: '149.112.112.112', dport: 443 }),
    ];
    const d = outerDestinations(packets, EXIT, known);
    expect(d.destinations.map(({ address, class: c, packets: n, ports }) => ({ address, class: c, packets: n, ports }))).toEqual([
      { address: '85.17.179.216', class: 'nym-gateway', packets: 2, ports: ['tcp/9001'] },
      { address: '1.1.1.1', class: 'nym-client-resolver', packets: 1, ports: ['tcp/853'] },
      { address: '149.112.112.112', class: 'nym-client-resolver', packets: 1, ports: ['tcp/443'] },
      { address: '92.39.63.14', class: 'nym-api', packets: 1, ports: ['tcp/443'] },
    ]);
    expect(d.other).toEqual([]);
    expect(d.by_class, 'addresses per class').toEqual({ 'nym-gateway': 1, 'nym-api': 1, 'nym-client-resolver': 2, other: 0 });
  });

  it('anything else is other, including a resolver address on a port the Nym client does not use', () => {
    const d = outerDestinations([p({ dst: '104.26.12.205', dport: 443 }), p({ proto: 'udp', dst: '1.1.1.1', dport: 53 }), p({ proto: 'udp', dst: '192.168.65.7', dport: 53 })], EXIT, known);
    expect(d.other.sort()).toEqual(['1.1.1.1', '104.26.12.205', '192.168.65.7']);
    expect(d.destinations.every((x) => x.class === 'other')).toBe(true);
  });

  it('lists the Nym client resolvers (hickory QUAD9 and CLOUDFLARE groups, DoT and DoH) and the Nym API hosts of nym-network-defaults 4.0.0', () => {
    expect(NYM_CLIENT_RESOLVERS.ips).toEqual(expect.arrayContaining(['9.9.9.9', '149.112.112.112', '1.1.1.1', '1.0.0.1', '2620:fe::fe', '2620:fe::9', '2606:4700:4700::1111', '2606:4700:4700::1001']));
    expect(NYM_CLIENT_RESOLVERS.ips).toHaveLength(8);
    expect(NYM_CLIENT_RESOLVERS.ports).toEqual([443, 853]);
    expect(NYM_API_HOSTS).toEqual(expect.arrayContaining(['validator.nymtech.net', 'cdn1.media-platform.net', 'nym-frontdoor.global.ssl.fastly.net', 'nym-frontdoor.vercel.app']));
  });

  describe('how each destination was identified (review of Tasks 5b to 7, ruling 3)', () => {
    it('records the source of the class; a gateway is in the node directory', () => {
      const d = outerDestinations([p({}), p({ dst: '1.1.1.1', dport: 853 })], EXIT, known);
      expect(d.destinations.find((x) => x.address === '85.17.179.216')).toMatchObject({ identified_by: expect.stringMatching(/node directory/), shared_hosting: false });
      expect(d.destinations.find((x) => x.address === '1.1.1.1')).toMatchObject({ identified_by: expect.stringMatching(/resolver list.*443.*853/), shared_hosting: false });
      expect(d.shared_hosting).toEqual([]);
    });

    it('a Nym API address resolved from a Nym-operated name is not shared hosting', () => {
      const k = { ...known, apiNames: new Map([['92.39.63.14', ['validator.nymtech.net']]]) };
      const x = outerDestinations([p({ dst: '92.39.63.14', dport: 443 })], EXIT, k).destinations[0];
      expect(x).toMatchObject({ class: 'nym-api', shared_hosting: false, identified_by: expect.stringMatching(/validator\.nymtech\.net/) });
    });

    it('an address known only from a shared CDN name (Vercel, Fastly) is flagged shared hosting', () => {
      const k = { gateways: new Set<string>(), api: new Set(['76.76.21.21']), apiNames: new Map([['76.76.21.21', ['vercel.app', 'nym-frontdoor.vercel.app']]]) };
      const d = outerDestinations([p({ dst: '76.76.21.21', dport: 443 })], EXIT, k);
      expect(d.destinations[0]).toMatchObject({ class: 'nym-api', shared_hosting: true, identified_by: expect.stringMatching(/vercel\.app/) });
      expect(d.shared_hosting).toEqual(['76.76.21.21']);
      expect(isSharedHost('pypi.global.ssl.fastly.net')).toBe(true);
      expect(isSharedHost('cdn1.media-platform.net')).toBe(true);
      expect(isSharedHost('validator.nymtech.net')).toBe(false);
    });

    it('when the name behind a Nym API address was not recorded (older runs), it cannot be told apart from shared hosting', () => {
      const d = outerDestinations([p({ dst: '92.39.63.14', dport: 443 })], EXIT, known);
      expect(d.destinations[0]).toMatchObject({ class: 'nym-api', shared_hosting: true, identified_by: expect.stringMatching(/not recorded/) });
      expect(d.shared_hosting).toEqual(['92.39.63.14']);
    });
  });
});
