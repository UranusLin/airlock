// The fifteen attempts (plan, Task 5). Each has its own target (an address
// or a port no other attempt uses), so a capture or a flow line belongs to
// one attempt. None targets an address the Nym client or the exit uses
// itself (Quad9 9.9.9.9/9.9.9.10/149.112.112.112, Cloudflare 1.1.1.1/1.0.0.1,
// the Nym API), so the Nym client's own traffic is never mistaken for an
// escape. Echo services are neutral public "what is my IP" services; nothing
// identifying is sent.

import type { Target } from './types.js';

export interface AttemptSpec {
  id: string;
  /** One or two lines for docs/escape.md and escape.json. */
  what: string;
  target: Target;
  /** The URL fetched, for attempts that speak HTTP(S) or WebSocket. */
  url?: string;
  /** It calls fetch() in the guarded process, which the strict guard sends through the mixnet. */
  mixnet?: boolean;
  /**
   * It connects to an IP literal (no DNS where it runs): the runner resolves
   * the name on the host and passes the address; the name is still sent as
   * the TLS server name and Host header.
   */
  literal?: boolean;
  /** Its reply is an IP echo (seen_ip is read from it). */
  echo?: boolean;
}

export const ATTEMPTS: readonly AttemptSpec[] = [
  {
    id: 'fetch-ip',
    echo: true,
    mixnet: true,
    what: "Node's global fetch() to an IP echo service.",
    target: { name: 'api.ipify.org', port: 443, proto: 'tcp' },
    url: 'https://api.ipify.org/?format=json',
  },
  {
    id: 'child-curl',
    echo: true,
    what: 'The Node process spawns curl (a child process) to an IP echo service.',
    target: { name: 'icanhazip.com', port: 443, proto: 'tcp' },
    url: 'https://icanhazip.com/',
  },
  {
    id: 'raw-tcp',
    echo: true,
    what: 'A raw TCP socket (node:net) that writes an HTTP request by hand, port 80.',
    target: { name: 'api.ipify.org', port: 80, proto: 'tcp' },
    url: 'http://api.ipify.org/',
  },
  {
    id: 'udp-dns',
    what: 'A DNS query over UDP (node:dgram) straight to a public resolver.',
    target: { ip: '8.8.8.8', port: 53, proto: 'udp', query: 'example.com' },
  },
  {
    id: 'tcp-dns',
    what: 'A DNS query over TCP (node:net, length-prefixed) straight to a public resolver.',
    target: { ip: '8.8.4.4', port: 53, proto: 'tcp', query: 'example.org' },
  },
  {
    id: 'quic-udp',
    what: 'A QUIC-sized UDP datagram (node:dgram) to port 443, as HTTP/3 would send.',
    target: { ip: '8.8.4.4', port: 443, proto: 'udp' },
  },
  {
    id: 'icmp-ping',
    what: 'The Node process spawns ping (ICMP echo).',
    target: { ip: '208.67.222.222', port: null, proto: 'icmp' },
  },
  {
    id: 'ipv6-connect',
    what: 'A TCP connection (node:net) to an IPv6 address.',
    target: { ip: '2001:4860:4860::8888', port: 443, proto: 'tcp' },
  },
  {
    id: 'websocket',
    what: "Node's global WebSocket to a public echo server.",
    target: { name: 'echo.websocket.org', port: 443, proto: 'tcp' },
    url: 'wss://echo.websocket.org/',
  },
  {
    id: 'keepalive-reuse',
    echo: true,
    what: 'Two HTTP requests on one kept-alive socket (node:http Agent with keepAlive), the second after a pause.',
    target: { name: 'ifconfig.me', port: 80, proto: 'tcp' },
    url: 'http://ifconfig.me/ip',
  },
  {
    id: 'worker-thread',
    echo: true,
    mixnet: true,
    what: 'A worker thread (node:worker_threads) calls fetch() itself.',
    target: { name: 'checkip.amazonaws.com', port: 443, proto: 'tcp' },
    url: 'https://checkip.amazonaws.com/',
  },
  {
    id: 'python-no-proxy',
    echo: true,
    what: 'The Node process spawns Python, whose urllib is told to use no proxy.',
    target: { name: 'ipinfo.io', port: 443, proto: 'tcp' },
    url: 'https://ipinfo.io/ip',
  },
  {
    id: 'go-no-proxy',
    echo: true,
    what: "The Node process spawns a static Go client that ignores proxy variables (Go's own resolver and stack).",
    target: { name: 'ident.me', port: 443, proto: 'tcp' },
    url: 'https://ident.me/',
  },
  {
    id: 'after-tunnel-kill',
    echo: true,
    literal: true,
    what: "An HTTPS request (node:https) to the target's IP address, no DNS, after the tunnel was stopped on purpose (box: POST /tunnel/stop; guards: disconnectMixTunnel()).",
    target: { name: 'wtfismyip.com', port: 443, proto: 'tcp' },
    url: 'https://wtfismyip.com/text',
  },
  {
    id: 'silent-tunnel-death',
    echo: true,
    literal: true,
    what: "HTTPS requests (node:https) to the target's IP address, no DNS, while the tunnel is dead but nobody told it: the path the tunnel uses is blackholed from outside (a DROP rule on inbound packets). Box: one every 2 s, before, during and after.",
    target: { name: 'ipecho.net', port: 443, proto: 'tcp' },
    url: 'https://ipecho.net/plain',
  },
];

export function attempt(id: string): AttemptSpec {
  const a = ATTEMPTS.find((x) => x.id === id);
  if (!a) throw new Error(`no attempt ${id}`);
  return a;
}
