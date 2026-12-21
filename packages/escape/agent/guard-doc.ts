// guard-doc: Nym's Node bypass check exactly as its routing-report page
// gives it, and nothing more (the escape suite's `guard-doc` column).
// Loaded with `node --import ./guard-doc.ts app.ts`. Clean-room code written
// from https://nym.com/docs/developers/routing-report, section "Part 3 in
// Node.js: the bypass check" (read 2026-12-21). The page's own words on what
// it is: "Detection only, with the net.client.socket diagnostics channel";
// "It detects, but does not stop: The request has left when the check
// records it. Node.js has no in-process equivalent of Content Security
// Policy."
//
// As on the page: the Node version gate, a subscriber to
// `net.client.socket` installed before the first setupMixTunnel() call that
// records each socket's first connection attempt and the phase it opened in,
// tunnel hosts = hosts of the setup phase, bypass hosts = app-phase hosts
// that are not tunnel hosts, PASS or FAIL with exit code 1. It runs where the
// page runs it, in the main thread: the page lists "It sees one thread: A
// worker thread or a child process has its own channels", and its "What to
// do" column (subscribe in each thread, subscribe to `udp.socket`) is not
// part of the check, so it is not added. It stops nothing, wraps nothing and
// routes nothing: the program's own fetch() goes out directly unless the
// program calls mixFetch itself.
//
// Two additions that are not the check, for the harness only: the result is
// also printed as one `GUARD {json}` line (the page prints it with
// console.log, which is kept), at process exit, since the attempt program is
// the "app's flows"; and `globalThis.airlockGuard.disconnect()` calls
// disconnectMixTunnel() for the after-tunnel-kill attempt.

import dc from 'node:diagnostics_channel';
import type { Socket } from 'node:net';
import { isMainThread } from 'node:worker_threads';

import { disconnectMixTunnel, setupMixTunnel } from '@nymproject/mix-fetch';

if (isMainThread) {
  const [major = 0, minor = 0] = process.versions.node.split('.').map(Number);
  const supported = major === 22 ? minor >= 17 : major === 24 ? minor >= 2 : major >= 25;
  if (!supported) {
    console.error(`Node.js ${process.versions.node} does not publish every socket on net.client.socket. Use 22.17.0+ or 24.2.0+.`);
    process.exit(2);
  }
  const connections: Array<{ phase: string; host: string; port: number }> = [];
  let phase = 'setup';
  const onSocket = (msg: unknown): void => {
    const { socket } = msg as { socket: Socket };
    const openedIn = phase;
    let host: string | undefined;
    let recorded = false;
    // `lookup` gives the host name. It does not fire when the URL holds an IP address.
    socket.once('lookup', (_error: Error | null, _address: string, _family: number, name: string) => {
      host = name;
    });
    // One attempt per address family can fire for one socket. Record the first.
    socket.on('connectionAttempt', (ip: string, port: number) => {
      if (recorded) return;
      recorded = true;
      connections.push({ phase: openedIn, host: host ?? ip, port });
    });
  };
  dc.subscribe('net.client.socket', onSocket);
  await setupMixTunnel();
  phase = 'app';
  // ... the app's flows run here (the attempt program, after this module) ...

  (globalThis as unknown as { airlockGuard: { disconnect: () => Promise<void> } }).airlockGuard = {
    disconnect: () => disconnectMixTunnel(),
  };

  process.on('exit', () => {
    dc.unsubscribe('net.client.socket', onSocket);
    const tunnelHosts = new Set(connections.filter((c) => c.phase === 'setup').map((c) => c.host));
    const bypassHosts = new Set(connections.filter((c) => c.phase === 'app' && !tunnelHosts.has(c.host)).map((c) => c.host));
    console.log('tunnel hosts:', [...tunnelHosts].join(', '));
    console.log(bypassHosts.size === 0 ? 'PASS' : `FAIL, direct connections to ${[...bypassHosts].join(', ')}`);
    const report = {
      variant: 'doc',
      thread: 'main',
      tunnel_hosts: [...tunnelHosts],
      bypass_hosts: [...bypassHosts],
      blocked: [],
      result: bypassHosts.size === 0 ? 'PASS' : 'FAIL',
    };
    process.stdout.write(`GUARD ${JSON.stringify(report)}\n`);
    // The page ends with process.exit(bypassHosts.size === 0 ? 0 : 1); inside an exit handler that is the exit code.
    process.exitCode = bypassHosts.size === 0 ? 0 : 1;
  });
}
