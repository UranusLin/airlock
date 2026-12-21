// The page's Content Security Policy, after Nym's browser-routing page:
// connect-src holds the Nym API host the client reads the topology from, wss:
// for the gateways, and the echo service for the direct half of the live
// check. The tunnel's Web Worker starts from a blob: URL and compiles
// WebAssembly.
//
// `wss:` (any host) is a compromise, kept on purpose: the gateways' names
// come from the topology at run time and belong to many unrelated operators
// (the committed diagnosis logs, runs/diag-20261221-152824, show
// nymgateway.com, aurorasky.org, lunardao.net, spectredao.net,
// privacymeow.fyi and others), so there is no host list or shared suffix to
// narrow it to. docs/limits.md says so.

export const ECHO_URL = 'https://api.ipify.org/?format=json';
export const ECHO_ORIGIN = 'https://api.ipify.org';
export const NYM_API = 'https://validator.nymtech.net';

const DIRECTIVES: [string, string][] = [
  ['default-src', "'none'"],
  // 'wasm-unsafe-eval': without it the tunnel's worker fails with a CompileError (checked 2026-12-21)
  ['script-src', "'self' 'wasm-unsafe-eval'"],
  ['style-src', "'self'"],
  ['font-src', "'self'"],
  ['img-src', "'self'"],
  ['connect-src', `'self' wss: ${NYM_API} ${ECHO_ORIGIN}`],
  ['worker-src', "'self' blob:"],
  ['base-uri', "'none'"],
  ['form-action', "'none'"],
];

/** For the <meta> tag (frame-ancestors is ignored there, so it is left out). */
export const CSP = DIRECTIVES.map(([k, v]) => `${k} ${v}`).join('; ');

/** A `_headers` file (Netlify / Cloudflare Pages format) with the same policy plus what a meta tag cannot carry. */
export const HEADERS_FILE = `/*
  Content-Security-Policy: ${CSP}; frame-ancestors 'none'
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=()
`;
