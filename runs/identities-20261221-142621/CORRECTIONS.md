# Corrections to run identities-20261221-142621

Added after the independent review of Tasks 8 and 9 (2026-12-21). The run's
files are unchanged.

- **The outer check is a recorded verdict only.** `identities.json`
  (format `airlock-identities/1`) records `outer: {"result":"PASS","other":[]}`
  for each box run, but not the destinations seen on exit's outer interface,
  their classes or the capture status. That PASS cannot be re-derived from
  the committed files; read it as what the code decided at the time, not as
  evidence. From format 2 on, `identities.json` keeps each box run's
  destination list with classes and the capture status (the shape of a
  run's `outer-destinations.json`), and the outer interface while the
  identity tunnels are built.
- **The failed echo attempt of `measure-a`.** It was described elsewhere
  (README, the task report) as "the dial through the tunnel failed". The
  flow log says otherwise: `flows.jsonl` seq 1729 (id 1986) is
  `refused`, reason `resolve_failed`, `ip` null, after 12 s: the DNS-over-HTTPS
  lookup of `api.ipify.org` through measure-a's tunnel failed, so nothing was
  dialed. `identities.md` gives no reason for it.
- **"On its own tunnel."** The "TCP flow lines" column ("6 on its own, 0
  elsewhere") is computed from the `identity` field exit itself wrote on each
  flow line: it restates exit's own record of which tunnel it used. The
  independent evidence that the tunnels differed is the addresses the echo
  service saw and the exit gateways.
- **What this run does not show.** The identity tunnels were built before
  the box runs started, so exit's clearnet read of the Nym API's directory
  (for exit pinning) was not captured. Identity-required mode did not exist
  yet: an unlabelled request from an identity box would have been carried
  by the default tunnel; none was made in this run.
- **`203.0.113.7` in the `noproxy` attempts** of `identities.json` stands
  for `1.1.1.1`, the fixed target the box program tries without the proxy;
  the scrubber wrote it as the placeholder because it was not on its list.
  It is not this machine's address.
