# Corrections to run 20261221-123738

## Relays dropped: published 2, 2, 1; the files now say 1, 1, 1

**What was published.** `failure-timeline.json`, `escape.md` and
`routing-report.md` gave "relays dropped" per tunnel-failure sample as
2, 2, 1 (commit `ca3b692`). The README turned that into "2, 2 and 1 open relays
were cut" (commit `0e739b2`).

**Why it was wrong.** Each sample counted the `tunnelled` /
`tunnel_failed` flow lines whose start time (`t`) fell in a window from just
before the blackhole to 3 s after the sample's last request. Consecutive
windows overlapped by about 3.5 s, so one line could count in two samples.
`flows.jsonl` has exactly three such lines (ids 1698, 1753, 1807). Line 1753
was counted in samples 1 and 2, and line 1807 in samples 2 and 3. The sum was
5 for 3 distinct relays.

**The corrected rule** (plan, "Rulings after the review of Tasks 5b to 7"
(1); code `4a90e68`): a line counts as a relay cut by the watchdog only if it
is `tunnelled` with reason `tunnel_failed` and was logged between that
sample's blackhole and its `ready_at`. A line counts in one sample at most,
and sample windows must not overlap. A flow-log line is written when its flow
ends, so the time it was logged is `t + ms_total`. `t` is "when the
connection was accepted" (`crates/airlock-exit/src/flowlog.rs`,
`FlowRecord.t`), and `seq` is assigned when a line is written
(`docs/exit.md`, Flow log). Here the `seq` order of neighbouring lines
follows `t + ms_total`: for example, seq 1478, 1479 and 1480 were logged at
12:52:55.779, 12:52:55.779 and 12:52:55.778.

**What the files say now** (re-decided from the committed
`observations.json` with `airlock escape --redecide`, commit `c80b916`;
`flows.jsonl` and `observations.json` are unchanged):

| sample | blackhole | line | opened (`t`) | logged (`t + ms_total`) | declared failed | ready again |
|---|---|---|---|---|---|---|
| 1 | 12:51:45.707 | 1698 | 12:51:37.036 | 12:52:55.779 | 12:52:55.779 | 12:53:14.550 |
| 2 | 12:53:35.557 | 1753 | 12:53:27.424 | 12:54:34.554 | 12:54:34.555 | 12:54:57.810 |
| 3 | 12:55:26.958 | 1807 | 12:55:18.217 | 12:56:17.821 | 12:56:17.821 | 12:57:24.185 |

Each line is the connection its sample held open (opened about 8 s before the
blackhole). Each was logged at the moment exit declared the tunnel failed. So
in every sample the watchdog cut exactly one open relay: 1, 1, 1. The
independent review expected 0, because it read `t` as the time a line was
logged. The windows do not overlap, and run `20261221-111958` stays at 0, 0, 0
under the same rule.

## Other corrections in this run's files (same commits)

- `routing-report.md`, Part 1: `opbnb-testnet.publicnode.com:443` was shown as
  "Seen in: measure". The manifest gives that line (seq 1688, id 1942) to the
  measure stage, but it is the agent's WebSocket subscription. It was logged
  after the agent stage ended, and `agent.json` matches it to `subscribe`. It
  now says "agent".
- `routing-report.md`, Part 4: Greenfield's one failed mixnet attempt was the
  client's own 10 s connect timeout. It now counts as timed out ("1 failed,
  1 timed out"; it said 0 timed out).
- `routing-report.md`, header: "1 earlier build of this exit did not become
  ready" was inferred from tunnel generation 2. exit bumps the generation on
  every lifecycle change and does not record which change it was, so the
  header now says that this is an inference.
- `agent.json` was re-matched from `flows.jsonl` after the run (commit
  `63effd3`), and that was not said in the README or the report. It has now
  been re-matched again from the file as first committed (`ca3b692`), so it
  records `first_decision`. Under the rule that an ok step needs a tunnelled
  TCP line, the match made on the day gives FAIL (`subscribe` had only its DNS
  line). The report's Limits and the README now say so.
- `escape.json`: `guard-doc` `ipv6-connect` is `skipped` and no longer carries
  a detection flag. No verdict, count or headline changed.

All four parts of the routing report remain PASS under the stricter rules.
The run did not record `tcpdump -r`'s exit status, so its captures were judged
by packet count, and the report's Limits say so.

## Correction to this file (after the review of Tasks 8 and 9)

The relays section above says "line 1698", "Line 1753", "line 1807" and
heads a table column "line". Those numbers are flow ids (the `id` field),
not line numbers and not `seq`. The same three flow-log lines have `seq`
1479, 1529 and 1577. "Line 1753 was counted in samples 1 and 2" means the
line with id 1753 (seq 1529); "line 1807 in samples 2 and 3" the line with
id 1807 (seq 1577). The paragraph about seq 1478 to 1480 uses `seq`. The
text above is left as first published.

## Report re-rendered after the first keyed run (2026-12-22)

`routing-report.md` and `routing-report.json` were re-rendered from this
run's committed files (`airlock report --run` at commit `c886088`, whose
report wording is from `9424592`) after the
report gained two statements: Part 4 says it measures time only (its
signed-transaction flow is a timed broadcast, not the agent's transactions),
and Limits says that no Result judges whether the agent's steps succeeded,
with their counts (`agent_steps` in the JSON). No verdict, count or table row
changed; all four parts remain PASS.
