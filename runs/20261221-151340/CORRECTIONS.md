# Corrections to run 20261221-151340

The run's files are unchanged; this note says how to read one value.

- **`203.0.113.7` in the identities `noproxy` attempts.** In
  `identities.json` (runs `measure-a` and `measure-b`, `noproxy.target` and
  `noproxy.error`), `203.0.113.7` stands for `1.1.1.1`, the fixed target the
  box program tries without the proxy (`packages/report/box/identity.ts`:
  `curl --noproxy '*' https://1.1.1.1`). The scrubber writes every public
  address it has no reason to keep as `203.0.113.7`, the placeholder this
  repository otherwise uses for this machine's own address; `1.1.1.1` was not
  on its list in this run. It is not this machine's address. Fixed for later
  runs (the identities scrubber keeps that target).

## Report re-rendered after the first keyed run (2026-12-22)

`routing-report.md` and `routing-report.json` were re-rendered from this
run's committed files (`airlock report --run` at commit `c886088`, whose
report wording is from `9424592`) after the
report gained two statements: Part 4 says it measures time only (its
signed-transaction flow is a timed broadcast, not the agent's transactions),
and Limits says that no Result judges whether the agent's steps succeeded,
with their counts (`agent_steps` in the JSON). No verdict, count or table row
changed; all four parts remain PASS.
