Fixed inputs for the page's unit tests, so no test that asserts on particular
agent step states depends on which run `runs/latest` points at. Copies, not
edited, of committed run files:

- `agent-nokey.json`: `runs/20261221-151340/agent.json` (no key: signing steps skipped)
- `agent-keyed.json`: `runs/20261221-214149/agent.json` (a key: all five steps ok)
- `agent-keyed-first.json`: `runs/20261221-195149/agent.json` (the first keyed run, all five steps failed; see its CORRECTIONS.md)
