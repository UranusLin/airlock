# MCP hosts: the BNB Chain MCP server inside Airlock

An MCP host (Claude Code, Cursor, any client that starts a server over
stdio) can run the unmodified BNB Chain MCP server inside the box: the
host starts `airlock run -- npx -y @bnb-chain/mcp@1.6.0`, `airlock run`
starts a fresh box container, and the server's stdin and stdout are the
host's. Everything the server sends to the network leaves through exit's
Nym tunnel or is refused; nothing is fetched at run time (`@bnb-chain/mcp`
1.6.0 is installed in the box image and npm runs offline there).

## The recipes

`examples/claude-code.mcp.json` (Claude Code's project `.mcp.json`) and
`examples/cursor.mcp.json` (Cursor's `.cursor/mcp.json` or
`~/.cursor/mcp.json`) hold the same server entry:

```json
{
  "mcpServers": {
    "bnb-chain-airlock": {
      "command": "node",
      "args": [
        "/ABSOLUTE/PATH/TO/airlock/packages/cli/dist/index.js",
        "run",
        "--",
        "npx",
        "-y",
        "@bnb-chain/mcp@1.6.0"
      ]
    }
  }
}
```

Replace `/ABSOLUTE/PATH/TO/airlock` with the path of your clone. The
command is the clone's built CLI (`pnpm install && pnpm build`), started
with `node`: that is how the `airlock` command exists in a clone (the
README's `alias airlock=...`), and an alias is not seen by a host. If you
put `airlock` on your `PATH` yourself (for example `pnpm link --global` in
`packages/cli`, or a symlink to `packages/cli/dist/index.js`), `"command":
"airlock"` with `"args": ["run", "--", "npx", "-y", "@bnb-chain/mcp@1.6.0"]`
is the same thing. The CLI finds the repository from its own location, so
the host may start it from any working directory.

Before you start the host:

- Run `airlock up` once and wait for `ready`. `airlock run` starts `exit`
  by itself when it is not running, but building a tunnel takes 15 to 60 s
  and a host may give up on a server that slow to answer `initialize`.
- A host launched from the Dock (macOS) may not have `node` and `docker` on
  its `PATH`. Then give `command` as the absolute path of `node`
  (`which node`) and add `"env": {"PATH": "<a PATH that has docker>"}`.
- Keys: the server reads `PRIVATE_KEY` only for signing tools. Airlock's
  testnet rule (`docs/bnb-stack.md`) concerns its own agent; the MCP server
  as a host runs it is not checked by Airlock for the chain id. Give it no
  key, or a testnet-only one, and see `docs/limits.md` on keys in a
  container's environment.
- Every box flow is in `airlock flows`; nothing the server does is hidden
  from the flow log.

Each identity (`docs/exit.md`, Identities) works the same way: add
`"--identity", "<label>"` after `"run"`, and the server's HTTPS requests use
that identity's own tunnel (a program in that box that ignores the proxy
settings cannot connect). Not checked with a host.

## How it was checked

The hosts themselves were **not** launched, and no Claude Code or Cursor
configuration was changed. What was checked is what a host does with the
recipe: `examples/mcp-check.mjs` reads a recipe, puts the clone's path in,
starts the command over stdio from a temporary directory, sends
`initialize`, `notifications/initialized` and `tools/list`, and requires
every line on the server's stdout to be JSON-RPC.

```sh
airlock up
node examples/mcp-check.mjs examples/claude-code.mcp.json
node examples/mcp-check.mjs examples/cursor.mcp.json
```

Results, both recipes, on 2026-12-21 (Docker Desktop on macOS):
[`runs/hosts-20261221-143043/`](../runs/hosts-20261221-143043/). The server
answered `initialize` (server `BNBChain MCP Server` 1.0.0, protocol
`2025-03-26`) and `tools/list` with 49 tools, in 0.8 s and 0.7 s; its
stdout held only JSON-RPC (2 lines). No flow line was written while it
started and listed its tools: nothing was fetched (the package is in the
image) and nothing was asked of the network. The tool calls themselves,
through the same server in the box, are in each run's `agent.json`
(`mcp-reads`) and Part 4 of the routing report.
