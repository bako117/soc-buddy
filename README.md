# SOC Monkey

A small, local SOC assistant. You chat with a model running in [Ollama](https://ollama.com), and it investigates by calling tools from any [MCP](https://modelcontextprotocol.io) server you connect, such as your SIEM.

## What it does

- Chat loop with memory, powered by a local Ollama model.
- Connects to MCP servers over HTTP or stdio, configured in `mcp_servers.json` or live with `/mcp` commands.
- Tools are **default-deny**: a server you add exposes nothing until you allow specific tools.
- Every tool call goes through checks: allowlist, definition pinning, optional per-tool guards, optional approval prompt, output truncation, and an audit log.

## Requirements

- Python 3.10+
- [Ollama](https://ollama.com) running locally with a tool-capable model (the default is `gpt-oss:20b`; change `MODEL` in `agent.py`)
- An MCP server to connect to

```
pip install ollama mcp python-dotenv
```

## Setup

1. Copy `.env.example` to `.env` and fill in your values. `.env` is gitignored. Secrets only ever go here, never in `mcp_servers.json`.
2. Run the agent:

```
python agent.py
```

On first run it creates `mcp_servers.json`. If a server can't connect, the agent prints why and keeps running.

## Adding an MCP server

Inside the agent:

```
/mcp add <name> http <url> --header "Authorization: Bearer ${MY_TOKEN}"
/mcp add <name> stdio <command> [args...] --env SOME_VAR
/mcp tools <name>                 # see what the server offers
/mcp allow <name> <tool>          # allow a tool (asks before each call by default)
```

`${MY_TOKEN}` is read from `.env` when connecting. Literal secrets typed into a header are rejected.

Other commands: `/mcp list`, `remove`, `enable`, `disable`, `deny`, `mode`, `pin`, `reload`, `help`.

## Security model

- Only lines **you** type starting with `/` run commands. The model cannot add servers or grant itself tools.
- Servers must use `https://` (or localhost). Plain `http://` to another host needs an explicit `"allow_insecure_http": true` on that server.
- If a tool's definition changes after you approved it, it is blocked until you review and re-pin it.
- Tool output is wrapped and marked as untrusted data, since logs can contain attacker-written text.
- Local (stdio) servers run a program on your machine, so adding one requires typing the server's name to confirm, and the program only receives the environment variables you list.
- Every tool call and config change is written to `logs/` (gitignored). Logs may contain sensitive search terms.
- Give the account behind any SIEM token a **read-only** role. The agent's guards are a second line of defence, not the first.

## Project layout

| File | Purpose |
|---|---|
| `agent.py` | Chat loop and model/tool loop |
| `config.py` | Load, validate and save `mcp_servers.json` |
| `mcp_manager.py` | MCP connections |
| `policy.py` | Checks every tool call must pass |
| `commands.py` | The `/mcp` commands |
| `guards.py` | Per-tool argument guards |
| `audit.py` | Audit log |
| `test_servers/echo_server.py` | Tiny local MCP server for trying `/mcp add` |
