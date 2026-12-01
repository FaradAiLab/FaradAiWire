---
title: "faradaiwire connect"
description: "Run an interactive stdio-to-SSE/HTTP MCP bridge into a running FaradAiWire gateway instance."
---

# `faradaiwire connect` 🔗

The `connect` command acts as a local JSON-RPC stdio-to-SSE/HTTP bridge used by native MCP clients (Cursor, Claude Desktop, Windsurf, Antigravity, Gemini CLI) to connect through a running FaradAiWire gateway on port `19410`.

If the gateway daemon is offline and `--host` targets loopback, `connect` automatically spawns a detached background `faradaiwire run` daemon (unless `--no-spawn` is passed).

---

## Syntax

```bash
faradaiwire connect [flags]
```

> [!NOTE]
> `connect` does **not** register servers inside `config.yaml` and does **not** accept `--config`; to import existing IDE MCP configs into FaradAiWire, use [`faradaiwire adopt`](/docs/wire/05-cli-reference/adopt/).

---

## Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| **`--profile <name>`** | `default` | Target Security Profile name (`GET /sse/{profile}` and `POST /message`). |
| **`--host <host>`** | `127.0.0.1` | Gateway ingress host address. |
| **`--port <port>`** | Active config `listen_port` or `19410` | Gateway ingress port. |
| **`--token <token>`** | Auto-discovered | Optional MCP Ingress Bearer token (`faw_live_...`). |
| **`--no-spawn`** | `false` | Fail instead of auto-spawning the background daemon when offline. |

---

## Token & Environment Handling

- **Resolution order:** `--token` flag → `AGENT_API_KEY` environment variable → auto-discovered/provisioned active key in `$FARADAI_WIRE_HOME/keys/api_keys.json` (on loopback).
- Non-loopback plain HTTP connections are rejected unless `FARADAI_WIRE_ALLOW_INSECURE_HTTP=true` is explicitly set (prefer HTTPS or SSH tunneling).
- If `faradaiwire connect` auto-spawns the gateway daemon, `AGENT_API_KEY` is scrubbed from the spawned daemon environment so downstream stdio MCP subprocesses cannot inherit the client ingress token.

---

## Example Native Client Entry

```json
{
  "mcpServers": {
    "farad-ai-wire": {
      "command": "faradaiwire",
      "args": ["connect", "--profile", "cursor"]
    }
  }
}
```
