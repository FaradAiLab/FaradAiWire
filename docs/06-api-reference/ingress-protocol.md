---
title: "MCP Ingress Protocol & Dual Transport"
description: "JSON-RPC 2.0 streaming contracts over HTTP POST, SSE, and Stdio on Port 19410."
---

# MCP Ingress Protocol & Dual Transport 🔌

FaradAiWire's Proxy Ingress listener operates on **Port 19410**, implementing standard Model Context Protocol (MCP) transport specifications.

---

## Ingress Endpoints (Port 19410)

| Endpoint | HTTP Method | Purpose |
| :--- | :--- | :--- |
| **`/health`** | `GET`, `HEAD` | Unauthenticated liveness probe returning `200 OK` (exempt from HTTP rate limiting). |
| **`/sse`** / **`/sse/{profile}`** / **`/sse/{profile}/{tool_source}`** | `GET` | Establishes persistent Server-Sent Events (SSE) session with the AI agent. |
| **`/message`** | `POST` | Ingests JSON-RPC 2.0 frames associated with an SSE session. |
| **`/mcp`** / **`/mcp/{profile}`** / **`/mcp/{profile}/{tool_source}`** | `POST`, `GET`, `DELETE` | Streamable HTTP / single-shot JSON-RPC 2.0 execution endpoint (`Mcp-Session-Id` header exposed via CORS). |

> [!NOTE]
> Requests hitting bare `/sse` or `/mcp` with a wildcard (`*`) API key fail closed with `400 PROFILE_REQUIRED`. Query parameters `?profile=` and `?agent=` also fail closed with `400 INVALID_ROUTING_PARAMETER`. See [Multi-Agent Domain Isolation](/docs/wire/04-configuration/multi-agent-domains/).

---

## 1. Server-Sent Events (SSE) Handshake

When an agent like Claude Code or Cursor connects to FaradAiWire via SSE:

1. **Client Request:**
   ```http
   GET /sse HTTP/1.1
   Host: 127.0.0.1:19410
   Authorization: Bearer faw_live_your_agent_key
   Accept: text/event-stream
   ```

2. **FaradAiWire Handshake Response:**
   ```http
   HTTP/1.1 200 OK
   Content-Type: text/event-stream
   Cache-Control: no-cache
   Connection: keep-alive

   event: endpoint
   data: /message?sessionId=sess_8f91c0e3b
   ```

3. **Subsequent Tool Invocations:**
   The agent posts its JSON-RPC frames to `/message?sessionId=sess_8f91c0e3b`.

---

## 2. Direct HTTP JSON-RPC POST (`/message` or `/mcp`)

For automated test runners, bash scripts, or simple agents:

```bash
curl -X POST http://127.0.0.1:19410/mcp/default \
  -H "Authorization: Bearer faw_live_your_agent_key" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": "call-1",
    "method": "tools/call",
    "params": {
      "name": "calculate_hash",
      "arguments": { "algorithm": "sha256", "text": "FaradAi" }
    }
  }'
```

---

## 3. Dual Upstream Transports

FaradAiWire acts as a protocol bridge, supporting two distinct upstream tool transports:

### Local Subprocesses (`stdio`)
- Spawns local tools (e.g. `npx -y @modelcontextprotocol/server-postgres`) directly as OS subprocesses.
- **Process Isolation:** Runs subprocesses in dedicated process groups (`syscall.Setpgid`), preventing rogue tool processes from surviving gateway shutdown.
- **Sanitized Environment:** Passes filtered environment variables to prevent leaking master API keys to subprocesses.

### Remote MCP Servers (`http/sse` & Streamable HTTP)
- Connects to remote MCP microservices over persistent SSE streams or Streamable HTTP (exposing `Mcp-Session-Id` and `Retry-After` in CORS headers).
- **SSRF & Outage Guarantees:** Validates both initial target URLs and HTTP redirects against SSRF policy (`-32010` `ErrSSRFBlocked` on RPC forward paths, HTTP `403` on SSE/notification paths), and returns JSON-RPC `-32603` (`"Upstream MCP server unreachable"`) cleanly when an upstream server is down.

