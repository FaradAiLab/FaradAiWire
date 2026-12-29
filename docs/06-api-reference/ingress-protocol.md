---
title: "MCP Ingress Protocol & Dual Transport"
description: "JSON-RPC 2.0 streaming contracts for FaradAiWire Proxy Ingress on port 19410, covering Streamable HTTP, SSE, stdio bridges, and Bearer auth."
---

# MCP Ingress Protocol & Dual Transport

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
   data: /message?sessionId=sess_0123456789abcdef01234567
   ```

3. **Subsequent Tool Invocations:**
   The agent posts its JSON-RPC frames to `/message?sessionId=sess_0123456789abcdef01234567`.

---

## 2. Direct HTTP JSON-RPC POST (`/message` or `/mcp`) & Session Identity

FaradAiWire enforces strict gateway session boundaries across Streamable HTTP (`/mcp`), legacy SSE (`/sse` + `/message`), and stdio proxy (`stdio_<24-hex>` minted once per process startup and preserved across auto-restart):

- **Cryptographic Gateway IDs & Validation:** Minted gateway session IDs use `crypto/rand` (`sess_<24-hex>` on HTTP/SSE, `stdio_<24-hex>` on Stdio). Client-supplied `Mcp-Session-Id` / `?sessionId=` values longer than `128` bytes or containing characters outside `[A-Za-z0-9._:-]` fail fast with `400 Bad Request`.
- **Streamable HTTP (`POST /mcp`):**
  - `initialize` (with or without header) mints a persistent session and echoes `Mcp-Session-Id: sess_<24-hex>`.
  - Unrecognized but syntactically valid `Mcp-Session-Id` headers transparently rehydrate an `AgentSessionBridge` (no `404` session lockout for IDE clients such as Cursor, Windsurf, or Claude Code).
  - Headerless non-`initialize` calls (for example automated `curl` single-shot `tools/call`) execute as stateless invocations with empty `session_id = ""` and omit `Mcp-Session-Id` from the response.
- **Session Ownership Isolation:** Every active stateful session is bound at creation to `(profile, api_key_id)`. Cross-profile or cross-key reuse of an existing session ID is rejected with `403 Forbidden` (`SESSION_ACCESS_DENIED`) and logged as a control-plane security event.
- **Bidirectional Upstream Isolation:** Client `Mcp-Session-Id` headers are stripped before forwarding upstream; upstream `Mcp-Session-Id` headers are stored internally per session rather than leaked back to agents; and Direct Mode SSE rewrites upstream `/message?...` endpoint frames behind gateway `sess_<24-hex>` session IDs.
- **Trace Correlation (`trace_id`):** Incoming requests may supply `X-Trace-ID`, W3C `traceparent`, or JSON-RPC `params._meta.trace_id`; when omitted, `trace_id` defaults to the per-call invocation `id`.

Single-shot example (stateless `session_id = ""`):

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

### MCP Client Identity (`params.clientInfo`)

When multiple client applications (or custom agent scripts) share the same **Security Profile** and `Agent` API key, FaradAiWire attributes telemetry, HITL prompts, and security events to each client automatically with **zero extra headers or flags** by extracting the standard MCP `initialize` handshake's `params.clientInfo` (`name` and optional `version`).

> [!NOTE]
> `client_name` and `client_version` are **observability-only** (self-asserted by the connecting client). FaradAiWire never uses `clientInfo` for RBAC, DLP policy enforcement, routing, or rate limits.

Custom agent developers only need to perform standard MCP `initialize` before calling `tools/call`:

- **Python (`mcp` SDK):** Pass `client_info=Implementation(name="billing-worker", version="1.2.0")` when constructing `ClientSession(...)`, then `await session.initialize()`.
- **TypeScript (`@modelcontextprotocol/sdk`):** Pass `{ name: "billing-worker", version: "1.2.0" }` to `new Client(...)` before `await client.connect(transport)`.
- **Raw JSON-RPC:** Send `initialize` first on the stateful session (`Mcp-Session-Id` / `stdio`):

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "initialize",
  "params": {
    "protocolVersion": "2024-11-05",
    "capabilities": {},
    "clientInfo": {
      "name": "billing-worker",
      "version": "1.2.0"
    }
  }
}
```

Single-shot requests without a preceding `initialize` simply record `client_name = ""`.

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

