---
title: "Request Lifecycle & Frame Dispatch"
description: "Step-by-step trace of an MCP JSON-RPC 2.0 tool call through FaradAiWire authentication, ordered filters, upstream transport, and audit logging."
---

# Request Lifecycle & Frame Dispatch

This document traces the complete execution lifecycle of an MCP tool call (`tools/call`) as it travels through FaradAiWire's ingress socket, security filters, upstream transport, and audit engine.

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI Agent (Client)
    participant Ingress as Ingress Listener (:19410)
    participant Pipeline as Filter Pipeline Engine
    participant Target as Upstream MCP Tool
    participant Telemetry as Telemetry Queue (DuckDB)

    Agent->>Ingress: HTTP POST /message (JSON-RPC Frame)
    Note over Ingress: Phase 1: Bearer Auth & Envelope Sanity Check
    
    Ingress->>Pipeline: Dispatch canonical mcp.Message
    Note over Pipeline: Phase 2: Fast-Path (In-Memory Go)<br/>- Prefill Check<br/>- Rate Limit & Loop Guard<br/>- Schema Drift Check<br/>- DLP Param Scan (Mask/Block)

    alt Security Violation Triggered
        Pipeline-->>Ingress: Return JSON-RPC error (e.g. -32004)
        Ingress-->>Agent: JSON-RPC Error Response
        Pipeline-)Telemetry: Enqueue BLOCKED Audit Event
    else Payload Cleared
        opt High-Risk Tool / Untrusted Input
            Note over Pipeline: Phase 3: Deep-Path (Local Model / HITL)<br/>- AI Guard Prompt Inspection<br/>- Human-in-the-Loop Intercept
        end

        Pipeline->>Target: Phase 4: Upstream Execution<br/>(Stdio Subprocess or SSRF-Safe HTTP)
        Target-->>Pipeline: Raw Tool Output String
        
        Note over Pipeline: Phase 5: Egress Sanitization<br/>- DLP Response Redaction<br/>- Injection Scanning
        
        Pipeline-->>Ingress: Clean Result Frame
        Ingress-->>Agent: JSON-RPC Success Response
        Pipeline-)Telemetry: Enqueue ALLOWED/MASKED Audit Event
    end
```

---

## Phase 1: Ingress Authentication & Envelope Validation

1. **Physical Listener:** The frame is received on Port 19410 via `POST /message`, `POST /mcp`, or streamed over `GET /sse`.
2. **Bearer Token Validation:** The HTTP `Authorization` header is verified against the gateway's authorized keys. If missing or invalid, the connection is rejected immediately with HTTP 401 Unauthorized.
3. **JSON-RPC 2.0 Syntax Validation:** The body is parsed using Go's streaming decoder into `pkg/mcp.Request` (and `pkg/mcp.Response`):
   - Validates that `"jsonrpc": "2.0"` is present.
   - Ensures `"id"` is present for requests (`nil` / omitted indicates a notification).
   - Validates `"method"` (e.g. `tools/call`, `tools/list`, `initialize`).

---

## Phase 2: Profile Routing & Identity Context

FaradAiWire resolves the target Security Profile and caller identity strictly from the URL path and the verified `Authorization: Bearer` API key:
- **Canonical URL Path Routing:** `/sse/{profile}` and `/mcp/{profile}` for Aggregated mode; `/sse/{profile}/{tool_source}` and `/mcp/{profile}/{tool_source}` for Direct mode.
- **Scoped vs. Wildcard Keys:** Profile-scoped API keys auto-route when hitting root `/sse` or `/mcp`, whereas wildcard (`*`) keys require `{profile}` in the URL path (`400 PROFILE_REQUIRED`). Legacy `?profile=`/`?agent=` query parameters are rejected (`400 INVALID_ROUTING_PARAMETER`).
- **API Key Provenance:** `UserID` (`keyRecord.Name`/`ID`), `Role`, `AgentName`, and `APIKeyID` come exclusively from `keys/api_keys.json` — spoofable client headers (`X-User-ID`, `X-User-Role`) are ignored on ingress and stripped before upstream forwarding.

---

## Phase 3: Fast-Path Filter Pipeline (In-Memory Go)

The message travels through the ordered in-memory filter chain:

1. **[Assistant Prefill Guard](/docs/wire/03-security-filters/prefill/) (`Order: 5`):** Blocks requests whose message history ends with an `assistant` message (sockpuppeting) with `-32001`.
2. **[Rate Limiting](/docs/wire/03-security-filters/rate-limiting/) (`Order: 10`):** Takes a token from the bucket of the calling agent and user. If the bucket is empty, returns `-32009` (rate limit exceeded). HTTP ingress has a separate per-IP limit that returns HTTP `429`.
3. **[Loop Protection](/docs/wire/03-security-filters/loop-protection/) (`Order: 15`):** Tracks the fingerprint (`tool_name + SHA-256(arguments)`) inside a sliding window. If the same call occurs more than `max_repeat` times within `window_seconds`, returns `-32008` (infinite loop detected).
4. **Policy hook (`Order: 20`):** Optional authorization policy (`-32003` when denied).
5. **[JSON Schema Validation](/docs/wire/03-security-filters/schema-validation/) (`Order: 30`):** Validates arguments against cached tool schemas and rejects violations with `-32002`. Schema changes seen in `tools/list` are logged and the stored baseline is updated.
6. **[DLP Pattern Matching](/docs/wire/03-security-filters/dlp/) (`Order: 50`):** Executes compiled regexes across the call parameters:
   - If a pattern is configured with `action: block`, execution terminates with `-32004`.
   - If configured with `action: mask`, the sensitive substring is replaced with a semantic placeholder (e.g. `[REDACTED:API_KEY]`).

---

## Phase 4: Deep-Path Adaptive Branching (Local AI Guard / HITL)

If the tool is categorized as high-risk or external input inspection is required:
- **[AI Guard Prompt Inspection](/docs/wire/03-security-filters/prompt-guard/) (`Order: 55`):** Runs regex rules, then sends the tool name and arguments to a local AI Guard inference engine (for example Ollama or a FaradAiGuard Docker sidecar) depending on the tool's governance mode. A threat verdict (or a malicious probability at or above the configurable threshold score, default 0.50) blocks the call with `-32004` or escalates it to human approval. If the engine is unavailable, only the regex rules apply.
- **[Human-In-The-Loop (HITL)](/docs/wire/03-security-filters/hitl/) Interceptor (`Order: 70`):** If the tool is listed under `destructive_tools` (e.g. `write_to_db`, `send_email`), FaradAiWire pauses the request and asks an operator for approval (CLI prompt or webhook). If denied or timed out, returns `-32000`.

---

## Phase 5: Upstream Tool Execution

Once cleared, the request is dispatched to the upstream tool provider based on configured session transport:
- **Local Subprocess (`stdio`):** Spawns or pipes to the local process (e.g. `npx -y @modelcontextprotocol/server-postgres`). The process runs with isolated process group credentials (`syscall.Setpgid`) and filtered environment variables to prevent host credential leaks.
- **Remote MCP Server (`http/sse`):** Dials the remote URL using FaradAiWire's SSRF-safe HTTP transport, blocking loopback and private RFC 1918 IPs unless explicitly whitelisted via `FARADAI_WIRE_ALLOW_LOCAL_TARGETS=true`.

---

## Phase 6: Egress Result Sanitization

The upstream tool's output is inspected before reaching the AI agent:
1. **DLP Response Scanning:** Scans tool output (e.g. file contents, database rows) for sensitive credentials and PII. Masks data in-place to prevent leaking secrets into the agent's context window.
2. **Indirect Injection Scan:** The Guard inspects tool responses and blocks hidden prompt injections embedded in scraped web pages or documents with `-32006`.

---

## Phase 7: Non-Blocking Telemetry & Verdict Recording

Before completing the HTTP response:
1. A **Telemetry Verdict** (`ALLOWED`, `AUDIT`, `MASKED`, `BLOCKED`, `CRITICAL`, `ERROR`, or initial `PENDING`) is generated.
2. The verdict, duration, rule IDs, and metadata are pushed to an asynchronous ring buffer channel.
3. Dedicated worker goroutines commit the entry to `~/.faradaiwire/logs/faradai_audit.jsonl` and the embedded DuckDB database (`~/.faradaiwire/wire.duckdb`).
4. The client receives the sanitized JSON-RPC response with zero observable logging latency.

