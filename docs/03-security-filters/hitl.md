---
title: "Human-In-The-Loop (HITL) Interceptor"
description: "Pause destructive MCP tool calls for human approval via MCP Elicitation, Web Console WebSocket, deferred -32005 grants, or webhooks."
---

# Human-In-The-Loop (HITL) Interceptor

## What it does

Autonomous agents can call tools that are destructive or irreversible (dropping records, sending email, moving money). The `hitl` filter pauses a `tools/call` request for any tool matching the destructive baseline (or escalated by DLP/AI Guard) and obtains a human decision before forwarding upstream, with **zero operating-system notification or terminal-device dependencies**. It works identically across macOS, Windows, Linux, Docker, SSH, and CI.

## How it works (Zero-OS Three-Tier Routing)

1. The filter only acts on `tools/call` requests. Every other method passes through untouched.
2. The tool name is lower-cased and trimmed, then matched against `destructive_tools` (exact match or after the first `__` for aggregated names).
3. If an upstream filter already recorded human approval for this request (Human Supremacy Principle), HITL does not prompt a second time.
4. If `approval_mode` is `"webhook"` (case-insensitive), FaradAiWire sends a synchronous POST to `webhook_url`.
5. Otherwise (`approval_mode: "tiered"`, default; `"cli"` accepted as a backward-compatible alias), the dispatcher evaluates:
   - **Pre-escalation grant/denial check:** Looks up `(session_id, agent_name, tool_name, SHA256(canonical_args))` in DuckDB `hitl_approvals` (hot-cached in memory). An unexpired `approved` grant is consumed atomically (single-use) with provenance `web_rest_deferred`. An unexpired `denied` decision returns `-32000`.
   - **Tier 1 (MCP Elicitation, Form Mode):** Sent inline over MCP `2025-06-18` when the client declared `capabilities.elicitation` and the Security Profile does not set `require_out_of_band_approval: true`. `accept` + `confirm: true` approves (`mcp_elicitation`); `decline`/`cancel`/`confirm: false` denies (`-32000`); transport error falls through to Tier 2/3; timeout escalates directly to Tier 3 (`-32005`).
   - **Tier 2 (Web Console WebSocket `/ws`, `HITLModal`):** Live blocking approval modal when an authenticated Admin Console WS client is connected (`web_ws` / `web_rest`). Timeout escalates to Tier 3 (`-32005`) when Admin is enabled.
   - **Tier 3 (Deferred Approval `-32005`, `PENDING` verdict):** Non-blocking challenge returning `approval_id` (`apr_<24-hex>`), `status: "pending"`, `expires_at` (5-minute default TTL), and a safe `approval_url` (emitted only for explicit `admin_public_url` or loopback hosts). Operators approve via the existing Admin Console / REST endpoints on `:19415` (zero extra ports), and the agent's identical retry consumes the grant once.
   - **Headless fail-closed:** Fails closed immediately with `ErrHeadlessFailClosed` **only** when `AdminDisabled: true` and no live channel exists.

```mermaid
sequenceDiagram
    autonumber
    participant Agent as AI Agent / IDE
    participant PEP as FaradAiWire (HITL Dispatcher)
    participant DB as DuckDB hitl_approvals
    participant WS as Admin Console /ws & REST
    participant Tool as Upstream MCP tool

    Agent->>PEP: tools/call delete_record
    PEP->>DB: Check single-use grant / denial
    alt Approved grant exists
        DB-->>PEP: Atomic approved -> consumed
        PEP->>Tool: Forward tools/call
    else Tier 1 (MCP 2025-06-18 elicitation capable & !require_out_of_band_approval)
        PEP->>Agent: elicitation/create (Form Mode, masked preview <= 200 chars)
        Agent-->>PEP: accept(confirm: true) / decline
    else Tier 2 (Authenticated /ws client connected)
        PEP->>WS: HITL_APPROVAL_REQUIRED
        WS-->>PEP: HITL_RESPOND / POST /admin/guards/hitl/respond
    else Tier 3 (Headless with Admin enabled, or Tier 1/2 timeout)
        PEP->>DB: GetOrCreatePending (5m TTL)
        PEP-->>Agent: JSON-RPC -32005 {approval_id, status: "pending", expires_at, approval_url?}
    end
```

### Canonical Resolution Channels (Provenance)

| Channel | Value | How it resolves |
| --- | --- | --- |
| Tier 1 Elicitation | `mcp_elicitation` | Inline Form-Mode `elicitation/create` inside supporting IDEs (MCP `2025-06-18`). |
| Tier 2 WebSocket | `web_ws` | Live `HITLModal` decision over `/ws`. |
| Tier 3 Deferred REST | `web_rest_deferred` | `POST /admin/guards/hitl/respond` with `{"approval_id":"apr_...","approved":true\|false}` (mints single-use grant). |
| Webhook | `webhook` | Synchronous HTTP `200 {"approved": true}` response from `webhook_url`. |

`GET /admin/guards/hitl/pending` returns both `live` and `deferred` unresolved requests with `kind: "live" | "deferred"`. `POST /admin/guards/hitl/respond` accepts `call_id` (live) or `approval_id` (deferred) and returns `404` when missing or `409` when already resolved/expired.

### Webhook contract (as implemented)

FaradAiWire sends a synchronous `POST` with `Content-Type: application/json`:

```json
{
  "tool_name": "transfer_funds",
  "arguments": { "account_to": "ACC-9921", "amount": 25000 },
  "user_id": "unknown"
}
```

The response must be HTTP `200` with `{"approved": true}` (body capped at 1 MiB). `webhook_url` supports environment variable expansion (`$VAR`) and is validated against `security.ssrf_protection`.

## Configuration

```yaml
admin_public_url: "" # Optional operator-facing base URL used in safe approval_url hints

filters:
  hitl:
    enabled: true
    approval_mode: "tiered"   # "tiered" (default; "cli" accepted as alias) or "webhook"
    webhook_url: ""           # required when approval_mode is "webhook"
    timeout_seconds: 60
```

| Field | Default | Notes |
| --- | --- | --- |
| `enabled` | `true` in generated config | Disabled means the filter is not built at all. |
| `approval_mode` | `tiered` | `"cli"` is accepted as a backward-compatible alias for `"tiered"`. `"webhook"` selects synchronous webhook mode. |
| `webhook_url` | empty | Used only in webhook mode. |
| `timeout_seconds` | `60` | Baseline wait budget for Tier 1/2 and webhook mode; overridable live via `guard.hitl_timeout_sec` (`10`–`600`s). |
| `admin_public_url` | empty | Top-level optional `http://` / `https://` URL (no credentials). When unset, `approval_url` is emitted only for loopback hosts. |

The baseline destructive tool list is code-owned in `hitl.DefaultDestructiveTools()` (`internal/filter/hitl/hitl.go`): `write_to_db`, `delete_records`, `execute_sql`, and `send_email`. It is no longer configured in `config.yaml`. Additional tools can trigger HITL via DLP rules with `action: "hitl"` or per-tool AI Guard governance modes (`guarded_hitl`, `strict_always_hitl`) on Security Profiles.

Per-agent Separation of Duties: set `"require_out_of_band_approval": true` in a Security Profile's `config.json` to skip Tier 1 inline IDE elicitation and require out-of-band approval via Tier 2/3.

## Error responses

- **`-32005` (`ErrHITLApprovalRequired`):** Non-blocking deferred challenge logged as canonical verdict `PENDING` (never `BLOCKED`, never triggers `SECURITY_ALERT` toasts). Includes `data: { approval_id, status: "pending", expires_at, approval_url? }`.
- **`-32000` (`ErrHITLDenied`):** Returned when an operator denies the call, when a webhook fails, or when `AdminDisabled: true` with no live channel (`ErrHeadlessFailClosed`).
- **`-32602`:** Malformed `tools/call` parameters.

## Troubleshooting

| Symptom | Likely cause and fix |
| --- | --- |
| Agent receives `-32005` immediately | Unattended/headless session (no elicitation channel and no `/ws` client) or Tier 1/2 timed out. Approve the `approval_id` in the Web Console (`#audit` / `HITLModal`) or via `POST /admin/guards/hitl/respond`, then retry the exact same tool call within 5 minutes. |
| `approval_url` missing from `-32005` | Admin server is bound to a non-loopback address (`0.0.0.0`, container IP) without `admin_public_url`. Set `admin_public_url` to your operator-facing URL if you want clickable links. |
| `POST /admin/guards/hitl/respond` returns `404` / `409` | `404` means unknown ID; `409` means deferred request is already resolved or expired. Check `GET /admin/guards/hitl/pending`. |
| Tier 1 elicitation skipped | Client did not advertise `capabilities.elicitation` under MCP `2025-06-18`, or profile has `require_out_of_band_approval: true`. |
| Webhook mode always denies | Check `webhook_url` is set, returns HTTP `200 {"approved": true}`, and passes `security.ssrf_protection`. |
