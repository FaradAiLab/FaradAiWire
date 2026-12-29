---
title: "Admin REST API Endpoints"
description: "Admin REST API reference on port 19415 covering status, config, Tool Source revisions, Skill Audit L1/L2, AI Guard, and telemetry."
---

# Admin REST API Endpoints

All endpoints documented here are hosted on FaradAiWire's **Admin Console Port (`19415`)** (bound to `127.0.0.1` by default via `--admin-host` / `admin_host`).

## Authentication & CSRF Protections

- **Bearer & Session Authentication:** Server-side Admin authentication uses active `role: "Admin"` keys in `keys/api_keys.json` (`faradaiwire token [--rotate]`) exclusively. On non-loopback interfaces, or on loopback when `security.require_admin_auth_on_loopback: true` / `FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK=true` is enabled (fail-fast startup check if no active Admin key exists), protected `/admin`, `/api`, and `/ws` endpoints require an `Admin` Bearer token or `faw_admin_session` `HttpOnly` cookie (`/admin/dashboard`, `/admin/assets/*`, `/admin/auth/session`, and `/admin/auth/logout` remain reachable for login). Even on unauthenticated loopback, an explicit `Authorization: Bearer` header carrying an `Agent` (or legacy `Developer`) key is rejected with `403 ADMIN_ROLE_REQUIRED`.
- **Session Lifecycle & Ephemeral Signing Key:**
  - `POST /admin/auth/session`: Exchanges `{"token":"faw_live_..."}` for an `HttpOnly`, `SameSite=Lax` `faw_admin_session` cookie (subject to F8 brute-force lockout: `429 TOO_MANY_ATTEMPTS` with `Retry-After` after `login_max_attempts` failures).
  - Cookies are HMAC-signed using a **32-byte ephemeral CSPRNG key held strictly in process memory** bound to the Admin key record. Offline reads of `keys/api_keys.json` cannot forge session cookies; restarting the daemon invalidates active browser sessions, and `faradaiwire token --rotate` invalidates them immediately without restart.
  - `POST /admin/auth/logout`: Clears the `faw_admin_session` cookie (`200 OK`).
- **Admin Key Lifecycle:** `GET /admin/api-keys` and `GET /admin/api-keys/{id}` redact `raw_key` on `Admin` keys while returning `prefix`; `POST /admin/api-keys` always mints `role: "Agent"` ingress keys; `DELETE /admin/api-keys` / `DELETE /admin/api-keys/{id}` rejects `Admin` keys with `403 ADMIN_KEY_CLI_ONLY`.
- **CSRF & Origin Enforcement:** Cross-site browser requests (`Sec-Fetch-Site: cross-site` or disallowed `Origin`) are rejected with `403 Forbidden`. Setting `security.cors_allowed_origins: ["*"]` does not disable Origin validation for CSRF or WebSocket upgrades.
- **Content-Type Validation:** Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) must use `Content-Type: application/json`, except `POST /admin/skill-audit/archive`, which accepts raw `application/zip` (with printable-ASCII `X-Archive-Filename`, allowed in CORS). `multipart/form-data` remains rejected to preserve CSRF defenses; unsupported media types return `415 Unsupported Media Type`.

---

## 1. Gateway Status & Host Resources

### `GET /admin/status`
Returns real-time health metrics, daemon version, filter state, and AI Guard status.

**Request:**
```bash
curl -s http://127.0.0.1:19415/admin/status
```

**Response (`200 OK`):**
```json
{
  "status": "Ready",
  "version": "v0.1.10",
  "gateway_id": "faradaiwire-gw-local-01",
  "transport_mode": "sse",
  "ingress_port": 19410,
  "ingress_host": "127.0.0.1",
  "ingress_url": "http://127.0.0.1:19410",
  "allow_stdio": true,
  "admin_auth_required": false,
  "has_local_overrides": false,
  "guard_tier": "neural_active",
  "guard_model": "Laya MLX Guard",
  "guard_endpoint": "http://127.0.0.1:11434",
  "guard_latency_ms": 16.4,
  "guard_discovery": {
    "mode": "auto",
    "ollama_url": "http://127.0.0.1:11434",
    "docker_url": "http://127.0.0.1:8088",
    "custom_url": ""
  },
  "active_filters": ["prefill_block", "rate_limiting", "loop_protection", "schema_validation", "dlp", "guard", "hitl"],
  "config": {
    "prefill_block": true,
    "rate_limiting": true,
    "loop_protection": true,
    "schema_validation": true,
    "dlp": true,
    "guard": true,
    "hitl": true
  }
}
```

### `GET /admin/host/resources`
Returns real-time host CPU, memory, and KV/memory sizing telemetry for the Web Console Host Telemetry bar and AI Guard compatibility estimator.

---

## 2. Configuration & Runtime Toggles

### `GET /admin/settings`, `PUT/POST /admin/settings`, `POST /admin/settings/reset`
Reads, updates, or resets live operational settings (`limits.*`, `timeouts.*`, `guard.*`, `maintenance.*`, `guard.discovery.*`, `filters.*`) stored in the DuckDB `system_settings` overlay (leaving `config.yaml` read-only). Keys marked `RequiresRestart` (`limits.max_scanner_buffer_mb`, `timeouts.idle_timeout_sec`, `timeouts.read_header_timeout_sec`) persist immediately and take effect on next restart. `POST /admin/settings/reset` resets a single `key` or `"all"`.

### `POST /admin/reload` (alias `POST /api/reload`)
Triggers an atomic configuration reload across `config.yaml`, `system_settings`, and active pipeline filters (`{"status": "success", "message": "Gateway successfully reloaded"}`).

### `POST /admin/config/toggle`
Dynamically enables or disables a security filter at runtime without restarting the daemon.

**Request:**
```bash
curl -X POST http://127.0.0.1:19415/admin/config/toggle \
  -H "Content-Type: application/json" \
  -d '{
    "filter": "dlp",
    "enabled": false
  }'
```

**Response (`200 OK`):**
```json
{
  "filter": "dlp",
  "enabled": false,
  "updated_at": 1730300900
}
```

---

## 3. Schema Management

### `GET /admin/schemas` & `GET /admin/schemas/{tool}`
Lists all learned MCP tool JSON Schemas or inspects a single tool's normalized schema and SHA-256 baseline hash.

### `POST /admin/schemas/{tool}/pin`
Pins a captured tool schema in the DuckDB schema store and on-disk `schemas/` cache.

### `POST /admin/schemas/clear`
Clears in-memory and on-disk schema caches in `schemas_dir`, allowing tools to re-register baseline schemas on next `tools/list`.

**Request:**
```bash
curl -X POST http://127.0.0.1:19415/admin/schemas/clear
```

**Response (`200 OK`):**
```json
{
  "status": "cleared",
  "message": "Schema cache purged successfully"
}
```

---

## 4. MCP Tools Catalog

### `GET /admin/mcp/tools`
Streams `<schemas_dir>/mcp_tools.json` directly (`[]` when no tools have been captured yet).

**Response (`200 OK`):**
```json
[
  {
    "name": "read_file",
    "description": "Reads a workspace file.",
    "inputSchema": {
      "type": "object",
      "properties": { "path": { "type": "string" } },
      "required": ["path"]
    }
  }
]
```

---

## 5. Live Telemetry Stream

### `GET /api/v1/logs/events`
Establishes a Server-Sent Events (SSE) stream delivering real-time JSON audit events as they occur. Used by the Web Console live dashboard.

**Request:**
```bash
curl -N http://127.0.0.1:19415/api/v1/logs/events
```

**Streamed Event:**
```text
event: audit_batch
data: [{"id":"evt-109","timestamp":"2026-10-30T21:00:00Z","decision":"BLOCKED","matched_rule":"sensitive_files","tool_name":"fetch","agent_name":"claude-code"}]
```

---

## 6. AI Guard Probe, Configuration & Model Lifecycle

### `GET /admin/guards/probe`
Probes configured or locally available AI Guard inference backends (Ollama, FaradAiGuard Docker sidecar, or custom URL). Any embedded URL credentials in `configured_url` are redacted before returning the JSON payload.

### `POST /admin/guards/configure`
Updates AI Guard discovery settings (`mode`, `ollama_url`, `docker_url`, `custom_url`) and filter toggle state (`enabled`) in DuckDB `system_settings` (`guard.discovery.*` and `filters.guard`) and atomically reloads configuration across the admin server and live gateway without modifying `config.yaml`. Passing `"custom_url": ""` (or switching `mode` to `auto`, `ollama`, or `docker`) clears any previously saved custom endpoint URL.

**Request (`Content-Type: application/json`):**
```json
{
  "custom_url": "http://127.0.0.1:11434",
  "enabled": true,
  "mode": "custom"
}
```
Supported optional fields: `enabled`, `mode` (`auto` | `ollama` | `docker` | `custom`), `ollama_url`, `docker_url`, `custom_url`.

**Response (`200 OK`):**
```json
{
  "status": "success",
  "custom_url": "http://127.0.0.1:11434",
  "mode": "custom",
  "message": "AI Guard configuration successfully updated"
}
```
*(Embedded credentials in `custom_url` are redacted in the response.)*

### Model Catalog, Lifecycle & HITL Endpoints
- `GET /admin/guards/status`: Runtime status, PID, and health of the active AI Guard process.
- `GET /admin/guards/models` & `GET /admin/guards/models/{id}`: List catalog entries (object response includes `{"models": [...], "discovery": {...}}` with redacted URLs) or inspect a single AI Guard model.
- `POST /admin/guards/models/{id}/install`, `GET /admin/guards/models/{id}/progress`, & `DELETE /admin/guards/models/{id}`: Trigger, monitor, or uninstall local model artifacts.
- `POST /admin/guards/models/{id}/connect`: Verify and bind an external Ollama, Docker, or vLLM AI Guard endpoint (validates `endpoint_url`; returns `400 INVALID_ENDPOINT_URL` on invalid URLs).
- `POST /admin/guards/models/{id}/activate`, `POST /admin/guards/models/{id}/deactivate`, & `POST /admin/guards/models/deactivate`: Zero-downtime hot-swap or return to L1-only mode.
- `POST|PUT /admin/guards/models/{id}/policy`: Configure `default_action` (`hitl` / `block`) and `critical_tools`.
- `GET /admin/guards/hitl/pending` & `POST /admin/guards/hitl/respond`: Inspect and resolve pending `live` (`call_id`) and `deferred` (`approval_id`) HITL approvals (`404` if missing, `409` if already resolved/expired).

### `GET /ws`
Authenticated WebSocket channel (never opened while `AuthGateModal` is locked) for bi-directional Web Console HITL prompts, metadata-only `SECURITY_ALERT` in-app toasts (`block`, `critical`, `guard_offline`), and AI Guard status updates (subject to strict `Origin` CSWSH validation).


---

## 7. Observability, Audit & Analytics

All routes below are served on the Admin port and follow the same authentication rules as above.

### `GET /admin/metrics`
Zero-dependency OpenMetrics / Prometheus text exposition (`text/plain; version=0.0.4`). Series include:
- **Core Pipeline & HTTP:** `faradaiwire_requests_total`, `faradaiwire_filter_duration_seconds`, `faradaiwire_upstream_duration_seconds`, `faradaiwire_guard_duration_seconds`, `faradaiwire_guard_fallback_total`, `faradaiwire_guard_load_shed_total`, `faradaiwire_telemetry_dropped_events_total`, `faradaiwire_http_responses_total`, `faradaiwire_rate_limit_rejections_total`, `faradaiwire_auth_failures_total`, `faradaiwire_active_sessions`, `faradaiwire_correlation_entries`, `faradaiwire_process_uptime_seconds`.
- **Zero-OS HITL & WebSocket:** `faradaiwire_hitl_decisions_total`, `faradaiwire_elicitation_requests_total`, `faradaiwire_hitl_pending_approvals` (`kind="live"|"deferred"`), `faradaiwire_ws_dropped_frames_total`.
- **Tool Source Revisions & Contract Gate:** `faradaiwire_revision_operations_total`, `faradaiwire_promotion_gate_duration_seconds`, `faradaiwire_contract_l2_cache_total`, `faradaiwire_schema_drift_blocks_total`, `faradaiwire_cutover_duration_seconds`.
- **HTTP Skill Security Audit:** `faradaiwire_skill_audit_total`, `faradaiwire_skill_audit_duration_seconds`, `faradaiwire_skill_audit_busy_total`.

### `GET /admin/readyz`
Readiness probe. Returns `200` with `"status": "healthy"`, or `503` when `draining` (graceful shutdown) or `degraded` (DuckDB unhealthy, `approval_store` unhealthy, or any dropped telemetry events).

```json
{
  "status": "healthy",
  "draining": false,
  "components": {
    "duckdb": {"status": "healthy"},
    "jsonl_writer": {"status": "healthy", "dropped": 0},
    "event_broker": {"status": "healthy", "dropped": 0},
    "dropped_events": {"status": "healthy", "duckdb": 0, "broker": 0, "jsonl": 0, "total": 0},
    "guard": {"status": "healthy", "guard_latency_ms": 16.4},
    "approval_store": {"status": "healthy"}
  }
}
```

### `GET /admin/audit-logs`, `GET /admin/audit-logs/{id}`
Paginated tool-call audit records (strictly `id`-keyed on `GET /admin/audit-logs/{id}` without `trace_id` fallback). Query parameters: `limit`, `offset`, `since`, `until` (RFC 3339), `decision`, `agent_name`, `tool_name`, `trace_id`, `session_id`, `client_name` (case-insensitive substring match against `clientInfo.name`), `matched_rule`, `q` (free text including `client_name`, `session_id`, and `trace_id`), `summary=1`. Supports exact `session_id` and substring `client_name` filtering in both DuckDB and JSONL fallback modes. Each record includes `client_name` and `client_version` when established via MCP `initialize`.

### `GET /admin/audit-sessions`
Returns paginated aggregated MCP session summaries from `tool_audit_logs` (excluding stateless single-shot calls with empty `session_id`), ordered by `last_seen DESC`. Query parameters: `limit` (default `50`, max `500`), `offset`, `agent_name`, `client_name` (case-insensitive substring), `since`, `until` (RFC 3339), `q` (matches `session_id`, `agent_name`, or `client_name`). Each entry includes `session_id`, `agent_name`, `client_name`, `client_version`, `first_seen`, `last_seen`, `total_calls`, `allowed_count`, `masked_count`, `audit_count`, `blocked_count`, and `avg_latency_ms`.

### `GET /admin/audit-logs/export`
Streams a redacted export with the same filters (including `session_id` and `client_name`). `format=jsonl` (default) or `format=csv` (CSV header includes `session_id`, `client_name`, and `client_version`). Row count is capped by `maintenance.audit_export_max_rows` (default 50000).

### `GET /admin/security-audit-logs`
Control-plane security events (admin sessions, key lifecycle, lockouts, HITL resolutions, session access denials). Query parameters: `limit`, `offset`, `since`, `until`, `event_type`, `actor_id`, `session_id`, `client_name`, `outcome`.

### `GET /admin/analytics/summary`
Aggregated analytics for the Overview tab. `window=1h|24h|7d` (default `24h`). Returns total/allowed/blocked/masked/audit/error counts, `block_rate`, p50/p95/p99 latency, `top_rules`, `top_tools`, guard latency, and `dropped_events`.

### `GET /admin/audit/verify`
In-process integrity verification of DuckDB audit tables and the JSONL hash chain. Returns `{"valid": bool, "duckdb": {...}, "jsonl": {...}}`. See also `faradaiwire audit verify`.

### `GET /admin/audit-logs/events` · `GET /api/v1/logs/events`
SSE live stream of audit verdicts (the Web Console auto-pauses it when the tab is hidden).

---

## 8. Security Profile Native MCP Export

### `POST /admin/agents/{name}/export`
Serializes a Security Profile's attached Tool Sources into a Target Client's native MCP JSON format with dynamic `[KEY_NAME]` secret placeholders (never plaintext secrets) and Selected Tools degradation warnings. Sets `Cache-Control: no-store` and records a control-plane `agent_native_export` security audit event.

**Request (`Content-Type: application/json`):**
```bash
curl -X POST http://127.0.0.1:19415/admin/agents/cursor/export \
  -H "Content-Type: application/json" \
  -d '{
    "client": "cursor",
    "scope": "global",
    "client_os": "darwin"
  }'
```
Supported optional fields: `scope` (`global` | `project`), `client_os` (`darwin` | `linux` | `windows`; defaults to `linux` when omitted).

**Response (`200 OK`):**
```json
{
  "client": "cursor",
  "scope": "global",
  "target_path_hint": "~/.cursor/mcp.json",
  "merge_hazard": false,
  "config": {
    "mcpServers": {
      "github": {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-github"],
        "env": {
          "GITHUB_PERSONAL_ACCESS_TOKEN": "[GITHUB_PERSONAL_ACCESS_TOKEN]"
        }
      }
    }
  },
  "warnings": [
    {
      "code": "SECURITY_POLICIES_EXCLUDED",
      "severity": "info",
      "message": "FaradAiWire DLP rules, Policy Packs, AI Guard, Rate Limits, Loop Protection, and HITL policies are not exported."
    }
  ]
}
```
When `client` is `claude-code` and per-tool restrictions exist, `companion_files` includes a `.claude/settings.json` (or `~/.claude/settings.json`) `permissions.deny` snippet with `merge_hazard: true`.

**Errors:** `400 Bad Request` (`INVALID_IDENTIFIER`, `BAD_REQUEST`, `INVALID_EXPORT_TARGET`, `EXPORT_FAILED`), `404 Not Found` (`NOT_FOUND`), `408 Request Timeout` (`REQUEST_TIMEOUT`).

---

## 9. Tool Sources, Security Profiles, API Keys & Policy Packs

- **Tool Sources (`/admin/protocols*`):**
  - `GET /admin/protocols`, `POST /admin/protocols`, `DELETE /admin/protocols?id=...`
  - `GET /admin/protocols/presets`: Built-in stdio/remote MCP server templates (`filesystem`, `github`, `postgres`, etc.).
  - `POST /admin/protocols/probe`: Validates command/URL SSRF policy and probes upstream MCP `tools/list` (`timeouts.probe_timeout_sec`).
  - `GET /admin/protocols/{id}`, `PUT /admin/protocols/{id}`, `DELETE /admin/protocols/{id}`.
- **Security Profiles & Versioning (`/admin/agents*`):**
  - `GET /admin/agents`, `POST /admin/agents`, `DELETE /admin/agents?name=...`
  - `GET /admin/agents/{name}`, `PUT /admin/agents/{name}`, `DELETE /admin/agents/{name}`
  - `GET /admin/agents/{name}/dlp`, `PUT /admin/agents/{name}/dlp`
  - `POST /admin/agents/sync-tools`, `GET /admin/agents/archives`, `POST /admin/agents/rollback`
- **Ingress API Keys (`/admin/api-keys*`):**
  - `GET /admin/api-keys`, `POST /admin/api-keys`, `DELETE /admin/api-keys?id=...`
  - `GET /admin/api-keys/{id}`, `DELETE /admin/api-keys/{id}`
- **DLP Rules, Policy Packs & Live Simulator (`/admin/dlp/*`, `/admin/policy-packs*`, `/admin/policies/*`):**
  - `GET/POST /admin/dlp/rules`, `GET/PUT/DELETE /admin/dlp/rules/{id}`
  - `GET/POST /admin/policy-packs`, `GET/PUT/DELETE /admin/policy-packs/{id}`
  - `POST /admin/policy-packs/recommend`, `POST /admin/policy-packs/preview`
  - `POST /admin/policies/preview`, `POST /admin/policies/simulate` (tests candidate payloads against active or selected Policy Packs & DLP rules).

---

## 10. Versioned Tool Source Revisions & Promotion Gate

All revision lifecycle mutations execute through the `:19415` Admin API (also wrapped by [`faradaiwire mcp`](/docs/wire/05-cli-reference/mcp/)). Remote HTTP/SSE Tool Sources support Layer A contract revisions in all modes; Layer B local `stdio` staging/discovery fails closed with `400 STDIO_DISABLED` when `allow_stdio=false` (Docker mode).

| Method & Path | Purpose |
| :--- | :--- |
| `GET /admin/protocols/{id}/revisions` | List all revisions (`active`, `staged`, `archived`, `rejected`, `revoked`, `failed`) for a Tool Source. |
| `POST /admin/protocols/{id}/revisions/check` | Run an on-demand Zero-Egress update check (`429 FLAPPING_COOLDOWN` on rapid retries). |
| `POST /admin/protocols/{id}/revisions/stage` | Stage an immutable revision (`pinned_version`, `reason`) without activating it (`409 DIGEST_REVOKED` if denylisted). |
| `POST /admin/protocols/{id}/revisions/{rev}/authorize-probe` | Authorize a Tier 2 manual probe for an `awaiting_probe_auth` revision. |
| `GET /admin/protocols/{id}/revisions/{rev}/report` | Fetch unified Phase A (supply-chain) + Phase B (contract/DLP/AI Guard) scan reports. |
| `GET /admin/protocols/{id}/revisions/{rev}/diff` | Fetch side-by-side `ContractDiff` and Schema Widening alerts. |
| `POST /admin/protocols/{id}/revisions/{rev}/promote` | Promote a scanned revision to `active` with graceful in-flight call draining and cutover. Optional JSON body: `{"acknowledge_partial_scan": true, "reason": "..."}`. |
| `POST /admin/protocols/{id}/revisions/{rev}/reject` | Reject and purge a staged revision from disk while preserving DuckDB audit records. |
| `POST /admin/protocols/{id}/revisions/{rev}/rollback` | Roll back immediately to an archived revision (`404 NO_ROLLBACK_TARGET` if none exists). |
| `POST /admin/protocols/{id}/revisions/{rev}/revoke` | Permanently revoke a revision (auto-rollback or suspend fail-closed, purge artifact, denylist digest). |

**Notable error responses:** `400 STDIO_DISABLED` (Layer B in Docker), `409 DIGEST_REVOKED`, `409 PROMOTION_BLOCKED`, `428 PARTIAL_SCAN_ACK_REQUIRED` (L2 AI Guard was offline; retry with `acknowledge_partial_scan: true` unless `strict_promotion` is enabled), `429 FLAPPING_COOLDOWN`, `404 NO_ROLLBACK_TARGET`.

---

## 11. HTTP Skill Security Audit API

Exposes `SkillSecurityAudit` v2 (L1 static analysis plus optional L2 AI Guard semantic inspection) purely in Go on the Admin port (`:19415`), powering the Web Console **Skill Audit (`#skill-audit`)** tab and automated CI/CD or simulator callers.

### `GET /admin/skill-audit/rules`
Returns the active and intentionally excluded static rule catalog plus runtime capabilities:
```json
{
  "capabilities": {
    "remote_git": true,
    "encrypted_zip": false,
    "ai_guard_available": true,
    "ai_guard_model": "qwen3guard"
  }
}
```
In minimal Docker images without `git`, `remote_git` is `false`. `ai_guard_model` is omitted when `ai_guard_available` is `false`.

### `POST /admin/skill-audit` (`application/json`)
Scans either a remote Git repository URL or inline uploaded files (mutually exclusive):
- **Remote URL:** `{"url": "https://github.com/org/repo/tree/main/skill"}` (`http://` / `https://` only; SSRF-checked; returns `501 REMOTE_AUDIT_UNAVAILABLE` if `git` is absent).
- **Inline files:** `{"files": [{"path": "SKILL.md", "content": "..."}]}` (limits: **`4 MiB`** JSON wire size, **`100`** files, **`2 MiB`** per file).
- **Optional fields:** `fail_on` (`info` | `warning` | `high` | `critical`, default `high`), `disabled_rules` (`string[]`), `timeout_seconds` (`1`–`60`, default `30`), `enable_l1` (boolean, default `true`), `enable_l2` (boolean, defaults to `capabilities.ai_guard_available`).

### `POST /admin/skill-audit/archive` (`application/zip`)
Accepts a raw unencrypted `.zip` **Upload Envelope** stream (never `multipart/form-data`) with an optional printable-ASCII `X-Archive-Filename` header and optional query parameters (`fail_on`, `disabled_rules`, `timeout_seconds`, `enable_l1`, `enable_l2`).
- **Limits:** `10 MiB` compressed upload, `25 MiB` streamed decompressed content, `500` entries, `> 0` regular files, `Store`/`Deflate` compression only.
- Encrypted outer archives are rejected with **`422 ENCRYPTED_ARCHIVE_UNSUPPORTED`**; nested archives are left unextracted and flagged as `HIGH opaque_archive`.

### L2 AI Guard Response Fields & Bounds
When L2 semantic inspection is enabled (`enable_l2: true`), reports include:
- **`l2_guard_status`:** `disabled`, `completed`, `partial`, `skipped_static_fail`, or `unavailable`.
- **`l1_duration_ms` / `l2_duration_ms`:** separate execution durations for each layer.
- **`l2_truncated`:** `true` when per-skill L2 caps (`128 KiB` text volume or `32` chunks) were reached.
- Sending both `enable_l1: false` and `enable_l2: false` returns **`400 INVALID_DETECTION_LAYERS`**.

### Operational Safeguards & Status Codes
- **Bounded pre-body concurrency gate:** Allows **`4` active scans + `8` waiters (`2s`)** acquired *before* reading the request body; saturation returns **`503 SKILL_AUDIT_BUSY`** with `Retry-After: 2`.
- **Body deadline:** `15s` read deadline (`408 REQUEST_TIMEOUT`).
- **Other errors:** `400 INVALID_DETECTION_LAYERS`, `403 SSRF_BLOCKED`, `413 PAYLOAD_TOO_LARGE` / `ARCHIVE_UNCOMPRESSED_LIMIT` / `FILE_TOO_LARGE`, `422 UNSUPPORTED_ARCHIVE_COMPRESSION`, `501 REMOTE_AUDIT_UNAVAILABLE`, `504 AUDIT_TIMEOUT`.
- **Telemetry:** Every scan records metadata-only entries in `security_audit_logs` (ephemeral temp-dir paths and credentials are scrubbed).
