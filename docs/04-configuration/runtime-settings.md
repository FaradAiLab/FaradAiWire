---
title: "Runtime Operational Settings"
description: "Live-tunable operational settings stored in DuckDB, filter overlays, and restart requirements."
---

# Runtime Operational Settings ⚙️

FaradAiWire exposes **24 operational settings** (across `limits`, `timeouts`, `guard`, and `maintenance`), plus **4 AI Guard discovery keys** (`guard.discovery.*`) and **7 live filter toggle keys** (`filters.*`) in the **Settings** tab (`GET/PUT /admin/settings`). Overrides persist inside the local DuckDB `system_settings` table while leaving `config.yaml` read-only on disk.

> [!NOTE]
> Keys marked **Restart required** take effect on the next daemon startup (`timeouts.idle_timeout_sec`, `timeouts.read_header_timeout_sec`, and `limits.max_scanner_buffer_mb`). All other settings apply immediately through the atomic `settings.Cache` or live pipeline reload.

---

## Limits (`limits.*`)

| Key | Type | Default | Range | Unit | Applies | Description |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `limits.max_payload_bytes` | int | `10485760` (10 MB) | `1024`–`104857600` | bytes | Immediate | Maximum JSON-RPC request body size accepted at HTTP Ingress. |
| `limits.max_scanner_buffer_mb` | int | `10` | `1`–`100` | MB | **Restart required** | Maximum stdio/SSE JSON-RPC line buffer size. |
| `limits.max_preview_bytes` | int | `524288` (512 KB) | `65536`–`4194304` | bytes | Immediate | Maximum serialized request/response preview stored per audit record when `retain_local_payloads` is enabled. |

---

## Timeouts (`timeouts.*`)

| Key | Type | Default | Range | Unit | Applies | Description |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `timeouts.tool_execution_sec` | int | `60` | `1`–`600` | seconds | Immediate | Maximum wait time for an upstream MCP tool call execution. |
| `timeouts.idle_timeout_sec` | int | `90` | `5`–`600` | seconds | **Restart required** | HTTP server keep-alive idle connection timeout. |
| `timeouts.read_header_timeout_sec` | int | `5` | `1`–`60` | seconds | **Restart required** | Maximum duration allowed to read incoming HTTP request headers. |
| `timeouts.probe_timeout_sec` | int | `5` | `1`–`300` | seconds | Immediate | Discovery probe timeout when querying upstream MCP servers (`POST /admin/protocols/{id}/probe`). |

---

## AI Guard & Operator Alerts (`guard.*`)

| Key | Type | Default | Range | Unit | Applies | Description |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `guard.threshold_score` | float | `0.50` | `0.05`–`0.95` (step `0.05`) | score | Immediate | Minimum malicious probability required to classify an unclassified verdict as a threat. Lower is stricter. |
| `guard.timeout_ms` | int | `1000` | `100`–`10000` | ms | Immediate | Warm AI Guard inference latency SLA. |
| `guard.cold_timeout_ms` | int | `3000` | `500`–`30000` | ms | Immediate | Cold-start AI Guard inference SLA; must be **`>= guard.timeout_ms`** (validated on write). |
| `guard.hitl_timeout_sec` | int | `60` | `10`–`600` | seconds | Immediate | Wait timeout before pending HITL prompts (`filters.hitl`, `dlp`, or `guard`) deny execution (`after Ns`). Overrides YAML `filters.hitl.timeout_seconds`. |
| `guard.desktop_alerts_enabled` | bool | `true` | `true` / `false` | boolean | Immediate | Master toggle for native macOS UserNotifications alerts. |
| `guard.alert_on_guard_offline` | bool | `true` | `true` / `false` | boolean | Immediate | Notify when the active AI Guard inference engine disconnects or stops responding. |
| `guard.alert_on_hitl_pending` | bool | `true` | `true` / `false` | boolean | Immediate | Notify when a tool call or DLP match pauses for human approval. |
| `guard.alert_on_block` | bool | `true` | `true` / `false` | boolean | Immediate | Notify when a security filter blocks a request or indirect prompt injection response. |
| `guard.alert_on_audit` | bool | `false` | `true` / `false` | boolean | Immediate | Notify on non-blocking `audit` detections (noisy when enabled). |
| `guard.alert_cooldown_sec` | int | `60` | `0`–`3600` | seconds | Immediate | Minimum cooldown between duplicate desktop notifications of the same alert category (`0` disables rate-limiting). |

---

## Maintenance & Retention (`maintenance.*`)

| Key | Type | Default | Range | Unit | Applies | Description |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `maintenance.session_idle_timeout_min` | int | `30` | `5`–`1440` | minutes | Immediate | Idle session sweep window before disconnecting inactive upstream MCP sessions. |
| `maintenance.correlation_ttl_min` | int | `5` | `5`–`1440` | minutes | Immediate | Correlation map TTL linking request audit records with asynchronous SSE/HTTP responses. |
| `maintenance.audit_retention_days` | int | `30` | `7`–`365` | days | Immediate | DuckDB telemetry retention horizon before background age-out pruning. |
| `maintenance.retain_local_payloads` | bool | `true` | `true` / `false` | boolean | Immediate | Store masked/bounded request and response previews inside DuckDB (`audit_logs` / `tool_audit_logs`). |
| `maintenance.audit_jsonl_max_size_mb` | int | `10` | `1`–`100` | MB | Immediate | Active JSONL file size threshold before segment rotation (takes precedence over YAML `audit_log.max_size_mb`). |
| `maintenance.audit_jsonl_max_files` | int | `10` | `1`–`100` | files | Immediate | Maximum number of rotated JSONL audit segments retained before old segments (and `.sha256` sidecars) are pruned. |
| `maintenance.audit_export_max_rows` | int | `50000` | `1000`–`200000` | rows | Immediate | Maximum rows allowed per Admin Console telemetry JSONL/CSV export request. |

---

## Live Overlay Registries (`guard.discovery.*` & `filters.*`)

In addition to the 24 operational settings above, DuckDB `system_settings` stores live overrides that layer cleanly on top of `config.yaml`:

- **AI Guard Discovery (`GuardDiscoveryRegistry`):** `guard.discovery.mode` (`auto` | `ollama` | `docker` | `custom`), `guard.discovery.ollama_url`, `guard.discovery.docker_url`, `guard.discovery.custom_url` (SSRFs validated when configuring endpoints; `env` vars still supersede YAML baseline when overlay is unset).
- **Security Filter Toggles (`FilterRegistry`):** Boolean enable/disable switches stored as `filters.prefill_block`, `filters.dlp`, `filters.rate_limiting`, `filters.loop_protection`, `filters.guard`, `filters.hitl`, and `filters.schema_validation` (mutated via `PUT /admin/settings` or `PUT /admin/filters`). Toggling an unconfigured filter on at runtime hydrates safe defaults automatically.

---

## Resetting Settings (`POST /admin/settings/reset`)

To revert operational settings, guard discovery overrides, or filter toggles back to their `config.yaml` / code baselines without restarting or modifying `config.yaml`:

```bash
# Reset a single key
curl -X POST http://127.0.0.1:19415/admin/settings/reset \
  -H "Authorization: Bearer <admin-token>" \
  -H "Content-Type: application/json" \
  -d '{"key": "guard.threshold_score"}'

# Reset all operational settings back to baseline defaults
curl -X POST http://127.0.0.1:19415/admin/settings/reset \
  -H "Authorization: Bearer <admin-token>" \
  -H "Content-Type: application/json" \
  -d '{"key": "all"}'
```

See [Telemetry & Audit Logging](/docs/wire/06-api-reference/telemetry/) for how retention and rotation settings affect local storage.
