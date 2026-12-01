---
title: "Telemetry & Audit Logging"
description: "Offline-first audit trails via structured JSONL logs and embedded DuckDB analytics."
---

# Telemetry & Audit Logging 📊

FaradAiWire provides comprehensive, tamper-evident audit logging for every MCP tool call without transmitting data to external cloud monitoring services.

---

## Telemetry Storage Architecture

Telemetry is recorded across two synchronized local stores:
1. **Structured JSONL File (`~/.faradaiwire/logs/faradai_audit.jsonl`):** Append-only newline-delimited JSON stream (`JSONLAuditLine` envelopes chained after an initial `segment_header` anchor line) for SIEM ingestion, `jq` parsing, or `tail -f`.
2. **Embedded DuckDB Database (`~/.faradaiwire/wire.duckdb`):** High-performance analytical columnar database (`tool_audit_logs`, `tool_audit_responses`, and `security_audit_logs`) for microsecond SQL queries and Web Console reporting.

```mermaid
graph LR
    Pipeline["Security Filter Pipeline"] -->|"Async Event Channel"| Queue["Ring Buffer Queue"]
    Queue --> Worker["Telemetry Writer Worker"]
    Worker -->|"Append"| JSONL["logs/faradai_audit.jsonl"]
    Worker -->|"Batch Insert"| DuckDB["Embedded DuckDB Engine\n(~/.faradaiwire/wire.duckdb)"]
    DuckDB --> Dashboard["Web Console (Port 19415)"]
```

---

## Audit Event JSON Schema

Each log entry records complete execution and provenance metadata:

```json
{
  "id": "evt_9a81b2c4",
  "timestamp": "2026-10-30T21:10:00.124Z",
  "gateway_id": "faradaiwire-gw-local-01",
  "session_id": "sess_default_01",
  "agent_id": "claude-code",
  "user_id": "guest-customer",
  "user_role": "Developer",
  "tool_name": "query_database",
  "verdict": "MASKED",
  "filter_name": "dlp",
  "rule_name": "credit_card",
  "duration_ms": 0.42,
  "client_ip": "127.0.0.1",
  "params_summary": "SELECT card_number FROM orders WHERE id=10"
}
```

---

## Querying Telemetry with DuckDB SQL

You can query FaradAiWire's embedded DuckDB tables (`tool_audit_logs`, `tool_audit_responses`, and `security_audit_logs`) directly using the DuckDB CLI or Python/Node SDKs:

### 1. View Top Blocked Rules:
```sql
SELECT matched_rule, COUNT(*) AS block_count
FROM tool_audit_logs
WHERE decision = 'BLOCKED'
GROUP BY matched_rule
ORDER BY block_count DESC
LIMIT 5;
```

### 2. Average Latency by Tool:
```sql
SELECT tool_name,
       ROUND(AVG(latency_ms), 2) AS avg_latency_ms,
       COUNT(*) AS total_calls
FROM tool_audit_logs
GROUP BY tool_name
ORDER BY total_calls DESC;
```

### 3. Correlate Request & Response Decisions or Inspect Admin Security Events:
```sql
-- Response-phase indirect injection / DLP verdicts linked to tool_audit_logs.id
SELECT r.invocation_id, r.response_decision, r.error_code, r.latency_ms
FROM tool_audit_responses r
ORDER BY r.timestamp DESC
LIMIT 20;

-- Control-plane admin actions (logins, lockouts, key lifecycle, native exports)
SELECT timestamp, event_type, actor_id, action, outcome, reason
FROM security_audit_logs
ORDER BY timestamp DESC
LIMIT 20;
```

---

## Log Rotation

The JSONL writer is an **asynchronous, bounded worker** (4096-entry queue; overflow is counted as dropped events and surfaced via `/admin/readyz` and `/admin/metrics`). It rotates `logs/faradai_audit.jsonl` into segments at **10 MB** by default and keeps at most **10** rotated segments for **30 days**. Each segment begins with a header carrying the previous segment's tail hash, so the chain stays verifiable across rotation.

Limits are live-tunable through runtime settings (no restart):

| Setting | Default | Range |
| :--- | :--- | :--- |
| `maintenance.audit_jsonl_max_size_mb` | `10` | 1–100 |
| `maintenance.audit_jsonl_max_files` | `10` | 1–100 |
| `maintenance.audit_retention_days` | `30` | 7–365 (also prunes DuckDB records) |
| `maintenance.audit_export_max_rows` | `50000` | 1000–200000 |
| `maintenance.retain_local_payloads` | `true` | Keep unredacted payloads only inside local DuckDB |

---

## Tamper-Evident Integrity

Every entry is chained using length-prefixed v2 canonical hashing. Set `FARADAI_WIRE_AUDIT_HMAC_KEY` to sign the chain with HMAC-SHA256.

- **CLI:** `faradaiwire audit verify` (see [`faradaiwire audit`](/docs/wire/05-cli-reference/audit/)).
- **Live:** `GET /admin/audit/verify` verifies DuckDB tables and the JSONL hash chain in-process. When no custom path is configured, both `faradaiwire audit verify` and `GET /admin/audit/verify` default to `~/.faradaiwire/logs/faradai_audit.jsonl`, returning `valid: true` (`segments_checked: 0`) cleanly on a fresh gateway before any log files are created.

---

## Provenance & Security Audit Events

- Tool-call records capture ingress attribution (authenticated key / agent) and 4-channel HITL provenance for human approvals. Repeated `429` rate-limit rejections are aggregated rather than logged individually.
- Control-plane actions (admin logins, key create/revoke, Bearer lockouts, settings changes) are written to a separate `security_audit_logs` DuckDB table with verified admin actor attribution. Query them via `GET /admin/security-audit-logs`.

---

## Observability Endpoints

`GET /admin/metrics` (OpenMetrics/Prometheus text, zero external dependencies), `GET /admin/readyz` (readiness), `GET /admin/analytics/summary`, `GET /admin/audit-logs/export`. See [Admin REST API](/docs/wire/06-api-reference/admin-endpoints/#7-observability-audit--analytics).

---

## Structured Runtime Logging

Runtime logs use `slog`. Select the level with `logging.level` in `config.yaml` (`debug|info|warn|error`) or `FARADAI_WIRE_LOG_LEVEL`. Access logs scrub query strings, and stdio MCP subprocess stderr is routed to a dedicated sink.

