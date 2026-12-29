---
title: "faradaiwire audit verify"
description: "Verify tamper-evident v2 and HMAC-SHA256 hash chains across DuckDB audit tables and rotated JSONL audit log segments locally."
---

# `faradaiwire audit verify`

The `audit verify` command recomputes the hash chain (and optional HMAC) over FaradAiWire's local audit stores and reports whether any record was modified, deleted, or reordered.

> [!NOTE]
> This is **not** the same as `faradaiwire skill-audit` (static skill scanner). See [skill-audit](/docs/wire/05-cli-reference/audit/).

---

## Syntax

```bash
faradaiwire audit verify [--config <path>] [--db <path>] [--jsonl <path>] [--json]
```

| Flag | Description |
| :--- | :--- |
| `--config <path>` | YAML config used to resolve the default DuckDB (`telemetry`) and JSONL (`audit_log.path`) locations. |
| `--db <path>` | Path to the telemetry DuckDB file. |
| `--jsonl <path>` | Path to the active audit JSONL file (rotated segments are discovered automatically). |
| `--json` | Emit a structured JSON report: `{"valid": bool, "duckdb": {...}, "jsonl": {...}}`. |

When neither `--db` nor `--jsonl` is given, paths come from `config.yaml` (when telemetry / `audit_log` are enabled). If nothing can be resolved the command exits with an error.

---

## Hash Chain & HMAC

- JSONL logs use length-prefixed **v2 canonical hashing**. Each rotated segment starts with a **segment header** that anchors the previous segment's tail hash, so deleting or swapping whole segments is detected.
- Set `FARADAI_WIRE_AUDIT_HMAC_KEY` to sign the chain with HMAC-SHA256 (`v2-hmac`). Use the same key when verifying.

---

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Integrity verified (`PASSED`). |
| `1` | Tampering detected, invalid/missing explicit `--db`/`--jsonl` target, 0 verified sources, or runtime error. |
| `2` | The DuckDB file is locked by a running daemon (if `--jsonl` is also provided, JSONL verification still executes and exits `1` if tampered). |

> [!TIP]
> While the daemon is running, DuckDB is locked. Query the gateway's `/admin/audit/verify` endpoint (`GET <scheme>://<admin_host>:<admin_port>/admin/audit/verify`, see [Admin API](/docs/wire/06-api-reference/admin-endpoints/)) or pass only `--jsonl`.
