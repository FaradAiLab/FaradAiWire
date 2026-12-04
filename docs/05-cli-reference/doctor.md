---
title: "faradaiwire doctor"
description: "Inspect configuration validity, port bindings, data-directory writability, and AI Guard health."
---

# `faradaiwire doctor` 🩺

The `doctor` command audits your local host environment by checking YAML configuration loading, ingress/admin port availability, `$FARADAI_WIRE_HOME` write permissions, the AI Guard model catalog, and local/configured AI Guard inference endpoints—without creating `wire.duckdb` as a side effect.

---

## Syntax

```bash
faradaiwire doctor [--config <path>]
```

---

## Diagnostic Checks Performed

| Check Category | Validation Logic |
| :--- | :--- |
| **Configuration** | Discovers `./config.yaml` → `$FARADAI_WIRE_HOME/config.yaml` (or loads `--config`) without creating files on disk; fails closed on invalid explicit `--config`. |
| **Ingress Port (`19410`)** | Probes the configured ingress host/port (`/health`) to report `Available`, `Active (FaradAiWire)`, or `Port conflict` (foreign process). |
| **Admin Port (`19415`)** | Probes the configured admin host/port (`/admin/readyz`) over HTTP/HTTPS to verify FaradAiWire vs foreign listeners. |
| **Storage (`$FARADAI_WIRE_HOME`)** | Non-destructively checks write permissions across all configured `--config` data directories (`telemetry.db_path`, `agents_dir`, `protocols_dir`, `audit_log.path`, `security.api_keys_path`) without creating directories or probe files. |
| **AI Guard Catalog & Endpoint** | Honors `filters.guard.enabled: false` (reports `DISABLED`). When enabled and Admin is active, queries `GET /admin/guards/models` using the `--config`-scoped Admin token and TLS cert; when offline, reads existing `wire.duckdb` read-only (`?access_mode=read_only`) and probes configured custom/Docker (`:8088`)/Ollama (`:11434`) endpoints. |

---

## Sample Output

```text
FaradAiWire Diagnostic Report (Doctor)
==========================================
[✓] Configuration: /Users/username/.faradaiwire/config.yaml
[✓] Ingress Port :19410: Available
[✓] Admin Port   :19415: Available
[✓] Storage      : Writable at /Users/username/.faradaiwire
------------------------------------------
[✓] AI Guard     : ACTIVE (Qwen3Guard-0.6B via http://127.0.0.1:11434)
    ↳ Model       : qwen3guard (mlx, 79.6% Benchmark Accuracy)
    ↳ Best For    : Developer laptops with 8GB-16GB RAM; lightweight, latency-sensitive protection for coding and development agents.
==========================================
```

> [!NOTE]
> An active FaradAiWire gateway port or an uninitialized `wire.duckdb` on a fresh installation exits with code `0`. Configuration parse failures, invalid/colliding ports, foreign port conflicts, missing TLS files, unavailable catalogs, or unwritable data directories exit with code `1`.
