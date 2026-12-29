---
title: "faradaiwire doctor"
description: "Audit config.yaml validity, ingress and admin port bindings, data-directory permissions, and AI Guard readiness before startup."
---

# `faradaiwire doctor`

The `doctor` command audits your local host environment by checking YAML configuration loading, ingress/admin port availability, `$FARADAI_WIRE_HOME` write permissions, the AI Guard model catalog, and local/configured AI Guard inference endpoints without creating `wire.duckdb` as a side effect.

## Syntax

```bash
faradaiwire doctor [--config <path>]
```

## Diagnostic Checks Performed

| Check Category | Validation Logic |
| :--- | :--- |
| **Configuration** | Discovers `$FARADAI_WIRE_HOME/config.yaml` then `./config.yaml` (or loads explicit `--config` fail-closed per ADR-0062) without creating files on disk; invalid explicit `--config` exits `1`. |
| **Ingress Port (`19410`)** | Probes the configured ingress host/port (`/health`) to report `Available`, `Active (FaradAiWire)`, or `Port conflict` (foreign process). |
| **Admin Port (`19415`)** | Probes the configured admin host/port (`/admin/readyz`) over HTTP/HTTPS to verify FaradAiWire vs foreign listeners. |
| **Storage (`$FARADAI_WIRE_HOME`)** | Non-destructively checks write permissions across all configured data directories (`telemetry.db_path`, `agents_dir`, `protocols_dir`, `audit_log.path`, `security.api_keys_path`) without creating directories or probe files. |
| **AI Guard Catalog & Endpoint** | Honors `filters.guard.enabled: false` (reports `DISABLED`). When enabled and Admin is active, queries `GET /admin/guards/models` using the `--config`-scoped Admin token and TLS cert; when offline, reads existing `wire.duckdb` read-only and probes custom/Docker (`:8088`)/Ollama (`:11434`) endpoints. |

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

## Exit Codes & Common Remediation

| Result / Symptom | Exit Code | Remediation |
| :--- | :--- | :--- |
| All checks pass (or fresh install without `wire.duckdb`) | `0` | Ready to start with `faradaiwire run`. |
| Active FaradAiWire daemon already bound to ports | `0` | Healthy running instance detected; no action required. |
| Foreign process occupies `:19410` or `:19415` | `1` | Stop the conflicting service or override with `--port` / `--admin-port`. |
| Unwritable `$FARADAI_WIRE_HOME` path | `1` | Fix directory ownership/permissions or point `FARADAI_WIRE_HOME` to a writable directory. |
| Missing `admin_tls` certificate or key file | `1` | Verify `admin_tls.cert_file` and `admin_tls.key_file` paths exist and are readable. |
| AI Guard endpoint offline | `0` (warning) | Start Ollama, start the FaradAiGuard sidecar, or run `faradaiwire guard status`. Core DLP/Schema filters remain active. |
