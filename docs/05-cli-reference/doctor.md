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
| **Configuration** | Discovers or loads `config.yaml` via `--config`, parsing YAML and validating DLP regex rules. |
| **Ingress Port (`19410`)** | Probes the configured ingress host/port (normalizing `0.0.0.0`/`::` to loopback) to report `Available` or `In use / active`. |
| **Admin Port (`19415`)** | Probes the configured admin host/port to report `Available` or `In use / active`. |
| **Storage (`$FARADAI_WIRE_HOME`)** | Tests write permissions against `config.DefaultFaradAiWireDir()` (`$FARADAI_WIRE_HOME` / `~/.faradaiwire`), supporting read-only mounted config files (`:ro`). |
| **AI Guard Catalog & Endpoint** | When Admin `:19415` is active, queries `GET /admin/guards/models` over HTTP/HTTPS using the `--config`-scoped Admin token; when offline, reads existing `wire.duckdb` (skipping cleanly if uninitialized) and probes configured custom/Docker (`:8088`)/Ollama (`:11434`) endpoints. |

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
> An already active gateway port (`In use / active`) or an offline/uninitialized AI Guard catalog exits with code `0` so `doctor` works cleanly against live daemons and fresh installations. Configuration parse failures or unwritable data directories exit with code `1`.
