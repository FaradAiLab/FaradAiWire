---
title: "faradaiwire guard"
description: "List, install, activate, uninstall, and inspect local AI Guard security models and inference provider health via the FaradAiWire CLI."
---

# `faradaiwire guard`

The `guard` command manages the 6 curated semantic security guard models in FaradAiWire's Deep-Path AI Guard catalog.

---

## Syntax

```bash
faradaiwire guard <subcommand> [arguments] [--config <path>]
faradaiwire guard [--config <path>] <subcommand> [arguments]
```

> [!NOTE]
> `guard list` and `guard status` are strictly zero-write: when the gateway is offline, they read existing DuckDB catalogs in read-only mode (or fall back to the built-in catalog metadata) without creating `config.yaml` or `wire.duckdb`. Explicit missing/invalid `--config` fails closed with exit code `1`.

---

## Subcommands

| Subcommand | Arguments | Flags | Description |
| :--- | :--- | :--- | :--- |
| **`list`** | None | `--config <path>` | Lists all 6 cataloged AI Guard models, family, RAM requirement, latencies, benchmark accuracy/FP, install status, and active state. |
| **`status`** | None | `--config <path>` | Displays real-time AI Guard runtime mode, health status, active model, PID, RSS memory, and uptime. |
| **`install`** | `<model-id>` | `--config <path>` | Pulls and registers local model weights via the running Admin API or local Ollama API. |
| **`uninstall`**| `<model-id>` | `--config <path>` | Removes local model files from disk and resets catalog state to `NOT_INSTALLED`. |

> [!TIP]
> To **activate**, **connect**, or **deactivate** an AI Guard model at runtime, use the Web Console (`http://127.0.0.1:19415`) or Admin endpoints (`POST /admin/guards/models/{id}/activate`, `POST /admin/guards/models/{id}/connect`, `POST /admin/guards/models/deactivate`).

---

## Cataloged Models & Status Values

Seeded model IDs: `laya-mlx`, `qwen3guard`, `granite-guardian`, `liquid-d1`, `pplx-decider-flash`, `mica-v0.5`.

Install statuses (`install_status`): `NOT_INSTALLED`, `INSTALLING`, `INSTALLED`, `FAILED`.

### Environment Variables
- `NO_COLOR`: Disables ANSI colors in `guard list` and `guard status` output.
- `FARADAI_WIRE_GUARDS_DIR`: Overrides the local directory checked/used for installed model assets during `install` / `uninstall`.

---

## Examples & Output

### 1. List Supported Models
```bash
faradaiwire guard list
```

```text
┌───────────────────────────────────────┬────────────┬─────────┬───────────────────┬───────────────┬───────────────┬────────┐
│ MODEL                                 │ FAMILY     │ RAM REQ │ LATENCY (AVG/P95) │ ACCURACY (FP) │ STATUS        │ ACTIVE │
├───────────────────────────────────────┼────────────┼─────────┼───────────────────┼───────────────┼───────────────┼────────┤
│ Laya MLX Guard (laya-mlx)             │ mlx        │ 1800 MB │ 24.2ms / 38.5ms   │ 86.2% (4.4%)  │ NOT_INSTALLED │ NO     │
│ Qwen3Guard-0.6B (qwen3guard)          │ mlx        │ 1024 MB │ 16.4ms / 28.1ms   │ 79.6% (3.3%)  │ INSTALLED     │ YES    │
│ IBM Granite Guardian 3.0-2B (granite-guardian) │ mlx │ 2500 MB │ 34.8ms / 52.4ms  │ 78.3% (4.7%)  │ NOT_INSTALLED │ NO     │
│ Liquid AI d1-3B (liquid-d1)           │ liquid     │ 2350 MB │ 28.5ms / 45.2ms   │ 84.1% (3.8%)  │ NOT_INSTALLED │ NO     │
│ Perplexity Decider Flash v1.2 (pplx-decider-flash) │ perplexity │ 2050 MB │ 31.2ms / 48.7ms │ 85.5% (3.6%) │ NOT_INSTALLED │ NO │
│ Mica v0.5-4B (Pure) (mica-v0.5)       │ qwen       │ 2950 MB │ 35.4ms / 54.0ms   │ 87.1% (3.2%)  │ NOT_INSTALLED │ NO     │
└───────────────────────────────────────┴────────────┴─────────┴───────────────────┴───────────────┴───────────────┴────────┘
```

### 2. Check Guard Status
```bash
faradaiwire guard status
```

> [!NOTE]
> When `guard` calls the running gateway's Admin Console endpoints (`/admin/guards/models*`, `/admin/guards/status`), CLI HTTP clients disable HTTP redirects (`CheckRedirect`) and attach the `Authorization: Bearer` admin token (`ADMIN_API_KEY`, or the local `keys/api_keys.json` active Admin key on loopback) only over loopback or HTTPS (`admin_tls.enabled: true`) connections.
