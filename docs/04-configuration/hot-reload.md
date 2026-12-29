---
title: "Runtime Configuration Hot-Reload"
description: "Reload config.yaml, rate limits, loop thresholds, and Security Profiles atomically without dropping active MCP SSE connections."
---

# Runtime Configuration Hot-Reload

In an agentic workflow, dropping long-running Server-Sent Events (SSE) connections to reload a configuration file would break active agent reasoning sessions. FaradAiWire provides **Atomic Runtime Hot-Reloading** powered by Go's `fsnotify` library and atomic pointer swapping.

---

## How It Works

1. **Filesystem Watchers:** When `hot_reload: true` is configured, FaradAiWire registers an `fsnotify` watcher (`ConfigWatcher`) on the directory containing `config.yaml` (listening for `Write` and `Create` events on the config file). Watching the directory rather than the file keeps hot-reload working across editor atomic saves (write temp + rename) and Kubernetes ConfigMap updates (atomic `..data` symlink swap).
2. **Debouncing:** Rapid editor save bursts are debounced (`500ms` cooldown between reloads) to avoid reading partially written files.
3. **Atomic Pipeline Swap:**
   - The updated `config.yaml` is parsed, merged with the persisted DuckDB `system_settings` overlay, and compiled into a fresh pipeline.
   - If parsing fails (for example invalid YAML syntax or invalid regex), a warning is logged and the active pipeline stays unchanged (Last-Known-Good preservation).
   - If `SettingsStore` returns a persistence error during reload, the reload aborts safely and preserves the running pipeline.
4. **Zero Interruption:** In-flight tool executions finish against the pipeline that started them, while subsequent calls immediately evaluate against the updated rules. Active SSE streams remain connected.

> [!NOTE]
> Live changes to Security Profiles (`agents/<name>/current/config.json`) and Tool Sources (`protocols/`) are mutated atomically through the Admin API / Web Console (which triggers `ApplyConfigReload`), rather than watching arbitrary subdirectories via `fsnotify`.

---

## What Can Be Hot-Reloaded?

| Subsystem | Hot-Reloadable? | Behavior on Save / Update |
| :--- | :--- | :--- |
| **DLP Rules & Policy Packs** | Yes | Recompiled automatically into `agents/<name>/current/dlp.json` via the Policy Compiler or Admin API (not read from `config.yaml`). |
| **Agent Profiles (`agents/<name>/current/config.json`)** | Yes | Refreshed atomically via Admin API or Web Console (`ApplyConfigReload`). |
| **Rate Limiter & Loop Limits** | Yes | Reloaded from `config.yaml` or DuckDB overlay without dropping active SSE streams. |
| **HITL Approval Mode, Webhook & Timeout** | Yes | Updated via reload; `guard.hitl_timeout_sec` applies live from DuckDB (destructive tool defaults are code-owned in `hitl.DefaultDestructiveTools()`). |
| **AI Guard Discovery & Thresholds** | Yes | Persisted live in the DuckDB `system_settings` overlay via [Runtime Settings](/docs/wire/04-configuration/runtime-settings/). |
| **Port Bindings (`19410`, `19415`)** | No | Requires daemon restart to rebind operating system TCP sockets. |
| **DuckDB Database Path** | No | Requires restart to cleanly close and reopen DuckDB locks. |

---

## Triggering Reload Programmatically

In addition to automated filesystem monitoring, you can trigger a configuration reload via the Admin REST API:

```bash
curl -X POST http://127.0.0.1:19415/admin/reload \
  -H "Authorization: Bearer faw_live_your_admin_key"
```

(`/api/reload` is registered as a legacy alias.) Expected response:
```json
{
  "status": "success",
  "message": "Gateway successfully reloaded"
}
```
