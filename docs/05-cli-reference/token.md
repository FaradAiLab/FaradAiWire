---
title: "faradaiwire token"
description: "Display or rotate the active Bootstrap Master Key (Admin) and one-click Magic Link."
---

# `faradaiwire token` 🔑

The `token` command displays or rotates the active **Bootstrap Master Key** (`Admin` role, `faw_live_...`) stored in `keys/api_keys.json` along with a one-click Web Console Magic Link—without acquiring daemon locks or mutating config files.

---

## Syntax

```bash
faradaiwire token [flags]
```

---

## Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| **`--config <path>`** | Auto-discovered | YAML config file used to locate `keys/api_keys.json`, `admin_host`, `admin_port`, and `admin_tls`. |
| **`--rotate`** | `false` | Atomically revoke prior Admin keys (`bootstrap-admin`) and generate a fresh Bootstrap Master Key. |
| **`--host <host>`** | Configured `admin_host` (`0.0.0.0` → `localhost`) | Hostname to embed in the Magic Link URL. |
| **`--port <port>`** | Configured `admin_port` (`19415`) | Port to embed in the Magic Link URL (useful behind Docker port mapping). |
| **`--json`** | `false` | Emit structured JSON (`key_id`, `name`, `role`, `agent_name`, `api_key`, `magic_link`). |

---

## Examples

```bash
# Recover the active Bootstrap Master Key and Magic Link
faradaiwire token

# Rotate the Admin key and emit machine-readable JSON
faradaiwire token --rotate --json

# Generate a Magic Link for a mapped Docker port
docker exec -it faradaiwire faradaiwire token --host localhost --port 29415
```
