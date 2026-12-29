---
title: "faradaiwire token"
description: "Display or rotate the active Admin Bootstrap Master Key and one-click Magic Link for local or Docker Web Console sign-in."
---

# `faradaiwire token`

The `token` command displays or rotates the active **Bootstrap Master Key** (`Admin` role, `faw_live_...`) stored in `keys/api_keys.json` together with a one-click Web Console Magic Link. It reads and updates the keystore directly without acquiring daemon process locks or modifying `config.yaml`.

## Syntax

```bash
faradaiwire token [flags]
```

## Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| **`--config <path>`** | Auto-discovered | YAML config file used to locate `keys/api_keys.json`, `admin_host`, `admin_port`, and `admin_tls`. |
| **`--rotate`** | `false` | Atomically revokes prior `Admin` keys (`bootstrap-admin`) and generates a fresh Bootstrap Master Key. |
| **`--host <host>`** | Configured `admin_host` (`0.0.0.0` maps to `localhost`) | Hostname embedded in the Magic Link URL. |
| **`--port <port>`** | Configured `admin_port` (`19415`) | Port embedded in the Magic Link URL (useful for mapped Docker ports such as `19425`). |
| **`--json`** | `false` | Emit structured JSON (`key_id`, `name`, `role`, `agent_name`, `api_key`, `magic_link`). |

## Zero-Bleed Bootstrap & Session Invalidation

- **Masked startup logs:** On first start, FaradAiWire prints only the masked key prefix (`faw_live_••••`) to stdout and container logs so credentials never leak into log aggregators.
- **Immediate rotation invalidation:** Admin browser sessions (`faw_admin_session`) are HMAC-signed with an ephemeral in-memory key bound to the active Admin key record. Running `faradaiwire token --rotate` immediately invalidates existing browser sessions and prior Bearer tokens without restarting the daemon.
- **Strict plane separation:** `Admin` keys returned by `faradaiwire token` work only on the Admin Console listener (`:19415` or mapped Docker port). Presenting them to the Ingress proxy (`:19410`) returns `403 INGRESS_ROLE_REQUIRED`.

## Examples

```bash
# Recover the active Bootstrap Master Key and Magic Link
faradaiwire token

# Rotate the Admin key and emit machine-readable JSON
faradaiwire token --rotate --json

# Generate a Magic Link for Docker Compose mapped to host port 19425
docker exec faradaiwire faradaiwire token --host localhost --port 19425
```

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Key and Magic Link displayed (or rotated) successfully. |
| `1` | Invalid flags, unreadable config/keystore, or failed rotation. |
