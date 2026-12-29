---
title: "Environment Variables"
description: "Reference for FaradAiWire environment variables, precedence hierarchy, subprocess credential scrubbing, and installer flags."
---

# Environment Variables

FaradAiWire supports configuration through environment variables for CI/CD, Docker containers, and automated workstation scripts. Depending on the setting, environment variables either serve as fallbacks below explicit `config.yaml` host/port bindings or override `config.yaml` directly (see precedence below).

---

## Configuration Precedence Hierarchy

Settings are resolved in the following order (highest precedence first):

1. **CLI Flags** (e.g. `--port 9000`, `--host 0.0.0.0`, `--admin-host 0.0.0.0`, `--admin-port 19415`)
2. **Configuration File** (`config.yaml` or `~/.faradaiwire/config.yaml`) for explicit host/port bindings (`listen_host`, `admin_host`, `listen_port`, `admin_port` — leave commented out when using env overrides)
3. **Environment Variables** (also takes precedence over `config.yaml` for `FARADAI_WIRE_ALLOW_STDIO`, `FARADAI_WIRE_ALLOW_LOCAL_TARGETS`, `FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK`, `FARADAI_WIRE_LOG_LEVEL`, and `FARADAI_WIRE_GUARD_*_URL`)
4. **Hardcoded Defaults** (defined in Go package `internal/config`)

> [!NOTE]
> The legacy `FARADAI_WIRE_ADMIN_TOKEN` environment variable is ignored. Gateway Admin authentication exclusively validates persistent hashed keys from `keys/api_keys.json` (`faradaiwire token [--rotate]`) and Web Console session cookies (`/admin/auth/session`).

---

## Complete Variables Reference

| Variable | Default | Description |
| :--- | :--- | :--- |
| **`AGENT_API_KEY`** | *(None)* | Optional client-side MCP Ingress Bearer token override for `faradaiwire connect` (scrubbed from child MCP subprocesses). |
| **`ADMIN_API_KEY`** | *(None)* | Optional client-side Admin Bearer token for remote HTTPS CLI commands (`faradaiwire adopt`, `faradaiwire guard`, `faradaiwire mcp`, `faradaiwire export`). Server Admin auth uses `keys/api_keys.json` exclusively (`faradaiwire token [--rotate]`). |
| **`FARADAIWIRE_ADMIN_URL`** | `http://127.0.0.1:19415` | Default Admin API base URL for `faradaiwire mcp` revision commands when `--admin-url` is omitted (non-loopback hosts require `https://`). |
| **`FARADAIWIRE_ADMIN_TOKEN`** | *(None)* | Optional client-side Admin token fallback (below `ADMIN_API_KEY`) for `faradaiwire mcp`. Distinct from legacy server-side `FARADAI_WIRE_ADMIN_TOKEN`, which is ignored. |
| **`GATEWAY_ID`** | *(Empty)* | Optional unique node identifier recorded in status/telemetry when set. |
| **`FARADAI_WIRE_HOST`** | `127.0.0.1` | Network interface address to bind Ingress listeners (`0.0.0.0` for containers). |
| **`FARADAI_WIRE_ADMIN_HOST`** | `127.0.0.1` | Network interface address for the Admin Console listener (`admin_host` / `--admin-host` takes higher precedence). |
| **`FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK`** | `false` | Overrides `security.require_admin_auth_on_loopback`. When `true`, enforces Admin key authentication even on `127.0.0.1` / `localhost` / `::1` and fails fast on startup if no active Admin key exists. |
| **`FARADAI_WIRE_HOME`** | `~/.faradaiwire` | Data directory for runtime state, DuckDB analytics database, and pinned schemas. |
| **`FARADAI_WIRE_ALLOW_LOCAL_TARGETS`**| `false` | When set to `true`, permits upstream MCP targets on loopback/private IPs (disables SSRF block). |
| **`FARADAI_WIRE_ENV`** | `production` | Set to `development` to relax local SSRF checks (use `FARADAI_WIRE_LOG_LEVEL=debug` for verbose logs). |
| **`FARADAI_WIRE_DISABLE_PROCESS_LOCK`**| `false` | Set to `true` in CI/test environments to bypass the single-instance flock guard. |
| **`FARADAI_WIRE_LOG_LEVEL`** | `info` | Runtime log level (`debug`, `info`, `warn`, `error`). Overrides `logging.level` in `config.yaml`. |
| **`FARADAI_WIRE_AUDIT_HMAC_KEY`** | *(None)* | Optional key that signs the audit hash chain with HMAC-SHA256 (`v2-hmac`). Must match when running `faradaiwire audit verify` / `GET /admin/audit/verify`. |
| **`FARADAI_WIRE_ALLOW_STDIO`** | `true` | Highest-precedence switch for local stdio MCP subprocesses; `false` disables stdio upstreams (and local-target SSRF relaxation). The official Docker image sets `false`, so containers support **only Remote SSE and Streamable HTTP** upstreams; use a native install for local stdio MCP servers (`npx`, `python`, `git`). |
| **`FARADAI_WIRE_ALLOW_INSECURE_HTTP`** | `false` | Allows `faradaiwire connect` to send a Bearer token over plain `http://` to untrusted non-loopback hosts (not recommended). |
| **`FARADAI_WIRE_ADMIN_PUBLIC_URL`** | *(None)* | Optional externally reachable HTTPS Admin Console base URL included in deferred HITL `-32005` `approval_url` responses (must be `http`/`https` without userinfo, query, or fragment). |
| **`FARADAI_WIRE_CONNECT_TIMEOUT_SEC`** | `660` | Per-POST timeout (seconds) for `faradaiwire connect` bridge requests (defaults to max `guard.hitl_timeout_sec` 600s + 60s buffer). |
| **`FARADAI_WIRE_GUARDS_DIR`** | `~/.faradaiwire/guards` | Base directory for installed AI Guard model artifacts used by `faradaiwire guard`. |
| **`FARADAI_WIRE_GUARD_OLLAMA_URL`** / **`FARADAI_WIRE_GUARD_DOCKER_URL`** | *(auto-discovery)* | Override AI Guard discovery endpoints for Ollama (`http://127.0.0.1:11434` on native hosts; automatically `http://host.docker.internal:11434` inside containers) and the FaradAiGuard Docker sidecar (`http://127.0.0.1:8088`). |
| **`FARADAI_WIRE_DEFAULT_AGENT`** | *(None)* | Optional fallback Security Profile name when connecting without an explicit URL segment. |
| **`FARADAI_WIRE_NO_BANNER`** | `false` | Set `true` to suppress the terminal startup banner (also suppressed when `CI=true` / `GITHUB_ACTIONS=true`, and colors disabled when `NO_COLOR` is set). |
| **`LISTEN_PORT`** | `19410` | Ingress proxy port for agent traffic (`FARADAI_WIRE_PORT` is also honored and takes precedence over `LISTEN_PORT`). |
| **`ADMIN_PORT`** | `19415` | Admin Console and REST API port (`FARADAI_WIRE_ADMIN_PORT` also honored). |
| **`CLINE_MCP_SETTINGS_PATH`** / **`CLINE_DATA_DIR`** | *(OS default)* | Optional path overrides used by `faradaiwire adopt` / `faradaiwire export` when locating Cline MCP settings outside default IDE paths. |

---

## Subprocess Environment Scrubbing

When FaradAiWire spawns local `stdio` MCP subprocesses, it scrubs sensitive gateway credentials from the child process environment (`internal/protocol/model.go` and `internal/session/dialer.go`):

- `AGENT_API_KEY`
- `ADMIN_API_KEY`
- `FARADAI_WIRE_ADMIN_KEY`
- `FARADAI_WIRE_API_KEY`
- `FARADAI_WIRE_HMAC_SECRET`
- `FARADAI_WIRE_MASTER_KEY`

These variables are never inherited by untrusted MCP tool subprocesses unless explicitly managed outside the gateway's credential isolation rules.

---

## Development & Installer Variables

The variables below apply to build scripts, frontend development, and installer/uninstaller scripts rather than the `faradaiwire` Go binary itself:

| Variable | Default | Description |
| :--- | :--- | :--- |
| **`FARADAI_WIRE_WEB_DEV_PORT`** | `19418` | Configures the Vite dev server port in `web/vite.config.ts` and `Makefile` during frontend development. |
| **`FARADAI_WIRE_VERSION`** | *(Latest release)* | Pin a specific release tag (e.g. `v0.1.10`) in `install.sh` or `install.ps1` instead of auto-discovering the latest GitHub release. |
| **`FARADAI_WIRE_PURGE`** | `0` | Set to `1` (or `true`) to remove `~/.faradaiwire` runtime data during `uninstall.sh` / `uninstall.ps1`. |

---

## Example `.env` File

Copy the starter template from `.env.example` (which includes optional overrides for `GATEWAY_ID`, `FARADAI_WIRE_HOME`, `FARADAI_WIRE_ALLOW_STDIO`, `FARADAI_WIRE_LOG_LEVEL`, `FARADAI_WIRE_AUDIT_HMAC_KEY`, and `FARADAI_WIRE_GUARD_*_URL`):

```bash
# Client-Side CLI Credentials
# AGENT_API_KEY=
# ADMIN_API_KEY=

# Network Binding
FARADAI_WIRE_HOST=127.0.0.1
LISTEN_PORT=19410
FARADAI_WIRE_ADMIN_HOST=127.0.0.1
ADMIN_PORT=19415

# Runtime Environment & Security Posture
FARADAI_WIRE_ENV=production
FARADAI_WIRE_ALLOW_STDIO=true
FARADAI_WIRE_ALLOW_LOCAL_TARGETS=false
FARADAI_WIRE_LOG_LEVEL=info
```

Load environment variables automatically:
```bash
export $(grep -v '^#' .env | xargs)
faradaiwire run
```

