---
title: "Docker Deployment & Capabilities"
description: "Run FaradAiWire as a hardened HTTP/SSE-only containerized gateway, understand what works vs. what is disabled, and configure AI Guard and TLS."
---

# Docker Deployment & Capabilities 🐳

FaradAiWire supports two deployment topologies:

| Topology | Flag | Best For |
| :--- | :--- | :--- |
| **Containerized Security Gateway (Docker)** | `allow_stdio=false` | Fronting **Remote SSE** and **Streamable HTTP** MCP servers in CI, cloud VMs, or isolated server networks. |
| **Host-Native Daemon** | `allow_stdio=true` | Developer workstations running local `stdio` MCP servers (`npx`, `uvx`, `python`, `git`, local binaries). |

> [!IMPORTANT]
> The official Docker image (`debian:bookworm-slim`, non-root UID `10001`) sets `FARADAI_WIRE_ALLOW_STDIO=false` and ships **no** Node.js, npm, Python, `uv`, or Git toolchains. For local `stdio` MCP servers, use a [native installation](/docs/wire/01-getting-started/installation/).

---

## Quick Start (GHCR & Docker Compose)

Official multi-arch images (`linux/amd64` and `linux/arm64`) are published to GitHub Container Registry at `ghcr.io/faradailab/faradaiwire`.

### Option A: One-Line `docker run`

```bash
docker run -d --name faradaiwire -p 127.0.0.1:19410:19410 -p 127.0.0.1:19415:19415 -v faradaiwire_data:/data ghcr.io/faradailab/faradaiwire:latest
```

*(On Linux Docker Engine, add `--add-host=host.docker.internal:host-gateway` to reach host Ollama.)*

### Option B: Docker Compose

**Requirements:** Docker Engine with Compose v2 (clone the repo or download `deploy/docker/docker-compose.yml` standalone).

```bash
git clone https://github.com/FaradAiLab/FaradAiWire.git
cd FaradAiWire

# Pull and start the gateway from GHCR
docker compose -f deploy/docker/docker-compose.yml up -d

# Or build from local source instead of pulling GHCR
docker compose -f deploy/docker/docker-compose.yml -f deploy/docker/docker-compose.build.yml up -d --build
```

### Default Port Mapping

`docker run` exposes the native ports (`19410`/`19415`). `deploy/docker/docker-compose.yml` shifts host bindings to **`19420`** and **`19425`** on `127.0.0.1` so the container can run safely alongside a host-native `faradaiwire` daemon without port conflicts:

| Plane | Host Binding (`docker run`) | Host Binding (Compose) | Container Port | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Proxy Ingress** | `127.0.0.1:19410` | `127.0.0.1:19420` | `19410` | Agent JSON-RPC traffic (`/mcp/{profile}`, `/sse/{profile}`, `/message`, `/health`) |
| **Admin Console** | `127.0.0.1:19415` | `127.0.0.1:19425` | `19415` | Web Console, Admin REST API, `/ws`, `/admin/metrics`, `/admin/readyz` |

### Retrieve the Bootstrap Master Key & Magic Link

On first start, FaradAiWire generates an `Admin`-role Bootstrap Master Key (`faw_live_...`) and prints only its masked prefix to container logs (**Zero-Bleed Bootstrap**). Retrieve the full key and a one-click Magic Link matching your mapped Admin host port (works both interactively and in pipes without `-it`):

```bash
# Option A (docker run on :19415)
docker exec faradaiwire faradaiwire token

# Option B (Docker Compose on :19425)
docker exec faradaiwire faradaiwire token --port 19425
```

- Open the printed Magic Link (`http://127.0.0.1:19415/admin/dashboard?token=...` for `docker run`, or `http://127.0.0.1:19425/admin/dashboard?token=...` for Compose) to sign in. The token is exchanged for an `HttpOnly; SameSite=Lax` `faw_admin_session` cookie and stripped from your browser URL bar (`303 See Other`).
- Rotate the Admin key at any time with:
  ```bash
  docker exec faradaiwire faradaiwire token --rotate              # docker run (:19415)
  docker exec faradaiwire faradaiwire token --rotate --port 19425 # Compose (:19425)
  ```

> [!NOTE]
> Admin session cookies are signed with an **ephemeral in-memory key** regenerated on every startup. Restarting or recreating the container invalidates existing browser sessions—re-authenticate once via Magic Link or `faradaiwire token` (adding `--port 19425` for Compose).

---

## Connecting Upstreams & Agents

1. **Register Remote Tool Sources:** Open the Web Console (`http://127.0.0.1:19415/admin/dashboard` for `docker run`, or `:19425` for Compose) → **Tool Sources → Custom Tool Source** and add your Remote SSE (`http://mcp-service:8080/sse`) or Streamable HTTP (`http://mcp-service:8080/mcp`) servers.
2. **Mint an Ingress `Agent` API Key:** Open **Settings → API Keys** (or call `POST /admin/api-keys`) to create a scoped `role: "Agent"` key (`faw_live_...`).
3. **Connect Agents:**
   - **From the host (HTTP/SSE):** `http://127.0.0.1:19410/mcp/<profile>` or `http://127.0.0.1:19410/sse/<profile>` (use `:19420` for Compose) with `Authorization: Bearer <agent-key>`.
   - **From the host via `connect` bridge:**
     ```bash
     faradaiwire connect --host 127.0.0.1 --port 19410 --no-spawn --profile default # docker run
     faradaiwire connect --host 127.0.0.1 --port 19420 --no-spawn --profile default # Compose
     ```
   - **From another container on the same Docker network:** `http://faradaiwire:19410/mcp/<profile>` or `http://faradaiwire:19410/sse/<profile>`.

---

## Feature Support Matrix (`allow_stdio=false`)

| Feature / Subsystem | Status | Behavior in Docker |
| :--- | :--- | :--- |
| **Remote SSE & Streamable HTTP MCP** | **Full** | Proxied with SSRF egress validation (`FARADAI_WIRE_ALLOW_LOCAL_TARGETS=true` in Compose for Docker bridge / internal networks; cloud metadata `169.254.169.254` stays blocked). |
| **Core Security Filter Pipeline** | **Full** | Prefill Guard, Rate Limiting, Loop Protection, JSON Schema Validation + `-32007` drift pinning, DLP, **10 Policy Packs**, and Live DLP Simulator all run identically. |
| **Zero-OS Three-Tier HITL** | **Full** | Requires no OS notification permissions or TTY. Supports **Tier 1** MCP Elicitation, **Tier 2** Web Console `/ws` Modal, **Tier 3** Deferred Approval (`-32005`, `PENDING`), and **Webhook**. Set `FARADAI_WIRE_ADMIN_PUBLIC_URL` behind a reverse proxy. |
| **AI Guard (L1 + L2)** | **Full (Remote / Sidecar)** | Automatically detects container runtime (`/.dockerenv` / `/run/.containerenv`) and defaults Ollama discovery to `http://host.docker.internal:11434`. Also supports `--profile guard` sidecar (`http://faradai-guard:8088`) and custom OpenAI-compatible/vLLM endpoints. |
| **Mandatory Admin Auth & Session Hardening** | **Full** | Because `FARADAI_WIRE_ADMIN_HOST=0.0.0.0`, Admin APIs always enforce an active `Admin` key or `faw_admin_session` cookie (ephemeral RAM signing key, CSRF/Origin checks). |
| **Telemetry, Metrics, Readiness & Export** | **Full** | DuckDB + JSONL hash-chained audit logs, `/admin/metrics`, `/admin/readyz` (including `approval_store`), `/admin/audit/verify`, Web UI export, and `faradaiwire export --admin-url http://127.0.0.1:19425`. |
| **HTTP Skill Security Audit & `#skill-audit` UI** | **Partial** | Inline `files[]` (`POST /admin/skill-audit`) and raw `.zip` Upload Envelope (`POST /admin/skill-audit/archive`) run in pure Go. **Remote Git URL scans return `501 REMOTE_AUDIT_UNAVAILABLE`** and the UI URL tab is disabled because `git` is not shipped in the minimal image. |
| **Versioned Tool Sources & Promotion Gate** | **Partial** | **Layer A** Remote Contract revisions, ContractDiff, Schema Widening, Promote/Reject/Rollback/Revoke, and `-32007` drift blocking work fully. **Layer B** Stdio Staging (`mcp-store/` npm/PyPI acquisition & sandboxed probing) fails closed with `400 STDIO_DISABLED`. |
| **Local `stdio` MCP & 20 Stdio Presets** | **Disabled** | Blocked by `FARADAI_WIRE_ALLOW_STDIO=false`; stdio presets are hidden in the Web Console. |
| **`faradaiwire adopt` & `connect` auto-spawn** | **Disabled** | Host IDE adoption requires `allow_stdio=true`. Use `faradaiwire connect --host 127.0.0.1 --port 19420 --no-spawn` from the host instead. |
| **`faradaiwire guard install` (local MLX/binaries)** | **Disabled** | Run AI Guard via host Ollama, the `--profile guard` Docker sidecar, or a remote/custom endpoint instead. |

---

## AI Guard Inside Docker

FaradAiWire automatically checks `/.dockerenv` and `/run/.containerenv` at runtime:

- **Host Ollama (default):** `DefaultOllamaURL()` resolves to `http://host.docker.internal:11434`. Compose includes `extra_hosts: ["host.docker.internal:host-gateway"]` so Linux hosts reach Ollama seamlessly. Override with `FARADAI_WIRE_GUARD_OLLAMA_URL`.
- **Bundled FaradAiGuard sidecar:** Start both containers on the same Compose network (`http://faradai-guard:8088`):
  ```bash
  docker compose -f deploy/docker/docker-compose.yml --profile guard up -d
  ```
- **Custom OpenAI-compatible / vLLM endpoint:** Configure in **Web Console → AI Guard** (`POST /admin/guards/configure` or `POST /admin/guards/models/{id}/connect`). Endpoint URLs are validated (`400 INVALID_ENDPOINT_URL` on malformed values).

---

## Production Reverse Proxy & Deferred HITL URLs

> [!WARNING]
> For remote or multi-user exposure, place TLS termination (Caddy, Nginx, or a cloud load balancer) in front of `:19410` and `:19415`. Never expose plaintext HTTP Admin Console ports directly to the public internet.

When running behind a reverse proxy:

1. Set **`FARADAI_WIRE_ADMIN_PUBLIC_URL`** (e.g., `https://wire-admin.example.com`) so Deferred HITL `-32005` challenges emit safe external `approval_url` links (must be `http`/`https` with no embedded credentials, query string, or fragment).
2. Add your external UI origin to `security.cors_allowed_origins` in `/data/config.yaml` if needed. Remember that `"*"` does **not** bypass CSRF or WebSocket `Origin` checks.
3. Optional: set `GOMEMLIMIT` (e.g. `512MiB`, 80–90% of the container memory limit) in Compose environment variables to tune Go garbage collection.

---

## Operations: Persistence, Upgrades & Healthcheck

| Item | Value |
| :--- | :--- |
| **Persistent volume** | Named volume `faradaiwire_data` mounted at `/data` (`FARADAI_WIRE_HOME=/data`: `config.yaml`, `wire.duckdb`, `keys/`, `agents/`, `protocols/`, `policies/`, `schemas/`, `logs/`) |
| **Runtime user** | Non-root UID/GID `10001:10001` (`faradai`) |
| **Health check** | `GET /health` on container port `19410` (every `30s`) |
| **Readiness probe** | `GET /admin/readyz` on port `19425` (requires Admin auth; checks DuckDB, dropped events, and `approval_store`) |

```bash
# Upgrade (preserves /data volume)
docker compose -f deploy/docker/docker-compose.yml pull && docker compose -f deploy/docker/docker-compose.yml up -d

# Stop (preserves /data volume)
docker compose -f deploy/docker/docker-compose.yml down

# Stop and delete all persisted data
docker compose -f deploy/docker/docker-compose.yml down -v
```

See also [`deploy/docker/README.md`](https://github.com/FaradAiLab/FaradAiWire/blob/main/deploy/docker/README.md) and [Environment Variables](/docs/wire/04-configuration/environment-variables/).
