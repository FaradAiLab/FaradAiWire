# FaradAiWire Docker Deployment (Containerized Security Gateway)

This deployment runs **FaradAiWire** as a hardened, HTTP/SSE-only MCP Security Gateway inside Docker (`FARADAI_WIRE_ALLOW_STDIO=false`).

## Architecture Highlights

- **Minimal Non-Root Image:** Runs as UID `10001` (`faradai`) on `debian:bookworm-slim` with only `ca-certificates` and `libstdc++6` (required by Go DuckDB). No Node.js, npm, Python, `uv`, or Git toolchains are shipped inside the container.
- **Unified Persistent Volume (`/data`):** All runtime state—`config.yaml`, `wire.duckdb`, `keys/api_keys.json`, `agents/`, `protocols/`, `policies/`, `schemas/`, `logs/`, and `.faradaiwire.lock`—is stored under `/data` (`FARADAI_WIRE_HOME=/data`). Recreating the container or upgrading the image preserves all data.
- **Zero-Bleed Bootstrap Auth:** On first startup, FaradAiWire generates an `Admin`-role Bootstrap Master Key (`faw_live_...`) and a `default` Security Profile. Only the masked key prefix is printed to container logs; the full secret never leaks to stdout.

## Quick Start

Official multi-arch images (`linux/amd64` and `linux/arm64`) are published to GitHub Container Registry at `ghcr.io/faradailab/faradaiwire`.

### Option A: One-Line `docker run`

```bash
docker run -d --name faradaiwire -p 127.0.0.1:19410:19410 -p 127.0.0.1:19415:19415 -v faradaiwire_data:/data ghcr.io/faradailab/faradaiwire:latest
```

*(On Linux Docker Engine, add `--add-host=host.docker.internal:host-gateway` if you want the container to reach Ollama running on the host.)*

Retrieve your **Bootstrap Master Key** and Magic Link URL (works both interactively and in pipes without `-it`):

```bash
docker exec faradaiwire faradaiwire token
```

### Option B: Docker Compose

1. Pull and start the gateway (binds `127.0.0.1:19420:19410` and `127.0.0.1:19425:19415` to avoid conflicts with a host-native daemon):

   ```bash
   docker compose -f deploy/docker/docker-compose.yml up -d
   ```

   *(To build from local source instead of pulling GHCR, add the override file: `docker compose -f deploy/docker/docker-compose.yml -f deploy/docker/docker-compose.build.yml up -d --build`.)*

2. Retrieve the **Bootstrap Master Key** & Magic Link URL matching the host port mapped in `docker-compose.yml` (`127.0.0.1:19425:19415` for Admin, `127.0.0.1:19420:19410` for Ingress):

   ```bash
   docker exec faradaiwire faradaiwire token --port 19425
   ```

   *(If you started the container without `docker-compose.yml` or with a custom name/port, replace `faradaiwire` with your container name from `docker ps` and pass your mapped Admin host port to `--port`. Rotate the key with `--rotate`.)*

   Open the printed **Magic Link** (`http://127.0.0.1:19425/admin/dashboard?token=...` for Compose, or `:19415` for `docker run`) to exchange the token into an `HttpOnly; SameSite=Lax` admin session cookie cleanly stripped from your URL bar (`303 See Other` + `Referrer-Policy: no-referrer`), or paste the `faw_live_...` Admin key into the Web Console unlock dialog. Session cookies are signed with an ephemeral in-memory key, so restarting the container requires signing in again.

3. Connect AI agents or upstream HTTP/SSE MCP servers:
   - **Upstream Tool Sources:** In the Admin Console (**Tool Sources -> Custom Tool Source**), register internal **Remote SSE** (`http://mcp-service:8080/sse`) or **Streamable HTTP** (`http://mcp-service:8080/mcp`) endpoints.
   - **Downstream AI Agents:** Generate a scoped `Agent` API key and connect your agent frameworks from the host to `http://127.0.0.1:19420/sse/<profile>` (or `http://127.0.0.1:19420/mcp/<profile>` with Compose; `:19410` with `docker run`), or from other containers on the same Docker network to `http://faradaiwire:19410/sse/<profile>`, with `Authorization: Bearer <token>`.

## Supported vs. Disabled Features in Docker

- **Full support:** Remote SSE / Streamable HTTP proxying, full filter pipeline (Prefill, Rate Limit, Loop, Schema Validation + `-32007` drift pinning, DLP, Policy Packs, Live Simulator), Zero-OS Three-Tier HITL (MCP Elicitation, Web Console `/ws` modal, Deferred `-32005`, Webhook — set `FARADAI_WIRE_ADMIN_PUBLIC_URL` behind a reverse proxy), AI Guard L1/L2 via host Ollama / sidecar / custom endpoint, DuckDB + JSONL telemetry, `/admin/metrics`, `/admin/readyz`, `/admin/audit/verify`, and Native Export.
- **Partial support:**
  - **Skill Security Audit (`#skill-audit`, `/admin/skill-audit*`):** Inline `files[]` and raw `.zip` uploads work in pure Go; remote Git URL scans return `501 REMOTE_AUDIT_UNAVAILABLE` because `git` is not shipped in the minimal image.
  - **Versioned Tool Sources (`/admin/protocols/{id}/revisions*`):** Layer A remote contract revisions work; Layer B stdio staging returns `400 STDIO_DISABLED`.
- **Disabled (`FARADAI_WIRE_ALLOW_STDIO=false`):** Local `stdio` MCP subprocesses (`npx`, `python`, `git`), the 20 stdio presets, `faradaiwire adopt`, `faradaiwire guard install`, and container auto-spawn. From the host, use `faradaiwire connect --host 127.0.0.1 --port 19420 --no-spawn`.

## AI Guard Discovery inside Docker

- FaradAiWire automatically detects container runtimes (`/.dockerenv` / `/run/.containerenv`) and defaults Ollama discovery to `http://host.docker.internal:11434` (`FARADAI_WIRE_GUARD_OLLAMA_URL` overrides).
- To run the bundled FaradAiGuard sidecar container alongside the gateway:

  ```bash
  docker compose -f deploy/docker/docker-compose.yml --profile guard up -d
  ```

## Persistence Verification

Because `/data` is backed by the named volume `faradaiwire_data`, you can destroy and recreate the container without losing configuration, keys, agents, or DuckDB audit telemetry:

```bash
# Upgrade to latest image
docker compose -f deploy/docker/docker-compose.yml pull
docker compose -f deploy/docker/docker-compose.yml up -d

# Or recreate without pulling
docker compose -f deploy/docker/docker-compose.yml down
docker compose -f deploy/docker/docker-compose.yml up -d
```

For production internet/multi-user exposure, place TLS termination (Caddy, Nginx, or cloud load balancer) in front of `:19410` and `:19415`.
