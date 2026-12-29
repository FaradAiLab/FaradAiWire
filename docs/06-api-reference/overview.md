---
title: "API & Protocol Reference Overview"
description: "Contract specifications for Admin REST APIs, JSON-RPC 2.0 Ingress endpoints, error codes, telemetry, and OpenAPI 3.1 definitions."
---

# API & Protocol Reference Overview

FaradAiWire exposes two distinct networking interfaces governed by physical port segregation:

1. **Proxy Ingress API (Port 19410):** Streamed JSON-RPC 2.0 interface (`/sse`, `/message`, `/mcp`, plus `GET/HEAD /health`) for AI agents (Claude Code, Cursor, Windsurf, custom SDKs), authenticated with `Authorization: Bearer faw_live_...`.
2. **Admin REST & WebSocket API (Port 19415):** Administrative control plane (`/admin/*`, `/ws`) for configuration management, Security Profiles, Tool Source revisions and Promotion Gate, HTTP Skill Security Audit, schema inspection, AI Guard lifecycle, live telemetry, and the Web Console UI. Authenticated via `Authorization: Bearer` (`Admin`-role key from `keys/api_keys.json`) or an ephemeral-key-signed `faw_admin_session` `HttpOnly; SameSite=Lax` cookie on non-loopback binds, or on loopback when `security.require_admin_auth_on_loopback: true` is enabled.

## Authentication Schemes

```mermaid
graph TD
    subgraph Agent Port [Port 19410: Ingress]
        A["AI Agent Request"] -->|"Header: Authorization: Bearer <API_KEY>"| V1{"Verify Key"}
        V1 -->|"Valid"| Pipeline["Security Pipeline"]
        V1 -->|"Invalid or Missing"| E401["HTTP 401 Unauthorized"]
    end

    subgraph Admin Port [Port 19415: Admin Console & /ws]
        Admin["Browser / Admin Client"] -->|"Loopback or Bearer / faw_admin_session"| V2{"Loopback / CSRF / Auth"}
        V2 -->|"Allowed"| AdminAPI["Admin REST Handlers"]
        V2 -->|"Denied"| E403["HTTP 403 Forbidden"]
    end
```

## Endpoint Groups

| Reference Page | Port | Scope |
| :--- | :--- | :--- |
| [Admin REST Endpoints](/docs/wire/06-api-reference/admin-endpoints/) | `19415` | Status, API keys, Tool Sources & revisions, Security Profiles, Policy Packs, DLP rules, AI Guard, Skill Audit L1/L2, and audit exports. |
| [MCP Ingress Protocol](/docs/wire/06-api-reference/ingress-protocol/) | `19410` | Streamable HTTP (`/mcp/{profile}`), SSE (`/sse/{profile}`, `/message`), Bearer auth, and `/health`. |
| [JSON-RPC Error Codes](/docs/wire/06-api-reference/error-codes/) | Both | Standard JSON-RPC codes plus FaradAiWire security codes (`-32000` through `-32010`). |
| [Telemetry & Audit Logs](/docs/wire/06-api-reference/telemetry/) | `19415` | Hash-chained JSONL format, DuckDB analytical tables, and integrity verification. |

## Request & CSRF Contract

- Mutating Admin endpoints (`POST`, `PUT`, `PATCH`, `DELETE`) require `Content-Type: application/json`, except `POST /admin/skill-audit/archive`, which accepts raw `application/zip`. `multipart/form-data` is rejected (`415 Unsupported Media Type`).
- Browser requests enforce `Sec-Fetch-Site` and explicit `Origin` checks matching `security.cors_allowed_origins`. Wildcard `"*"` never disables CSRF or WebSocket origin checks.

## OpenAPI 3.1 Specification

The machine-readable OpenAPI 3.1 definition for all FaradAiWire Admin and Ingress endpoints is maintained at [`api/openapi.yaml`](https://github.com/FaradAiLab/FaradAiWire/blob/main/api/openapi.yaml). Import it into Postman, Swagger UI, Insomnia, or SDK generators.
