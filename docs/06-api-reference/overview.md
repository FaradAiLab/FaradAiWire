---
title: "API & Protocol Reference Overview"
description: "Contract specifications for Admin REST APIs, JSON-RPC 2.0 Ingress endpoints, and OpenAPI 3.1 definitions."
---

# API & Protocol Reference Overview 📋

FaradAiWire exposes two distinct networking interfaces governed by physical port segregation:

1. **Proxy Ingress API (Port 19410):** Streamed JSON-RPC 2.0 interface (`/sse`, `/message`, `/mcp`, plus `GET/HEAD /health`) for AI agents (Claude Code, Cursor, Windsurf, custom SDKs), authenticated with `Authorization: Bearer faw_live_...`.
2. **Admin REST & WebSocket API (Port 19415):** Administrative control plane (`/admin/*`, `/ws`) for configuration management, Security Profiles, Tool Source revisions & Promotion Gate, HTTP Skill Security Audit, schema inspection, AI Guard lifecycle, live telemetry, and Web Console UI. Authenticated via `Authorization: Bearer` (`Admin`-role key from `keys/api_keys.json`) or ephemeral-key-signed `faw_admin_session` `HttpOnly; SameSite=Lax` cookie on non-loopback binds—or on loopback when opt-in `security.require_admin_auth_on_loopback: true` is enabled.

---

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

---

## OpenAPI 3.1 Specification

The complete, machine-readable OpenAPI 3.1 definition for all FaradAiWire Admin and Ingress endpoints is maintained in the repository:
👉 **[`api/openapi.yaml`](https://github.com/FaradAiLab/FaradAiWire/blob/main/api/openapi.yaml)**

You can import this contract into Postman, Swagger UI, Insomnia, or code generation tools.

