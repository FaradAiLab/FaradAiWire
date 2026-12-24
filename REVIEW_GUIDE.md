# FaradAiWire Codebase Review Guide

This guide outlines the recommended sequence and logical flow for reviewing the **FaradAiWire** codebase (`v0.1.8`). Follow this order to understand the architecture step-by-step.

---

## 1. Entrypoint & Protocol Basics
Start here to understand how the gateway boots up and how messages are formatted.
* **[cmd/faradaiwire/main.go](cmd/faradaiwire/main.go)**
  - The CLI entrypoint and subcommands: `run` (stdio/sse proxy runner), `adopt` (IDE MCP importer), `connect` (MCP stdio-to-HTTP bridge), `export` (Direct Native MCP Exporter), `doctor` (host diagnostics), `guard` (AI Guard model lifecycle), `token` (Admin key inspector/rotator), `skill-audit` (static skill scanner), `audit` (`audit verify` DuckDB/JSONL verifier), and `version`.
* **[pkg/mcp/protocol.go](pkg/mcp/protocol.go)**
  - Defines the core JSON-RPC 2.0 structures and standard security error codes (`-32000` through `-32010`, including `ErrPolicyDenied = -32003` and `ErrSSRFBlocked = -32010`) used to report gateway violations back to the LLM agent.

## 2. Configuration & Filter Pipeline Orchestration
Understand how rules are loaded, overlaid via DuckDB, hot-reloaded dynamically, and executed sequentially.
* **[internal/config/provider.go](internal/config/provider.go) & [yaml.go](internal/config/yaml.go)**
  - Configuration loading, `~/` home-directory expansion, env/CLI precedence, and standalone baseline generation.
* **[internal/settings/registry.go](internal/settings/registry.go) & [filters.go](internal/settings/filters.go)**
  - Live DuckDB `system_settings` overlay (18 operational settings, 4 `guard.discovery.*` keys, and 7 `filters.*` switches) layered atop read-only `config.yaml`.
* **[internal/config/watcher.go](internal/config/watcher.go)**
  - Employs `fsnotify` (with a 500ms debounce) to monitor `config.yaml` and hot-reload atomically without gateway downtime.
* **[pkg/filter/filter.go](pkg/filter/filter.go) & [internal/filter/pipeline.go](internal/filter/pipeline.go)**
  - Defines the `SecurityFilter` interface and canonical execution ordering (`OrderPrefill`, `OrderRateLimit`, `OrderLoopProtection`, `OrderPolicy`, `OrderSchemaValidation`, `OrderDLP`, `OrderGuard`, `OrderInjectionScanner`, `OrderHITL`). The `Pipeline` chains filters sequentially in ascending order for both requests and responses, routed by **[internal/filter/adaptive/router.go](internal/filter/adaptive/router.go)**.

## 3. Security Filters & Supporting Guardrails
Review the individual security filters and boundary guards:
* **[internal/filter/prefill/prefill.go](internal/filter/prefill/prefill.go)** — Prefill / sockpuppeting block.
* **[internal/filter/limit/limit.go](internal/filter/limit/limit.go)** — Both Token-Bucket `RateLimitFilter` and sliding-window `LoopFilter` (backed by [store.go](internal/filter/limit/store.go)).
* **[internal/filter/schema/schema.go](internal/filter/schema/schema.go)** — JSON Schema parameter validation and drift logging (`baseline_pinning` / `dynamic_capture`).
* **[internal/filter/dlp/dlp.go](internal/filter/dlp/dlp.go)** — Data Loss Prevention (`block`, `mask`, `hitl`, `audit`), RFC 3986 URL canonicalization pre-scan, and per-agent Policy Pack compilation.
* **[internal/guard/filter.go](internal/guard/filter.go) & [filter_pipeline.go](internal/guard/filter_pipeline.go)** — Two-tier AI Guard (`L1` regex + `L2` neural HTTP/MLX/Ollama/Docker inference) protecting requests and scanning tool responses for indirect prompt injection.
* **[internal/filter/hitl/hitl.go](internal/filter/hitl/hitl.go)** — Zero-OS Three-Tier Human-in-the-Loop gate honoring live `guard.hitl_timeout_sec` across MCP `2025-06-18` Form-Mode Elicitation, Web Console WebSocket, Deferred Approval grants (`-32005`, DuckDB `hitl_approvals`), and SSRF-checked webhooks.
* **Boundary Guards:** **[internal/transport/](internal/transport/)** (SSRF-safe HTTP dialing & redirect verification), **[internal/pathguard/path_guard.go](internal/pathguard/path_guard.go)** (workspace path sandboxing), and **[internal/processguard/guard.go](internal/processguard/guard.go)** (stdio command sanitization).

## 4. Gateway, Control Plane, Storage & Web Console
* **[internal/gateway/](internal/gateway/)** — Gateway server lifecycle, Phased Ingress Draining, and bootstrap provisioning (`keys/api_keys.json` & default profile seeding).
* **[internal/proxy/sse.go](internal/proxy/sse.go), [stdio.go](internal/proxy/stdio.go) & [internal/session/](internal/session/)** — SSE, Streamable HTTP, and stdio transports; Bearer-only auth; canonical URL routing (`/sse/{profile}`, `/mcp/{profile}`); SSRF/outage JSON-RPC error mapping (`-32010` / `-32603`); and correlation store.
* **[internal/middleware/ratelimit.go](internal/middleware/ratelimit.go) & [security.go](internal/middleware/security.go)** — Per-IP HTTP rate limiting (active by default unless `enabled: false`, exempting `GET`/`HEAD /health`) and CORS header exposition (`Mcp-Session-Id`, `Retry-After`).
* **[internal/admin/server.go](internal/admin/server.go) & [handlers_auth.go](internal/admin/handlers_auth.go)** — Admin REST & `/ws` plane, CSRF/CSWSH Origin enforcement, `faw_admin_session` cookies, and flat brute-force lockout (`Retry-After`, `TOO_MANY_ATTEMPTS`).
* **Domain Persistence & Telemetry:** **[internal/agent/](internal/agent/)** (Security Profiles & archives), **[internal/protocol/](internal/protocol/)** (Tool Sources & 20 presets), **[internal/policy/](internal/policy/)** (10 Policy Packs, 47 rules, RE2 simulator), **[internal/telemetry/duckdb/](internal/telemetry/duckdb/)** & **[internal/logger/auditlog.go](internal/logger/auditlog.go)** (4-field invocations, `security_audit_logs`, v2 integrity hashing, segment-anchored JSONL logs), **[internal/metrics/](internal/metrics/)** (OpenMetrics), **[internal/mcpconfig/](internal/mcpconfig/)** & **[internal/mcpexport/](internal/mcpexport/)** (IDE adoption, array/map `mcp_tools.json` migration, and native export), and **[web/](web/)** (React/Tailwind embedded Web Console).

## 5. Integration Suite & Testing
* **Go Unit & Race Tests (`make test && make lint`):** Runs `go test -race ./...` and `go vet ./...` across all packages.
* **Web Console Suite (`cd web && npx tsc --noEmit && node --test ... && npm run build`):** Type-checks, tests audit utilities, and builds the Vite bundle embedded via `internal/web/`.
* **[verify/mock_server/main.go](verify/mock_server/main.go):** Standalone mock MCP server supporting `stdio` and `sse` transports for end-to-end verification.
