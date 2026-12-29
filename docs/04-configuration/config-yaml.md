---
title: "config.yaml Reference"
description: "Complete config.yaml schema, field defaults, discovery order, and DuckDB overlay rules for FaradAiWire gateway deployments."
---

# config.yaml Reference

FaradAiWire loads its baseline configuration from `config.yaml`. If no file exists on first startup, FaradAiWire generates a standalone config with default settings.

## Discovery & Runtime Overlay Rules

FaradAiWire resolves configuration files in this order (per ADR-0062):

1. Explicit `--config <path>` CLI flag (fail-closed: missing files or invalid YAML exit `1` without falling back)
2. `$FARADAI_WIRE_HOME/config.yaml` (defaults to `~/.faradaiwire/config.yaml`, or `/data/config.yaml` in Docker)
3. `./config.yaml` in the current working directory (fallback only when the home config is absent; `faradaiwire connect` never reads CWD `./config.yaml`)

> [!NOTE]
> - **Read-only baseline at runtime:** After startup, `config.yaml` is treated as read-only. Changes made through the Web Console or Admin API (`filters.*`, `guard.discovery.*`, and live operational settings) are persisted in the embedded DuckDB `system_settings` overlay instead of rewriting `config.yaml`.
> - **Home-directory (`~/`) expansion:** Path fields (`agents_dir`, `protocols_dir`, `filters.schema_validation.schemas_dir`, `audit_log.path`, `telemetry.db_path`, `security.api_keys_path`, `admin_tls.cert_file`, `admin_tls.key_file`) and `FARADAI_WIRE_HOME` expand leading `~/` automatically.
> - **Rule and list ownership:** DLP rules are managed via DuckDB Policy Packs and per-profile `agents/<profile>/current/dlp.json` (with code-owned baseline fallback). HITL destructive defaults are code-owned in `hitl.DefaultDestructiveTools()`. AI Guard fast-path and critical-block patterns use code-owned defaults (`DefaultFastPathPatterns()`, `DefaultCriticalBlocks()`) with per-tool governance modes on Security Profiles.

## Baseline YAML Template

```yaml
# ==============================================================================
# FaradAiWire Zero-Trust Gateway Configuration
# ==============================================================================

# Network Port Bindings
# listen_host: "127.0.0.1"         # Ingress listener host (leave commented to allow FARADAI_WIRE_HOST override)
listen_port: 19410                 # Ingress Proxy port (Fail-Closed Bearer Auth)
# admin_host: "127.0.0.1"          # Admin Console host (non-loopback requires an active Admin key)
admin_port: 19415                  # Admin Console & REST API port (Loopback by default)
# admin_public_url: ""             # Optional http/https URL for Deferred HITL -32005 approval_url hints
# agents_dir: "~/.faradaiwire/agents"
# protocols_dir: "~/.faradaiwire/protocols"
mode: "sse"                        # Default proxy transport mode
allow_stdio: true                  # Overridden to false when FARADAI_WIRE_ALLOW_STDIO=false

# Security & Access Guardrails
security:
  cors_allowed_origins:
    - "http://localhost:19418"
    - "http://localhost:19410"
    - "http://localhost:19415"
  # api_keys_path: "~/.faradaiwire/keys/api_keys.json"
  ssrf_protection:
    enabled: true
    block_private_ips: false       # Allow local/Docker bridge MCPs; cloud metadata stays blocked
    allowed_domains: []
  rate_limiting:
    enabled: true
    rate: 50.0                     # Requests/sec per client IP (/health and /admin/assets/* exempt)
    burst: 100                     # Token capacity per client IP
    login_max_attempts: 5
    login_lockout_sec: 900
  strict_stdio_pinning: false      # Reject unpinned npx/uvx/bunx, shell wrappers, and unpinned container runs
  require_admin_auth_on_loopback: false

# Versioned Tool Source Revision Defaults (Zero-Egress)
# update_check:
#   enabled: false                 # Opt-in polling only; zero outbound traffic by default
#   poll_interval_minutes: 60
# retention:
#   archived_revisions: 2          # Keep 1 active + <=1 staged + N archived revisions
# cutover:
#   drain_timeout_sec: 30          # Drain in-flight calls before closing displaced upstream
# strict_promotion: false          # If true, L2_SKIPPED_GUARD_OFFLINE fails closed even with ack

# Security Filter Pipelines
filters:
  adaptive:
    enabled: false                 # Route read-only fast-path tools around deep-only filters
    default_path: "deep"           # "deep" (default) or "fast"

  prefill_block:
    enabled: true

  schema_validation:
    enabled: true
    # schemas_dir: "~/.faradaiwire/schemas"
    dynamic_capture: true
    baseline_pinning: true

  # DLP rules live in DuckDB Policy Packs and per-profile dlp.json
  dlp:
    enabled: true
    debug_retain_unmasked_diff: false

  # AI Guard inference discovery and fast-path promotion thresholds
  guard:
    enabled: true
    discovery:
      mode: "auto"                 # "auto", "ollama", "docker", or "custom"
      ollama_url: "http://127.0.0.1:11434"
      docker_url: "http://127.0.0.1:8088"
      custom_url: ""
    max_payload_length: 128        # Fast-path promotion threshold (chars)
    min_word_count: 5              # Fast-path promotion threshold (words)

  # Destructive defaults are code-owned in hitl.DefaultDestructiveTools()
  hitl:
    enabled: true
    approval_mode: "tiered"        # "tiered" (default; "cli" alias) or "webhook"
    webhook_url: ""
    timeout_seconds: 60

  loop_protection:
    enabled: true
    max_repeat: 3                  # Code fallback: 3 (generated starter config may set 5)
    window_seconds: 10             # Code fallback: 10 (generated starter config may set 15)
    ttl_seconds: 300
    cleanup_interval_seconds: 60
    max_keys: 10000

  rate_limiting:
    enabled: true
    max_burst: 5                   # Code fallback: 5 (generated starter config may set 50)
    refill_rate: 1.0               # Code fallback: 1.0 (generated starter config may set 10.0)
    ttl_seconds: 300
    cleanup_interval_seconds: 60
    max_keys: 10000

# Audit Telemetry Log File
audit_log:
  enabled: true
  # path: "~/.faradaiwire/logs/faradai_audit.jsonl"
  max_size_mb: 10
  max_files: 10

# Local DuckDB Telemetry & Analytics
telemetry:
  enabled: true
  # db_path: "~/.faradaiwire/wire.duckdb"
  retention_days: 30
  max_size_bytes: 1073741824
  max_payload_bytes: 524288
  buffer_size: 4096
  batch_flush_ms: 100

logging:
  level: "info"                    # debug | info | warn | error

hot_reload: true

admin_tls:
  enabled: false
  cert_file: "/path/to/cert.pem"
  key_file: "/path/to/key.pem"
```

## Field Reference

### Network & Admin Plane

| Field | Default | Notes |
| :--- | :--- | :--- |
| `listen_host` / `listen_port` | `127.0.0.1` / `19410` | Ingress listener for MCP traffic. Leave `listen_host` commented when relying on `FARADAI_WIRE_HOST`. |
| `admin_host` / `admin_port` | `127.0.0.1` / `19415` | Admin Console and REST API listener. Non-loopback binds require an active Admin key. |
| `admin_public_url` | empty | Optional `http`/`https` base URL (no userinfo, query, or fragment) emitted in Deferred HITL `-32005` `approval_url` hints. |
| `agents_dir` / `protocols_dir` | `$FARADAI_WIRE_HOME/{agents,protocols}` | Storage paths for Security Profiles and upstream Tool Source definitions. |
| `allow_stdio` | `true` | Enables local `stdio` MCP subprocesses. Set to `false` in containerized deployments. |
| `admin_tls.{enabled,cert_file,key_file}` | `false` | Optional TLS termination on the Admin Console listener. |

### Security Guardrails

| Field | Default | Notes |
| :--- | :--- | :--- |
| `security.cors_allowed_origins` | localhost ports | Explicit browser origins permitted for CORS, CSRF, and WebSocket upgrades. `"*"` never disables origin checks. |
| `security.api_keys_path` | `$FARADAI_WIRE_HOME/keys/api_keys.json` | Hashed API key store for `Admin` and `Agent` keys. |
| `security.ssrf_protection.enabled` | `true` | Validates outbound URL schemes and resolved IPs before dialing. |
| `security.ssrf_protection.block_private_ips` | `false` (starter) / `true` (library default) | Controls private/loopback IP blocking; cloud metadata (`169.254.169.254`) remains blocked. |
| `security.ssrf_protection.allowed_domains` | `[]` | Optional explicit allowlist of permitted remote upstream domains. |
| `security.rate_limiting.*` | `enabled: true`, `rate: 50.0`, `burst: 100` | Per-IP HTTP ingress rate limiter and Admin login lockout (`5` attempts / `900s`). |
| `security.strict_stdio_pinning` | `false` | Rejects unpinned `npx`/`uvx`/`bunx`, shell wrappers, and unpinned container runs. |
| `security.require_admin_auth_on_loopback` | `false` | Opt-in Admin key enforcement even on loopback (`127.0.0.1`, `localhost`, `::1`). |

### Revision & Promotion Defaults

| Field | Default | Notes |
| :--- | :--- | :--- |
| `update_check.enabled` | `false` | Zero-egress default. When `true`, stages and scans updates on `poll_interval_minutes` without auto-promoting. |
| `retention.archived_revisions` | `2` | Maximum archived Tool Source revisions kept on disk alongside active and staged revisions. |
| `cutover.drain_timeout_sec` | `30` | Grace period waiting for in-flight tool calls before closing a displaced upstream session. |
| `strict_promotion` | `false` | When `true`, `L2_SKIPPED_GUARD_OFFLINE` blocks promotion even if partial-scan acknowledgement is sent. |

### Security Filters

| Field | Notes |
| :--- | :--- |
| `filters.adaptive.{enabled,default_path}` | Optional fast-path routing (`"deep"` default or `"fast"`). |
| `filters.prefill_block.enabled` | Blocks assistant prefill injection on ingress (`Order 5`). |
| `filters.schema_validation.{enabled,schemas_dir,dynamic_capture,baseline_pinning}` | JSON Schema validation and RFC 8785 JCS baseline drift pinning (`Order 30`). |
| `filters.dlp.{enabled,debug_retain_unmasked_diff}` | Rule definitions live in DuckDB Policy Packs and per-profile `dlp.json` (`Order 50`). |
| `filters.guard.{enabled,discovery,max_payload_length,min_word_count}` | L2 AI Guard model discovery and promotion thresholds (`Order 55`). |
| `filters.hitl.{enabled,approval_mode,webhook_url,timeout_seconds}` | Approval mode (`"tiered"` or `"webhook"`). Destructive tool defaults live in `hitl.DefaultDestructiveTools()` (`Order 70`). |
| `filters.loop_protection.*` | Duplicate-call sliding window bounds (`Order 15`). Per-agent exclusions live on Security Profiles. |
| `filters.rate_limiting.*` | Token-bucket tool call limits (`Order 10`). |

### Telemetry, Audit & Logging

| Field | Default | Notes |
| :--- | :--- | :--- |
| `audit_log.{enabled,path,max_size_mb,max_files}` | `true`, `10 MB`, `10` files | Hash-chained JSONL audit trail with rotation. |
| `telemetry.{enabled,db_path,retention_days,max_size_bytes,max_payload_bytes,buffer_size,batch_flush_ms}` | `true`, `30d`, `1 GB`, `512 KB`, `4096`, `100ms` | Embedded DuckDB analytics engine and async write buffer. |
| `logging.level` | `"info"` | Structured runtime log level (`debug`, `info`, `warn`, `error`). |
| `hot_reload` | `true` | Watches `config.yaml` via `fsnotify` for zero-downtime pipeline swaps. |

See also [Environment Variables](/docs/wire/04-configuration/environment-variables/) and [Runtime Operational Settings](/docs/wire/04-configuration/runtime-settings/).
