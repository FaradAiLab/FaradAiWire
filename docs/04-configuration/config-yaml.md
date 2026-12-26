---
title: "config.yaml Reference"
description: "Full schema reference and field descriptions for FaradAiWire's YAML configuration."
---

# config.yaml Reference ⚙️

FaradAiWire uses YAML for its primary configuration file (`config.yaml`). The file is automatically generated with sensible defaults on first run if missing.

> [!NOTE]
> - **Read-only at runtime:** FaradAiWire treats `config.yaml` as a read-only baseline after startup. Changes made via the Web Console or Admin API (such as filter toggles under `filters.*`, AI Guard discovery under `guard.discovery.*`, and runtime tuning) persist in the local DuckDB `system_settings` overlay rather than rewriting `config.yaml`.
> - **Home-directory (`~/`) expansion:** All path fields (`agents_dir`, `protocols_dir`, `filters.schema_validation.schemas_dir`, `audit_log.path`, `telemetry.db_path`, `security.api_keys_path`, `admin_tls.cert_file`, `admin_tls.key_file`) and `FARADAI_WIRE_HOME` expand leading `~/` automatically.

```yaml
# ==============================================================================
# FaradAiWire Zero-Trust Gateway Configuration
# ==============================================================================

# Network Port Bindings
# listen_host: "127.0.0.1"         # Ingress listener host (default 127.0.0.1; keep commented to allow FARADAI_WIRE_HOST override)
listen_port: 19410                 # Ingress Proxy port (Fail-Closed Bearer Auth)
# admin_host: "127.0.0.1"          # Admin Console host (default 127.0.0.1; non-loopback requires an active Admin key in keys/api_keys.json)
admin_port: 19415                  # Admin Console & REST API port (Loopback by default)
# admin_public_url: ""             # Optional externally reachable http/https URL for Deferred HITL -32005 approval_url hints (no userinfo/query/fragment)
agents_dir: "~/.faradaiwire/agents"       # Directory containing per-agent Security Profiles
protocols_dir: "~/.faradaiwire/protocols" # Directory containing upstream Tool Source definitions
mode: "sse"                        # Default proxy transport mode
allow_stdio: true                  # Overridden to false when FARADAI_WIRE_ALLOW_STDIO=false

# Security & Access Guardrails
security:
  # Explicit browser origins allowed for CORS, Admin CSRF checks, and WebSocket upgrades.
  # Note: "*" does NOT bypass CSRF / Sec-Fetch-Site or WebSocket CSWSH origin validation.
  cors_allowed_origins:
    - "http://localhost:19418"
    - "http://localhost:19410"
    - "http://127.0.0.1:19410"
    - "http://localhost:19415"
    - "http://127.0.0.1:19415"
  # api_keys_path: "~/.faradaiwire/keys/api_keys.json"
  ssrf_protection:
    enabled: true                  # Block requests to cloud metadata and untrusted private targets
    block_private_ips: false       # Auto-generated standalone config defaults to false; Go DefaultSafeOptions() defaults to true
    allowed_domains: []            # Explicit whitelist of permitted upstream remote domains
  rate_limiting:
    enabled: true                  # Active whenever omitted unless explicitly set to false
    rate: 50.0                     # Requests/sec per client IP (/health and /admin/assets/* exempt)
    burst: 100                     # Token capacity per client IP
    login_max_attempts: 5          # Failed admin auth attempts before lockout
    login_lockout_sec: 900         # Flat lockout duration in seconds
  strict_stdio_pinning: false      # Reject unpinned runners (npx/uvx/bunx), shell wrappers (sh -c, env, node -e), and unpinned container runs
  require_admin_auth_on_loopback: false # Opt-in: enforce Admin key auth even on 127.0.0.1:19415 (override: FARADAI_WIRE_REQUIRE_ADMIN_AUTH_LOOPBACK)

# Security Filter Pipelines
filters:
  # Risk-tiered adaptive fast-path routing
  adaptive:
    enabled: false                 # When true, fast_path_tools skip deep-only filters such as HITL
    default_path: "deep"           # "deep" (default) or "fast"
    fast_path_tools: []            # e.g. ["read_*", "get_*"]
    deep_path_tools: []            # Always overrides fast_path_tools on overlap

  # Assistant prefill hijack prevention
  prefill_block:
    enabled: true

  # Runtime JSON Schema validation for tool parameters & drift detection
  schema_validation:
    enabled: true
    schemas_dir: "~/.faradaiwire/schemas" # Directory for pinned baseline schemas
    dynamic_capture: true          # Intercept tools/list responses to cache schemas
    baseline_pinning: true         # Pin RFC 8785 JCS contract/toolset baselines; reject drift on pinned tools with -32007

  # Sensitive data loss prevention (PII, credentials, and files)
  dlp:
    enabled: true
    exclude_tools: []              # Tool names exempt from DLP inspection
    debug_retain_unmasked_diff: false # Store bounded pre-mask diff previews when telemetry retains local payloads
    patterns:
      - name: "private_keys"
        regex: '-----BEGIN (RSA|EC|OPENSSH|DSA|PGP) PRIVATE KEY-----'
        action: "block"            # "block", "mask", "hitl", or "audit"
      - name: "sensitive_files"
        regex: '(?i)(\.env|\.aws/credentials|id_rsa|id_ed25519|/etc/shadow|/etc/passwd)'
        action: "block"
      - name: "aws_credentials"
        regex: '(?i)["'']?(aws_secret_access_key|aws_access_key_id)["'']?\s*[:=]?\s*["'']?[A-Za-z0-9/+=]{16,}["'']?'
        action: "mask"
      - name: "credit_card"
        regex: '\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b'
        action: "mask"
      - name: "email"
        regex: '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-zA-Z]{2,}\b'
        action: "mask"

  # AI Guard Engine (Laya MLX, Qwen3Guard, Granite Guardian, Liquid D1, PPLX Decider, Mica)
  guard:
    enabled: true
    discovery:
      mode: "auto"                 # "auto", "ollama", "docker", or "custom"
      ollama_url: "http://127.0.0.1:11434" # Auto-defaults to http://host.docker.internal:11434 inside containers (/.dockerenv or /run/.containerenv)
      docker_url: "http://127.0.0.1:8088"
      custom_url: ""               # Custom OpenAI-compatible URL
    max_payload_length: 128        # Fast-path promotion threshold (chars)
    min_word_count: 5              # Fast-path promotion threshold (words)
    fast_path_tools: []            # Optional custom override for built-in fast-path globs
    critical_blocks: []            # Optional custom override for built-in critical-block globs
    l1_patterns: []                # Optional custom override for built-in L1 rules

  # Human-in-the-Loop Interceptor for destructive tool calls
  hitl:
    enabled: true
    destructive_tools:
      - "write_to_db"
      - "delete_records"
      - "execute_sql"
      - "send_email"
    approval_mode: "tiered"        # "tiered" (default; "cli" accepted as alias) or "webhook"
    webhook_url: ""                # Webhook URL for synchronous remote approval
    timeout_seconds: 60            # Baseline wait seconds (overridden live by guard.hitl_timeout_sec)

  # Infinite loop prevention
  loop_protection:
    enabled: true
    max_repeat: 5                  # Standalone generated config default: 5 (code fallback: 3)
    window_seconds: 15             # Standalone generated config default: 15s (code fallback: 10s)
    exclude_tools: []
    overrides: []
    ttl_seconds: 300               # Idle entry lifetime
    cleanup_interval_seconds: 60   # Eviction sweep interval
    max_keys: 10000                # LRU cap across tracked call histories

  # Token-Bucket Rate Limiter
  rate_limiting:
    enabled: true
    max_burst: 50                  # Standalone generated config default: 50 (code fallback: 5)
    refill_rate: 10.0              # Standalone generated config default: 10.0 tokens/sec (code fallback: 1.0)
    ttl_seconds: 300
    cleanup_interval_seconds: 60
    max_keys: 10000

# Audit Telemetry Log File
audit_log:
  enabled: true
  path: "~/.faradaiwire/logs/faradai_audit.jsonl"
  max_size_mb: 10                  # Baseline segment size (1-100 MB, live override via maintenance.audit_jsonl_max_size_mb)
  max_files: 10                    # Baseline rotated files (1-100, live override via maintenance.audit_jsonl_max_files)

# Local DuckDB Telemetry & Analytics
telemetry:
  enabled: true
  # db_path: "~/.faradaiwire/wire.duckdb"
  retention_days: 30               # Default: 30 days (live override via maintenance.audit_retention_days)
  max_size_bytes: 1073741824       # Default: 1 GB
  max_payload_bytes: 524288        # Default: 512 KB
  buffer_size: 4096                # Async channel capacity
  batch_flush_ms: 100              # Batch flush interval in ms

# Structured Runtime Logging
logging:
  level: "info"                    # debug | info | warn | error (override: FARADAI_WIRE_LOG_LEVEL)

# Runtime Configuration Hot-Reload
hot_reload: true                   # Enable zero-downtime config reloading via fsnotify

# Admin Console TLS (Optional)
admin_tls:
  enabled: false
  cert_file: "/path/to/cert.pem"
  key_file: "/path/to/key.pem"
```

