# Changelog

All notable changes to FaradAiWire are documented in this file.

## [Unreleased]

### Added
- **Optional L2 AI Guard Inspection for HTTP Skill Security Audit (ADR-0074):** Added `enable_l1` / `enable_l2` controls on `POST /admin/skill-audit` and `POST /admin/skill-audit/archive`, `capabilities.ai_guard_available` / `ai_guard_model` on `GET /admin/skill-audit/rules`, bounded per-skill L2 scanning (`128 KiB` / `32` chunks, `l2_truncated`), `l2_guard_status` (`disabled`, `completed`, `partial`, `skipped_static_fail`, `unavailable`), `400 INVALID_DETECTION_LAYERS`, and `ObserveSkillAuditL2` metrics. CLI `faradaiwire skill-audit` remains zero-DB L1 static-only.
- **Rule Directionality & Dedicated DLP Rules Tab (ADR-0072):** Added end-to-end rule `direction` (`request` / `response` / `both`), the `sensitive_file_contents` response-side baseline rule (`DefaultBaselinePatterns()` now has 4 rules), and the dedicated `#dlp-rules` (alias `#policies`) sub-tab in the Web Console.
- **Multi-Arch Docker Publishing & Docs Parity:** Added the GHCR multi-arch publishing workflow, `docs/01-getting-started/docker.md`, and code-parity/SEO/copywriting updates across all 46 developer docs (including ADR-0062 discovery order and ADR-0073 alignment).

### Changed
- **Clean Two-Tier Guardrails & Runtime L2 Hardening (ADR-0073):** Retired the runtime AI Guard L1 regex engine (`Standby Pass-Through` when L2 is offline; deterministic DLP remains at Order 50), removed legacy pattern and tool-list fields from `config.yaml` structs (`internal/config/provider.go`), added UTF-8 rune-boundary runtime L2 chunking (`3500` B max, `400` B overlap, Head 4 + Tail 2 cap), isolated tool outputs under `UNTRUSTED_EXTERNAL_DATA:`, neutralized Ollama chat delimiters, and disabled the `< 256` B short-response bypass for external-egress tools.
- **Behavior change — config discovery order for `faradaiwire run`:** when no `--config` is given, the daemon now prefers `~/.faradaiwire/config.yaml` (or `$FARADAI_WIRE_HOME/config.yaml`) over `./config.yaml`, matching every other CLI command and ADR-0062 (prevents an untrusted working-directory `config.yaml` from hijacking the daemon). If you rely on a project-local `./config.yaml` while also having a home config, pass `--config ./config.yaml` explicitly. A directory named `config.yaml` is ignored.
- **`make run` / `make dev`** no longer create or force a repo-local `config.yaml`; set `CONFIG_FILE=./config.yaml` to opt in. `make lint` additionally runs `golangci-lint` when installed.

### Fixed
- **Hot-reload survives atomic saves and Kubernetes ConfigMap updates:** `ConfigWatcher` now watches the config file's parent directory instead of the file inode, so editor safe-writes (write temp + rename) and ConfigMap `..data` symlink swaps keep triggering reloads instead of silently stopping after the first change.
- **MCP client identity store hardening:** a panicking backing-store lookup can no longer wedge a session forever (the in-flight marker is always released), waiters now honor their own request deadline, and cold-miss database reads are capped at 2 concurrent lookups across all sessions — excess lookups fail closed immediately and are not negative-cached.

### Added
- **Versioned Tool Sources, Staged Security Promotion & Stdio Supply-Chain Control (ADR-0068, ADR-0069):**
  - **Contract Shield (`SEC-062`–`SEC-066`):** Strict RFC 8785 JCS canonicalization over full MCP `2024-11-05`–`2025-11-25` tool metadata, `mcpprobe` `nextCursor` pagination (`<= 50` pages), pre-compile external `$ref` SSRF/LFI guard, composite `(tool_source_id, revision_id, tool_name)` DuckDB baselines with real synchronous JSON-RPC `-32007` drift enforcement, Full-Schema leaf/key poisoning walker (`internal/filter/contract`) with Unicode Tag ASCII decoding, BiDi/ANSI/homoglyph/annotation-spoofing/cross-source-shadowing detection, non-mutating per-leaf DLP `EvaluateAll`, delta-cached `<= 3.5 KB` chunked L2 AI Guard (`L2_SKIPPED_GUARD_OFFLINE` explicit status), and lock-free inline `StdioProxy` scan-before-pin baselines with `faradaiwire mcp approve-baseline`.
  - **Immutable Revisions, Cutover & Control Plane (`ARCH-100`–`ARCH-103`, `SEC-067`, `STUDIO-028`):** DuckDB-backed `Tool Source Revision` state machine (`active + <=1 staged + N=2 archived`, `revoked` auto-rollback + permanent digest denylist, crash reconciliation), `Profile Tool Source Binding` decoupling & Cross-Rollback invariant, `Direct Native Export` `VERSION_ISOLATION_NOT_ENFORCED_BY_CLIENT` warning, Contract Diff + Schema Widening + Two-Phase Promotion Gate, graceful `inFlight` drain (`30s`) + mandatory `v2` `initialize` + suppressed upstream `list_changed` + server-side `v2` enforcement, Zero-Egress update discovery, 10 `:19415` `/admin/protocols/{id}/revisions/*` endpoints (`400 STDIO_DISABLED` when `allow_stdio=false`), `faradaiwire mcp` CLI, and Web Console `RevisionTimeline` / `ContractDiffViewer` / `PromotionReviewDrawer`.
  - **Zero-Exec Stdio Supply-Chain Store & Isolation (`ARCH-104`, `SEC-068`, `SEC-069`, `ARCH-105`):** Shared loopback DNS-pinned SSRF egress proxy, zero-exec `mcp-store/` staging (`npm ci --ignore-scripts` + SRI SHA-512, wheel-only `uv pip install --no-build --only-binary :all:` + PEP 427 RECORD check, Go 1.25 `os.Root` local copy & `0500`/`0400` read-only hardening), dedicated Phase A `Package Supply-Chain Audit` (`REQUIRES_INSTALL_SCRIPT`, `PTH_AUTOEXEC_CRITICAL`, `SITECUSTOMIZE_DETECTED`, `BINARY_ARTIFACT_INVENTORY`), tiered Phase B OS probe sandbox (`darwin_sandbox_exec` / `linux_bwrap` / Tier 2 `awaiting_probe_auth`), offline direct launchers with pre-launch SHA-256 verification and loader-var stripping, `strict_stdio_pinning` wrapper guard, and pinned `presets.go` / `adopt` runner detection.
- **Zero-OS Tiered HITL, Deferred Approval Grants & MCP Elicitation (ADR-0067):** Replaced all OS-dependent notification and TTY console code (`internal/notify`, `internal/console`, `guard/notifier_*`, 6 `guard.*alert*` settings, `FARADAI_ALERT_*`) with a zero-OS 3-tier model (`approval_mode: "tiered"`, `"cli"` alias, `"webhook"` preserved):
  1. **Tier 1 — MCP `2025-06-18` Form-Mode Elicitation (`elicitation/create`)** with DLP-masked preview (`<= 200` runes), persisted per-session capability negotiation, non-blocking concurrent `faradaiwire connect` dispatch, and `require_out_of_band_approval` Security Profile Separation of Duties hook.
  2. **Tier 2 — Web Console WebSocket (`/ws`, `HITLModal`)** live approval prompts.
  3. **Tier 3 — Deferred Approval (`ErrHITLApprovalRequired = -32005`, `PENDING` verdict)** backed by DuckDB `hitl_approvals` single-use, payload-bound grants (`5m` TTL, hot cache, safe `approval_url` disclosure via `admin_public_url` or loopback only), reusing existing `:19415` Admin endpoints.
- **Metadata-Only `/ws` Security Alert Toasts:** Broadcasts `SECURITY_ALERT` (`block`, `critical`, rate-limited `guard_offline`) over the single existing `/ws` hub with auth-gate suppression (`!isAuthLocked`) and zero browser `window.Notification` prompts.
- `SECURITY.md` (private vulnerability reporting via GitHub Security Advisories), `.editorconfig`, and `.golangci.yml`.

## [v0.1.8] - 2026-12-01

### Added
- **Stateless Policy Simulator (`POST /admin/policies/simulate`):** Live Go RE2 + RFC 3986 URL-canonicalization diagnostics sandbox in the Web Console (`Live DLP Diagnostics Sandbox`) for zero-side-effect testing of compliance rules and Policy Packs.
- **Direct Native MCP Export (`faradaiwire export` & `POST /admin/agents/{name}/export`):** Export any Security Profile's attached Tool Sources directly to Claude Code, Claude Desktop, Cursor, Windsurf, Cline, Roo Code, Antigravity, or generic JSON using `[KEY_NAME]` placeholders and explicit lossy-export diagnostics.
- **Dynamic Settings & Timeout Invariants:** Live `guard.hitl_timeout_sec` propagation across HITL, DLP (`hitl` on request and response paths), AI Guard, and webhook waits, plus strict `guard.cold_timeout_ms >= guard.timeout_ms` validation.
- **Documentation & OpenAPI 3.1 Parity:** Added Web Console guides (`docs/08-web-console/`), missing CLI pages (`adopt`, `connect`, `token`, `version`), complete 24-key Runtime Settings documentation, and updated `api/openapi.yaml` (`0.1.8`) with `BearerAuth` + `faw_admin_session` cookie schemes.

### Changed & Fixed
- **Canonical Path Routing & Bearer-Only Ingress:** Enforced URL path-based Security Profile routing (`/sse/{profile}`, `/mcp/{profile}`), removed `?profile=`/`?agent=` query routing, and removed legacy ingress `X-API-Key` support in favor of `Authorization: Bearer`.
- **Fail-Closed SSRF & Forwarder Error Mapping:** Added `-32010` (`ErrSSRFBlocked`), normalized `file://`/private-IP/unspecified (`0.0.0.0`) rejections, mapped upstream outages cleanly to `-32603` (`"Upstream MCP server unreachable"`), capped non-JSON 5xx bodies, scrubbed query credentials from error logs, and kept `transport.DefaultSafeOptions()` fail-closed (`block_private_ips: true`).
- **Rate Limiting & Brute-Force Lockout (`F3` / `F8`):** `security.rate_limiting.enabled` now defaults to `true` whenever omitted (`nil -> true`, exempting `GET`/`HEAD /health`); Admin `429 TOO_MANY_ATTEMPTS` lockouts emit `Retry-After` (`>= 1`s, exposed via CORS) and drive an accessible `AuthGateModal` countdown timer.
- **Security Headers & WebSocket Origin Hardening:** Hardened CSP/frame headers on Web Console responses and strict Origin validation on `/ws` upgrades.
- **CLI & Migration Reliability:** `faradaiwire audit verify` and admin telemetry fallback resolve `~/.faradaiwire/logs/faradai_audit.jsonl` cleanly without missing-dir errors; `mcp_tools.json` array migration preserves tool metadata; `faradaiwire doctor` never creates `wire.duckdb` as a side effect and `adopt` honors custom `--agents-dir` DB placement.

## [v0.1.7] - 2026-11-24

### Added
- **Audit Log Viewer & Overview Analytics:** Web Console Overview analytics, Audit Security Events sub-tabs, CSV/JSONL export, Verify Integrity UI, and SSE auto-pause; backend `GET /admin/analytics/summary`, `/admin/audit-logs/export`, `/admin/security-audit-logs`.
- **Containers:** Dockerfile, bootstrap-token authentication, and container port hints for token recovery (`deploy/docker/README.md`).
- **Observability:** zero-dependency `GET /admin/metrics` (OpenMetrics) and `GET /admin/readyz`; configurable `logging.level` / `FARADAI_WIRE_LOG_LEVEL`; query-scrubbed access logs and stdio stderr sink.
- **Audit Integrity:** async bounded JSONL logger with 10 MB rotation, retention, and segment anchors; length-prefixed v2 hashing with optional HMAC (`FARADAI_WIRE_AUDIT_HMAC_KEY`); `faradaiwire audit verify` and `GET /admin/audit/verify`.
- **Attribution & Provenance:** verified admin actor attribution, `security_audit_logs`, 4-channel HITL provenance, ingress auth audit, and 429 aggregation.
- **Runtime maintenance settings** (`maintenance.*`) for JSONL rotation, retention, and export limits.

### Changed
- **Breaking (CLI):** the static scanner command was renamed from `faradaiwire audit` to `faradaiwire skill-audit`; `audit` now hosts `audit verify`.
- **Admin Auth Consolidation:** Legacy server-side admin token env vars (`FARADAI_WIRE_ADMIN_TOKEN`, `ADMIN_API_KEY`) are deprecated for server auth; Admin auth uses the `keys/api_keys.json` keystore only (`faradaiwire token [--rotate]`). `ADMIN_API_KEY` remains a client-side CLI override.

## [v0.1.6] - 2026-11-21

### Added
- **Desktop Alerts:** Native notifications (tiered, clickable on macOS) for guard offline, HITL pending, blocks, and optional audit matches, with per-category cooldowns (`guard.*` runtime settings).
- **Deep Links:** Web Console `#guards` and `#policy-packs` sub-tab deep-linking.
- **Compact Protocol IDs:** Compact protocol ID support with automated legacy ID migration.
- **Agent CRUD** endpoints and audit log management in the OpenAPI spec.

### Changed
- Renamed SLM references and endpoints to **AI Guard**; default ports changed to `19410` (ingress) and `19415` (admin).
- Asynchronous pre-flight capability probing for HTTP providers; Windows compatibility and cross-platform process-guard fixes.

## [v0.1.5] - 2026-11-16

### Added
- Streaming SSE support for MCP protocol probing with real-time stderr logs.

### Changed
- Release pipeline migrated from Homebrew formula to cask; improved daemon spawning; increased stdio probe timeout.

---

## [v0.1.4] - 2026-11-15

### Added
- Initial MCP protocol probing infrastructure with streaming SSE support and real-time subprocess stderr diagnostic capture.

---

## [v0.1.3] - 2026-11-14

### Security
- **Admin Control Plane Hardening:** Enforced explicit `Origin`, `Sec-Fetch-Site`, and JSON `Content-Type` validation across `/admin`, `/api`, and `/ws` routes even when `security.cors_allowed_origins` includes `"*"`.
- **Fail-Closed Admin Bind & Bearer Auth:** Added `--admin-host` / `admin_host` / `FARADAI_WIRE_ADMIN_HOST` (default `127.0.0.1`); binding to a non-loopback address fails closed unless `ADMIN_API_KEY` or `FARADAI_WIRE_ADMIN_TOKEN` is configured.
- **Credential Redaction:** Redacted embedded URL credentials in `/admin/guards/probe` (`configured_url`) and `/admin/guards/configure` (`classifier_url`).
- **CLI HTTP Hardening:** Blocked automatic HTTP redirects on `guard` and `adopt` CLI HTTP clients and restricted Admin Bearer token transmission (including `/progress` polling) to loopback or HTTPS endpoints.

### Fixed
- **Race-Safe AI Guard Reload:** Replaced in-place config mutation in `/admin/guards/configure` with cloned-config atomic reload so concurrent readers and live gateway caches stay consistent.
- **StdioProxy Lifecycle Race:** Fixed a race between `StdioProxy.Dial()` and `Stop()` so newly opened upstream sessions are torn down cleanly if shutdown starts mid-dial.
- **Release Pipeline & Formula:** Cleaned placeholder `linux_arm64` checksum state in `deploy/homebrew/faradaiwire.rb`, hardened version parsing in `.github/workflows/release.yml`, and wired `-ldflags` `config.Version` injection.

### Changed
- Abstracted daemon process detachment into OS-specific build tags, updated admin settings/MCP probing, and added installer checksum/TLS hardening (`install.sh`, `install.ps1`).

---

## [v0.1.2] - 2026-11-10

### Added
- Dynamic runtime settings overlay and persistent configuration backed by DuckDB (`fc980ee`).
- Expanded support for additional AI clients alongside bridge security and reliability improvements (`b8aa2d8`).

---

## [v0.1.1] - 2026-11-09

### Added
- MCP client adoption wizard (`adopt`) and client configuration adapters (`e5966d8`).
