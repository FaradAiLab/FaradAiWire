---
title: "Web Console Overview"
description: "Navigate the embedded Admin Web Console tabs, Policy Packs, DLP Rules, AI Guard leaderboard, Skill Audit, and live telemetry stream."
---

# Web Console Overview

FaradAiWire embeds its React + Tailwind Web Console directly into the binary on the **Admin Port (`19415`)** at `http://127.0.0.1:19415/admin/dashboard`.

---

## Access, Themes & Authentication

- **Loopback vs. Remote Access:** Bound to `127.0.0.1:19415` by default for local inspection. When bound to a non-loopback address (`--admin-host 0.0.0.0`), or when opt-in `security.require_admin_auth_on_loopback: true` is enabled on loopback, `AuthGateModal` requires an `Admin` key (`faradaiwire token`), exchanging it via `POST /admin/auth/session` for an `HttpOnly; SameSite=Lax` `faw_admin_session` cookie (signed by an ephemeral in-memory key; restarts require signing in again). On native loopback, `AuthGateModal` shows local `faradaiwire token` instructions, and Magic Link redirects preserve URL `#fragment` deep links (e.g. `#audit`). Repeated failed logins trigger HTTP `429 TOO_MANY_ATTEMPTS` with a live `Retry-After` lockout countdown.
- **3-State Theme Toggle:** Switch between **System**, **Light**, and **Dark** themes in the header (persisted in `localStorage` under `faradaiwire_theme`).
- **Hash Deep-Linking:** Share or bookmark direct views via `#overview`, `#protocols` (`#tools`), `#agents`, `#guardrails`, `#policy-packs`, `#dlp-rules` (alias `#policies`), `#guards`, `#skill-audit`, `#audit`, `#audit/sessions`, and `#audit/security`.

---

## Primary Navigation Tabs

1. **Overview (`#overview`):** Real-time analytics (`1h`, `24h`, `7d`), decision breakdown (`ALLOWED`, `MASKED`, `BLOCKED`, `AUDIT`), block rate, latency percentiles (p50/p95/p99), top triggered rules/tools, and host telemetry / readiness indicators.
2. **Tool Sources (`#protocols`):** Manage global upstream MCP definitions (Stdio subprocesses when enabled, Remote SSE, and Streamable HTTP):
   - Browse the **20-preset catalog** (`GET /admin/protocols/presets`, hidden automatically in `allow_stdio=false` Docker mode).
   - Run real-time **SSE / Streamable HTTP probes** with SSRF validation (`POST /admin/protocols/probe`) and review discovered tools.
   - Maintain a Layer-1 tool source whitelist and encrypted-permission credential bindings (`Headers`, `AuthToken`, or sanitized `Env`).
   - Manage **Versioned Tool Source Revisions** (`Check`, `Stage`, **Two-Phase Promotion Gate**, side-by-side `ContractDiff` / Schema Widening alerts, `Authorize Probe` for Tier 2 reviews, `Promote`, `Reject`, `Rollback`, and `Revoke`).
3. **Profiles (`#agents`):** Author and monitor **Security Profiles**, bind MCP **Tool Sources**, launch the **Profile Studio** drawer, compare **Revision Rollback** snapshots, and run **Direct Native Export**. See [Profile Studio](/docs/wire/08-web-console/profile-studio/).
4. **Security Guardrails (`#guardrails`):** Organized into three sub-tabs:
   - **Policy Packs (`#policy-packs`):** Inspect the **10 built-in Policy Packs** (**47 canonical rules**) and test payloads in the **Live DLP Diagnostics Sandbox**. See [Policy Packs & Simulator](/docs/wire/08-web-console/policy-packs/).
   - **DLP Rules (`#dlp-rules`, alias `#policies`):** Dedicated catalog for searching, toggling, creating, and editing custom DLP regex rules with explicit **direction badges** (`request`, `response`, `both`).
   - **AI Guard (`#guards`):** Manage local/sidecar AI Guard models (`laya-mlx`, `qwen3guard`, `granite-guardian`, `liquid-d1`, `pplx-decider-flash`, `mica-v0.5`), view the **FAB Benchmark Leaderboard & Hardware Matrix**, monitor host RAM/CPU compatibility via `/admin/host/resources`, configure discovery (`auto`/`ollama`/`docker`/`custom`), and tune `default_action` / `critical_tools`.
5. **Skill Audit (`#skill-audit`):** Runs L1 static analysis plus optional L2 AI Guard semantic inspection (when an AI Guard model is active) through the Go HTTP Skill Audit API (`/admin/skill-audit*`):
   - Upload inline files or raw unencrypted `.zip` archives (`Upload Envelope`), inspect per-file coverage via `scanned_files[]`, review clustered findings, and filter by `--fail-on` severity.
   - Scan remote Git repository URLs when `git` is installed (in minimal Docker images without `git`, the **URL** tab remains visible-disabled with an info badge).
6. **Audit Logs (`#audit`, `#audit/sessions`, `#audit/security`):**
   - **Invocations:** Live SSE stream (`GET /admin/audit-logs/events`, auto-pauses when the browser tab is hidden) with client- and server-side `session_id` and `client_name` (**Client App**) filtering, client app badges in rows (`client_name`), clickable `session_id` badges in rows and footer, separated `Client App:` and `Client IP:` metadata in the footer, a clearable active-session filter banner, and an expandable **Audit Inspector** offering four tabs: **Payloads**, **Diff** (unmasked vs redacted side-by-side comparison when local retention is active), **JSON**, and **Raw**.
   - **Sessions:** Grouped stateful MCP session table (`GET /admin/audit-sessions`) showing `session_id`, profile, **Client App** (`client_name` + optional `client_version`), first/last seen timestamps, call & verdict counts, and average latency with **Client App** filtering and one-click drill-down into filtered invocations.
   - **Security Events:** Dedicated view of control-plane events (`security_audit_logs`: logins, lockouts, API key CRUD, native exports, HITL resolutions) with `client_name` badges and **Client App** filtering.
   - **Integrity & Exports:** One-click **Verify Integrity** (`GET /admin/audit/verify`) and bounded **CSV / JSONL export** (`GET /admin/audit-logs/export`).

---

## Real-Time HITL Modal, Security Alert Toasts & Settings Drawer

- **WebSocket HITL Prompts (`/ws`):** Whenever a destructive tool call (`filters.hitl`), DLP `hitl` rule, or `guarded_hitl` AI Guard verdict escalates, the console opens an interactive **Human-in-the-Loop** modal supporting both **live** (`call_id`, synced with `guard.hitl_timeout_sec`) and **deferred** (`approval_id`, `5m` TTL badge) requests, recording `web_ws` or `web_rest_deferred` provenance.
- **Metadata-Only Security Alert Toasts:** `BLOCKED`, `CRITICAL`, and rate-limited `guard_offline` events arrive on the same single `/ws` connection (zero browser `window.Notification` prompts, zero extra SSE connections, suppressed while `AuthGateModal` is locked) as clickable toasts linking to `#audit` or `#guards`.
- **Audit `PENDING` Verdict Chip:** Deferred `-32005` challenges appear under the dedicated `PENDING` verdict chip and badge distinct from `BLOCKED`.
- **Settings Modal:** Manage scoped ingress **API Keys** (`role: "Agent"` `faw_live_...`), toggle **Security Filters** (`filters.*`), and tune operational settings (including restart badges for restart-bound keys and reset actions).
