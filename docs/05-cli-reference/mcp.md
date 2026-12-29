---
title: "faradaiwire mcp"
description: "Manage versioned Tool Source revisions, Two-Phase Promotion Gate reviews, rollbacks, and inline stdio-proxy schema baselines from the CLI."
---

# `faradaiwire mcp`

The `mcp` command operates in two modes:

1. **Tool Source Revision Lifecycle:** Manages immutable `v1`/`v2` Tool Source revisions through the running `:19415` Admin API so single-process `wire.duckdb` locks are never contended and live session cutover plus control-plane security audit events fire atomically.
2. **Inline `StdioProxy` Schema Baselines (`approve-baseline`):** Lists, approves, or resets lock-free `0600` JSON baselines under `$FARADAI_WIRE_HOME/schemas/stdio-proxy/` for standalone `config.yaml` `stdio.command` proxies.

---

## Syntax

```bash
faradaiwire mcp <subcommand> [arguments] [flags]
```

---

## Subcommands

| Subcommand | Mode | Description |
| :--- | :--- | :--- |
| **`versions <id>`** | Admin API | List all revisions for a Tool Source (`GET /admin/protocols/{id}/revisions`). |
| **`check <id>`** | Admin API | Run an on-demand Zero-Egress update check (`POST /revisions/check`). |
| **`stage <id> [--version <v>]`** | Admin API | Stage a new immutable revision without activating it (`POST /revisions/stage`). |
| **`authorize-probe <id> <rev>`** | Admin API | Approve a Tier 2 manual probe for an `awaiting_probe_auth` revision. |
| **`diff <id> <rev>`** | Admin API | Inspect side-by-side `ContractDiff` and Schema Widening alerts. |
| **`report <id> <rev>`** | Admin API | Inspect unified Phase A (supply-chain) + Phase B (contract/DLP/AI Guard) scan reports. |
| **`promote <id> <rev>`** | Admin API | Promote a scanned revision to `active` with graceful in-flight call draining and cutover. |
| **`reject <id> <rev>`** | Admin API | Reject and purge a staged revision from disk (preserving DuckDB audit records). |
| **`rollback <id> [<rev>]`** | Admin API | Roll back immediately to an archived revision (defaults to `latest` when `<rev>` is omitted). |
| **`revoke <id> <rev>`** | Admin API | Revoke a compromised revision (auto-rollback or suspend fail-closed, purge artifact, add digest to denylist). |
| **`pin <id> <version>`** | Admin API | Stage and pin a specific package version for review (alias of `stage --version <version>`). |
| **`approve-baseline <target-id> \| --list`** | Local file store | List, approve, or reset inline `StdioProxy` schema baselines and quarantined tools. |

---

## Flags

### Revision Subcommands (`versions` … `pin`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| **`--admin-url <url>`** | `FARADAIWIRE_ADMIN_URL` or `http://127.0.0.1:19415` | Target Admin Console base URL. Non-loopback hosts **require `https://`**. |
| **`--token <token>`** | Auto-discovered | Explicit Admin Bearer token (`faw_live_...`). |
| **`--version <ver>`** | *(latest / resolved)* | Target package version for `stage` or `pin`. |
| **`--reason <text>`** | `""` | Optional operator audit reason recorded on `stage`, `promote`, `reject`, `rollback`, or `revoke`. |
| **`--acknowledge-partial-scan`** | `false` | Acknowledge `L2_SKIPPED_GUARD_OFFLINE` during `promote` (rejected if `strict_promotion: true`). |

### Inline Baseline Subcommand (`approve-baseline`)

| Flag | Default | Description |
| :--- | :--- | :--- |
| **`--list`** | `false` | List all persisted inline `stdio-proxy` baselines, pin state, and quarantined tool counts. |
| **`--reset`** | `false` | Delete the persisted baseline for `<target-id>`. |
| **`--schemas-dir <path>`** | `$FARADAI_WIRE_HOME/schemas/stdio-proxy` | Override the inline baseline directory. |
| **`--config <path>`** | Auto-discovered | Load `schemas_dir` from a specific `config.yaml`. |
| **`--json`** | `false` | Emit machine-readable JSON output. |

---

## Authentication & Transport Security

- **Token resolution precedence:** `--token` → `ADMIN_API_KEY` → `FARADAIWIRE_ADMIN_TOKEN` → local active `Admin` key from `keys/api_keys.json` (**strictly when the target host is loopback**).
- **HTTPS enforcement:** Plaintext `http://` to any non-loopback `--admin-url` host is refused before connecting, and HTTP redirects are never followed.
- **Containerized mode (`allow_stdio=false`):** Remote HTTP/SSE contract revisions (Layer A) work normally; Layer B stdio staging and discovery endpoints fail closed with HTTP `400 STDIO_DISABLED`.

---

## Common Workflows

### 1. Safe Upgrade & Promotion Flow

```bash
# Check for updates and stage a pinned version (active v1 keeps serving traffic)
faradaiwire mcp check github
faradaiwire mcp pin github 2.1.0 --reason "monthly security update"

# Inspect unified scan report and side-by-side ContractDiff
faradaiwire mcp report github v2
faradaiwire mcp diff github v2

# If Tier 1 sandboxing was unavailable or Phase A flagged HIGH/CRITICAL:
faradaiwire mcp authorize-probe github v2

# Promote to active (zero-downtime drain & cutover)
faradaiwire mcp promote github v2 --reason "reviewed diff and report"
```

### 2. Emergency Rollback or Revocation

```bash
# Instant rollback to the latest healthy archived revision (no network fetch)
faradaiwire mcp rollback github

# Permanently revoke a compromised revision and block its digest from re-staging
faradaiwire mcp revoke github v2 --reason "CVE-2026-XXXX"
```

### 3. Inline `StdioProxy` Baseline Approval

```bash
# Inspect baselines and quarantined drifted tools
faradaiwire mcp approve-baseline --list

# Approve a new or updated baseline for a target ID
faradaiwire mcp approve-baseline <target-id>

# Reset a baseline so the next tools/list runs scan-before-pin fresh
faradaiwire mcp approve-baseline <target-id> --reset
```

See also [Admin REST API — Versioned Tool Source Revisions](/docs/wire/06-api-reference/admin-endpoints/#10-versioned-tool-source-revisions--promotion-gate) and [Schema Validation](/docs/wire/03-security-filters/schema-validation/).
