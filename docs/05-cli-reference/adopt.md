---
title: "faradaiwire adopt"
description: "Discover installed IDE/agent MCP configurations, import Tool Sources into Security Profiles, and rewrite client configs safely with rollback backups."
---

# `faradaiwire adopt` 🔌

The `adopt` command scans local developer IDE and agent MCP configuration files (Google Antigravity, Claude Desktop, Cursor, Windsurf, Claude Code, Cline, Roo Code, plus optional workspace-local `.cursor/mcp.json`), probes discovered servers for tool schemas, imports them as FaradAiWire **Tool Sources** + **Security Profiles**, creates `.bak` backups, and rewrites client configurations to route through the FaradAiWire gateway.

> [!NOTE]
> `adopt` requires host-native workstation mode (`allow_stdio: true`). It exits with a remediation message when `allow_stdio=false` or `FARADAI_WIRE_ALLOW_STDIO=false`.

---

## Syntax

```bash
faradaiwire adopt [flags]
```

---

## Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| **`--config <path>`** | `~/.faradaiwire/config.yaml` → `./config.yaml` | Explicit YAML config path (resolves TLS/ports, keystore, DuckDB, and `schemas_dir`). |
| **`--rollback`** | `false` | Restore pre-adoption client configuration files from backups and exit (can be combined with `--dry-run`; rejects `--servers`, `--probe-timeout`, `--protocols-dir`, `--agents-dir`, `--workspace`). |
| **`--dry-run`** | `false` | Preview discovered servers, legacy ID migrations, or `--rollback` targets without creating directories or mutating disk/DuckDB. |
| **`--yes` (`-y`)** | `false` | Accept interactive confirmation prompts automatically (e.g. non-interactive CI/scripting). |
| **`--workspace`** | `false` | Also scan workspace-local `./.cursor/mcp.json` (inspect untrusted repo commands carefully before confirming). |
| **`--servers <list>`** | All discovered | Comma-separated subset of server names to adopt. |
| **`--allow-unpinned`** | `false` | Allow importing unpinned `npx`/`uvx`/`bunx` stdio servers with an `unpinned_legacy` warning (rejected when `security.strict_stdio_pinning: true`). |
| **`--probe-timeout <duration>`** | Gateway setting or `5s` | Override per-server MCP tool discovery probe timeout (e.g. `10s`). |
| **`--backup-dir <path>`** | `~/.faradaiwire/backups` | Directory for pre-adoption client configuration backups (supports `~/`). |
| **`--protocols-dir <path>`** | `~/.faradaiwire/protocols` | Directory for imported Tool Source definitions (supports `~/`). |
| **`--agents-dir <path>`** | `~/.faradaiwire/agents` | Directory for Security Profile configurations (supports `~/`). |

---

## Sandbox & Storage Behavior

- When `--agents-dir` is customized (and `--config` is omitted), `adopt` keeps keys (`<parent>/keys/api_keys.json`), schemas (`<parent>/schemas`), and DuckDB storage sandboxed relative to `filepath.Dir(agentsDir)` rather than writing into `~/.faradaiwire/`.
- Custom `--agents-dir` runs resolve `<parent>/wire.duckdb` by default, falling back to `<parent>/data/wire.duckdb` only if that legacy file already exists on disk.
- Discovered remote MCP URLs are validated against `security.ssrf_protection` before probing or importing (aborting with exit code `1` in both live and `--dry-run` modes).
- Sensitive values embedded in stdio command arguments and remote URLs (userinfo credentials, sensitive query parameters such as `?api_key=` / `?token=`, `--api-key`, `--token`, `--*-token`, `--secret`, `Authorization` headers, `KEY=secret`) are redacted in stdout discovery output.
- **Supply-Chain Pinning:** By default, `adopt` follows the Pin & Stage workflow for local stdio Tool Sources. Pass `--allow-unpinned` only for legacy setups when `security.strict_stdio_pinning` is `false`.

---

## Examples

```bash
# Preview discovered IDE/agent MCP servers without modifying disk
faradaiwire adopt --dry-run

# Adopt only specific discovered servers without interactive prompts
faradaiwire adopt --servers context7,github --yes

# Revert all adopted client configs back to pre-adoption backups
faradaiwire adopt --rollback
```
