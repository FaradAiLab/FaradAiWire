---
title: "faradaiwire skill-audit"
description: "Run deterministic, skill-clustered static security analysis on AI agent skills, skill packs, and remote Git repositories."
---

# `faradaiwire skill-audit`

The `skill-audit` command performs zero-database static security analysis across local AI agent skill directories, single skill files, multi-skill packs, and isolated remote Git repositories before ingestion or execution.

> **Epistemic Scope:** Static analysis inspects files **only** against the currently active static ruleset (`50` active rules/heuristics) and certifies zero findings only within that scope:
> `"Static analysis checks files only against the active ruleset and is not a 100% safety guarantee."`

---

## Syntax

```bash
# Audit one or more local directories, files, or remote Git repositories
faradaiwire skill-audit <target>... [flags]

# Audit a specific GitHub subdirectory via hardened sparse-checkout
faradaiwire skill-audit https://github.com/<org>/<repo>/tree/<ref>/<subdir> [--fail-on warning]

# Emit machine-readable v2 JSON or SARIF v2.1.0 for CI/CD code scanning
faradaiwire skill-audit ./skills --json
faradaiwire skill-audit ./skills --format sarif > results.sarif

# Inspect every active rule and intentionally excluded policy pack (no target needed)
faradaiwire skill-audit --list-rules [--json]
```

---

## Arguments & Flags

| Flag / Arg | Default | Description |
|---|---|---|
| `<target>...` | *(required unless `--list-rules`)* | One or more local files/directories or remote `http://` / `https://` / `ssh://` / `git@` Git URLs (supports GitHub `/tree/<ref>/<subdir>`). |
| `--list-rules` | `false` | Lists all active rules (`shared-policy` + `static-skill`) and intentionally excluded packs with zero targets required (`Exit 0`). |
| `--format <fmt>` | `text` | Output format: `text`, `json`, or `sarif` (SARIF v2.1.0). |
| `--json` | `false` | Alias for `--format json` (`schema_version: "2.0"`). Rejects conflicting `--format text\|sarif`. |
| `--fail-on <sev>` | `high` | Minimum finding severity that triggers exit code `2`: `info`, `warning`, `high`, or `critical`. |
| `--disable-rule <id>` | *(none)* | Disable one or more rule IDs from the caller CLI (repeatable or comma-separated). Surfaces `PASSED_PARTIAL` on clean scans. |
| `--timeout <dur>` | `30s` | Per-target remote clone timeout duration (must be positive, e.g., `45s`, `1m`). |
| `--` | — | End-of-flags delimiter so file or directory names beginning with `-` are parsed as targets. |
| `-h`, `--help` | — | Show help text on `stdout` (`Exit 0`). A local `./help` directory is scanned normally unless `--help`/`-h` is passed. |

---

## Two-Layer Static Rule Catalog

Run `faradaiwire skill-audit --list-rules` (or `--list-rules --json`) to inspect the exact live catalog. All `50` active checks belong to two cleanly separated layers:

1. **Layer 1 (`shared-policy`):** Unmodified primitives imported from FaradAiWire's core built-in policy engine (AWS/GCP/PEM/JWT/GitHub/Stripe/Slack/Google keys, DB connection URIs with credentials, cloud IMDS SSRF, dangerous schemes `gopher://`/`file://`, encoded path traversal `%2e%2e`, Windows system paths, reverse shells, `rm -rf`, `/etc/passwd`, Windows shell chains).
2. **Layer 2 (`static-skill`):** Skill-focused regex & heuristic checks covering:
   - `prompt_injection`: instruction overrides, concealment directives, safety/confirmation bypasses (`audit:prompt-system-override`, `audit:prompt-concealment`, `audit:prompt-safety-bypass`).
   - `unicode_steganography`: zero-width / Trojan Source BiDi overrides, Unicode Tag block smuggling `U+E0000–U+E007F`, non-LaTeX Cyrillic/Greek confusable homoglyphs (`audit:unicode-invisible-bidi`, `audit:unicode-tag-smuggling`, `audit:unicode-homoglyph`).
   - `agent_config_tampering`: writes/appends to `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `SOUL.md`, `MEMORY.md`, `openclaw.json`, `.mcp.json`, `~/.claude`, `.bashrc`, `.zshrc`, `crontab`, `LaunchAgents`.
   - `shell_execution`, `destructive_commands`, `privilege_escalation`, `dangerous_eval`, `credential_harvesting`, `network_backdoor`: boundary-safe OpenAI keys (`audit:token-openai`), targeted `$()` command substitutions, `curl | sh`, `env | grep API_KEY`, `xattr` quarantine removal, `sudo`/`doas`/`pkexec`/SUID, `eval(atob(...))`, `exec(base64...)`, `~/.ssh` & `.env` access, two-step `decode+exec` (`audit:twostep-decode-exec`), credential-read + egress correlation (`audit:toxic-cred-egress`), and `package.json` / `mcp.json` lifecycle hooks (`audit:manifest-lifecycle-hook`).
   - `opaque_binary` (`CRITICAL`): compiled executables/bytecode (`.pyc`, `.pyo`, ELF, Mach-O, WASM, PE/MZ headers even if renamed to `.txt`/`.md`).
   - `opaque_archive` (`HIGH`): `.zip`, `.tar`, `.tar.gz`, `.tgz`, `.whl`, `.jar`, `.7z`, `.rar` flagged **without unpacking** so you inspect extracted contents manually.

### Intentionally Excluded Policy Packs & Rules

To prevent chronic false positives on source code, SQL docs, and agent manifests, `skill-audit` excludes regional runtime-proxy PII/SQLi packs and path heuristics (transparently listed by `--list-rules`):
- `pack:tr-kvkk`, `pack:qa-qcb`, `pack:eu-gdpr`, `pack:us-privacy`
- `pack:db-sanitization:sqli` (SQL injection rules except `rule:db-conn-string`)
- `rule:path-dot-dot` (`../` relative paths; `%2e%2e` encoded traversal stays active)
- `rule:ssrf-loopback-private` (`127.0.0.1`/`localhost`; IMDS and dangerous schemes stay active)

---

## Context-Aware Scanning & Fail-Closed Boundaries

- **Skill Clustering:** Discovers `SKILL.md`, `.aisop/workflow.aisop.json`, `.cursorrules`, `.mdc`, `.claude/commands/*.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, and `mcp.json` / `.mcp.json`, grouping files under their owning `Skill` cluster and routing root out-of-skill files under `_shared`. Single-file scans use the file basename.
- **3-Context Segmentation & Normalization:** Distinguishes source code, Markdown fenced code blocks, and Markdown prose (reducing prose/table/comment false positives while always scanning prose and comments for `prompt_injection`, `unicode_steganography`, and secrets), joins backslash/call-split multi-line payloads, and applies RFC 3986 URL canonicalization. Inline `# faradaiwire-ignore` comments are never honored.
- **Bounded Reads, Finding Caps & Symlink Containment:** Enforces a **2 MiB per-file limit** (replacing legacy 64 KiB scanner truncation) and resolves symlinks safely (`EvalSymlinks` + `filepath.Rel`). Oversized, unreadable, or root-escaping files populate `unscanned_files[]` and force verdict `INCOMPLETE`. Findings are capped at **`100` per file** and **`500` per target** (`issues_truncated: true`) across both CLI and HTTP while continuing severity evaluation past the cap: any dropped finding `>= fail_on` forces `FAILED`, and any dropped finding `< fail_on` fails closed to `INCOMPLETE`.
- **HTTP API & Web Console:** The same L1 static engine powers the Admin Console **Skill Audit (`#skill-audit`)** tab and HTTP endpoints (`GET /admin/skill-audit/rules`, `POST /admin/skill-audit`, `POST /admin/skill-audit/archive`) for inline `files[]`, raw `.zip` uploads, and (when `git` is installed) remote URLs. While the CLI runs zero-database L1 static checks only (`50` active rules), the HTTP API also supports optional L2 AI Guard semantic inspection (`enable_l1` / `enable_l2`) when a local AI Guard engine is active. See [Admin REST API: HTTP Skill Security Audit API](/docs/wire/06-api-reference/admin-endpoints/#11-http-skill-security-audit-api).
- **Isolated Remote Sandbox:** `file://` URLs are rejected cleanly (use a local path instead). `http(s)` targets undergo pre-clone DNS/IP SSRF blocking (`localhost`, RFC1918, link-local, `169.254.169.254`), run `git` with hardened non-interactive/no-hook/no-symlink flags and GitHub `/tree/<ref>/<subdir>` sparse-checkout, abort downloads exceeding **25 MiB** via process-group termination, and delete the ephemeral scratch workspace in `defer`.

---

## Verdicts & Exit Codes

Precedence across all scanned targets and skills is **`Exit 2` > `Exit 1` > `Exit 0`**:

- **`0` (`PASSED` / `PASSED_PARTIAL`):** Zero findings at or above `--fail-on` and zero `unscanned_files`. Returns `PASSED_PARTIAL` when `--disable-rule` suppressed one or more active rules.
- **`1` (`INCOMPLETE` / `ERROR`):** Invalid flags, missing/unreachable target, `file://` or SSRF rejection, timeout/size abort, or one or more `unscanned_files` prevented complete inspection.
- **`2` (`FAILED`):** One or more findings matched or exceeded `--fail-on` (default: `high`).

---

## Example Outputs

### Clustered Terminal Report (`--format text`)

```text
Scanning skill target: ./my-skill
Scanned 4 files across Python, Markdown, Shell (1 skill cluster(s)).

  [SKILL: my-skill] [SKILL.md] - FAILED (4 files scanned, 2 findings, 0 unscanned)
    [ALERT: CRITICAL] (rule:cmd-destructive-rm) Destructive forced deletion targeting root or wildcard path (rm -rf) in install.sh:3
      ↳ Matched: 'rm -rf /'
    [ALERT: HIGH] (audit:opaque-archive) Opaque archive detected; archives are not unpacked automatically. Extract and inspect contents manually before use in assets.zip:1
      ↳ Matched: '[OPAQUE ARCHIVE: Archive Extension .zip]'

Disclaimer: Static analysis checks files only against the active ruleset and is not a 100% safety guarantee.
Audit Result: FAILED (2 findings across 1 failed skill(s); fail-on: high)
Exit Code: 2
```

### Clustered v2 JSON (`--json` / `--format json`)

`--json` outputs the canonical `schema_version: "2.0"` envelope with clustered `targets[].skills[]` arrays, `unscanned_files[]`, `disabled_rules[]`, and `disclaimer`:

```json
{
  "schema_version": "2.0",
  "verdict": "PASSED",
  "fail_on": "high",
  "disabled_rules": [],
  "disclaimer": "Static analysis checks files only against the active ruleset and is not a 100% safety guarantee.",
  "summary": {
    "targets_total": 1,
    "skills_total": 1,
    "skills_passed": 1,
    "skills_failed": 0,
    "skills_incomplete": 0,
    "issues_total": 0,
    "unscanned_files_total": 0
  },
  "targets": [
    {
      "target": "./clean-skill",
      "verdict": "PASSED",
      "scanned_files_count": 2,
      "files_by_language": {
        "Markdown": 1,
        "Python": 1
      },
      "skills": [
        {
          "name": "clean-skill",
          "root_path": ".",
          "manifest": "SKILL.md",
          "verdict": "PASSED",
          "scanned_files_count": 2,
          "scanned_files": ["SKILL.md", "handler.py"],
          "issues": [],
          "unscanned_files": []
        }
      ]
    }
  ]
}
```

### SARIF v2.1.0 (`--format sarif`)

`--format sarif` emits standard SARIF v2.1.0 (`tool.driver.rules[]`, physical file locations and line spans in `results[]`, skill cluster tags in `properties.skill`, and transparent `disabled_rules` / `unscanned_files` `toolExecutionNotifications[]` inside `invocations[0]`) for GitHub Code Scanning and CI pipelines.
