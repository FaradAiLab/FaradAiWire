---
title: "CLI Command Reference Overview"
description: "Reference for all faradaiwire CLI subcommands, configuration discovery order, environment overrides, and standard exit codes."
---

# CLI Command Reference Overview

The `faradaiwire` binary provides subcommands for daemon execution, client bridge connectivity, IDE adoption, native export, credential recovery, static skill auditing, audit log integrity verification, and local AI Guard management.

---

## Command Summary

```text
Usage: faradaiwire <command> [flags] [arguments]

Core Commands:
  run          Start the FaradAiWire security gateway proxy and admin console
  connect      Spawn or attach a stdio-to-SSE/HTTP bridge session to the gateway
  adopt        Discover and securely import client IDE configurations
  export       Export a Security Profile's Tool Sources into native client MCP JSON
  token        Display or rotate (--rotate) the active Bootstrap Master Key and Admin Magic Link

Security & Policy:
  guard        Manage neural guardrail models (list, status, install, uninstall)
  mcp          Manage Tool Source revisions and inline stdio-proxy schema baselines
  skill-audit  Scan local directories or remote Git repositories for security threats
  audit        Audit log tooling (audit verify checks DuckDB & JSONL hash chains)

Diagnostics:
  doctor       Inspect environment, configuration, ports, and neural engines
  version      Print the FaradAiWire binary version information
```

### Detailed Subcommand Pages
- [`faradaiwire run`](/docs/wire/05-cli-reference/run/)
- [`faradaiwire connect`](/docs/wire/05-cli-reference/connect/)
- [`faradaiwire adopt`](/docs/wire/05-cli-reference/adopt/)
- [`faradaiwire export`](/docs/wire/05-cli-reference/export/)
- [`faradaiwire token`](/docs/wire/05-cli-reference/token/)
- [`faradaiwire doctor`](/docs/wire/05-cli-reference/doctor/)
- [`faradaiwire mcp`](/docs/wire/05-cli-reference/mcp/)
- [`faradaiwire skill-audit`](/docs/wire/05-cli-reference/audit/)
- [`faradaiwire audit verify`](/docs/wire/05-cli-reference/audit-verify/)
- [`faradaiwire guard`](/docs/wire/05-cli-reference/guard/)
- [`faradaiwire version`](/docs/wire/05-cli-reference/version/)

---

## Configuration Auto-Discovery

Config-aware commands (`run`, `adopt`, `export`, `token`, `doctor`, `audit verify`, `guard`, `mcp approve-baseline`) accept `-config <path>` / `--config <path>` (`connect`, `skill-audit`, `mcp` revision subcommands, and `version` do not take `--config`). When `--config` is explicitly provided, missing files or invalid YAML fail closed with exit code `1` (never falling back to default paths). When omitted, FaradAiWire searches uniformly across config-aware commands:
1. `$FARADAI_WIRE_HOME/config.yaml` (Defaults to `~/.faradaiwire/config.yaml`)
2. `./config.yaml` (Current working directory fallback; `connect` ignores CWD `./config.yaml` to prevent IDE workspace hijacking)

On `faradaiwire run`, if neither file exists, FaradAiWire initializes `$FARADAI_WIRE_HOME/config.yaml` with secure defaults. Read-only commands (`doctor`, `export`, `token` without `--rotate`, `guard list`, `guard status`, `audit verify`, and `adopt --dry-run`) never create `config.yaml`, directories, or DuckDB schemas on disk.

All commands enforce strict argument validation: unexpected positional arguments, out-of-range ports (`1..65535`), and empty flag values fail with exit code `1`, while `-h` / `--help` always prints usage once to `stdout` and exits `0`.

---

## Exit Codes

| Exit Code | Meaning | Example Scenario |
| :--- | :--- | :--- |
| **`0`** | **Success** | Clean shutdown, diagnostics passed, `skill-audit` clean, or `audit verify` passed. |
| **`1`** | **Error** | Invalid flags, YAML parse error, port conflict, tampered audit chain, or storage error. |
| **`2`** | **Policy / Lock Condition** | `skill-audit` detected threat signatures, or `audit verify` found DuckDB locked by a running daemon. |
