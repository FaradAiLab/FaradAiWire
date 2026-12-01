---
title: "CLI Command Reference Overview"
description: "Command-line interface commands, configuration discovery, and exit codes for FaradAiWire."
---

# CLI Command Reference Overview 💻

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
- [`faradaiwire skill-audit`](/docs/wire/05-cli-reference/audit/)
- [`faradaiwire audit verify`](/docs/wire/05-cli-reference/audit-verify/)
- [`faradaiwire guard`](/docs/wire/05-cli-reference/guard/)
- [`faradaiwire version`](/docs/wire/05-cli-reference/version/)

---

## Configuration Auto-Discovery

Config-aware commands (`run`, `adopt`, `export`, `token`, `doctor`, `audit verify`, `guard`) accept `-config <path>` / `--config <path>` (`connect`, `skill-audit`, and `version` do not take `--config`). When omitted, FaradAiWire searches:
1. `./config.yaml` (Current working directory)
2. `$FARADAI_WIRE_HOME/config.yaml` (Defaults to `~/.faradaiwire/config.yaml`)

On `faradaiwire run`, if neither file exists, FaradAiWire initializes `$FARADAI_WIRE_HOME/config.yaml` with secure defaults.

---

## Exit Codes

| Exit Code | Meaning | Example Scenario |
| :--- | :--- | :--- |
| **`0`** | **Success** | Clean shutdown, diagnostics passed, `skill-audit` clean, or `audit verify` passed. |
| **`1`** | **Error** | Invalid flags, YAML parse error, port conflict, tampered audit chain, or storage error. |
| **`2`** | **Policy / Lock Condition** | `skill-audit` detected threat signatures, or `audit verify` found DuckDB locked by a running daemon. |
