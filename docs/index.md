---
title: "FaradAiWire Overview"
description: "Zero-trust Policy Enforcement Point (PEP) for AI agents and MCP servers, with in-memory DLP, schema pinning, HITL, and local AI Guard."
---

# FaradAiWire Overview

**FaradAiWire** is a lightweight, zero-trust security gateway and Policy Enforcement Point (PEP) engineered to protect AI agents (Claude Code, Cursor, Copilot, custom LLM runners) against Model Context Protocol (MCP) threats, prompt injection, sensitive data leakage, and malicious tools.

```mermaid
graph LR
    Agent["AI Agent / IDE Client\n(Claude Code, Cursor, Windsurf)"] -->|"Bearer Token / JSON-RPC\nPort 19410 (Ingress)"| PEP["FaradAiWire Gateway PEP\n(Fail-Closed Ingress)"]
    PEP -->|"Adaptive Filter Pipeline\n(Prefill, DLP, Schema, AI Guard)"| Engine["Security Engine"]
    Engine -->|"Sanitized Stdio Subprocess"| StdioMCP["Local Tools\n(filesystem, git, sqlite)"]
    Engine -->|"SSRF-Safe HTTP/SSE Dial"| RemoteMCP["Remote MCP Servers\n(API, cloud services)"]
    Operator["Security Admin / Browser"] -->|"Web Console & REST API\nPort 19415 (Admin)"| PEP
```

---

## The Problem: Unchecked Agent Agency

When AI agents execute Model Context Protocol (MCP) tools directly, security boundaries collapse:
- **Indirect Prompt Injection:** Untrusted web or document content returned from tools can hijack agent reasoning and force malicious secondary tool calls (e.g. exfiltrating SSH keys or `.env` secrets).
- **Tool Poisoning & Schema Drift:** Malicious or compromised MCP servers can mutate tool definitions between `tools/list` calls to trick agents into providing privileged arguments.
- **Data Loss & Exfiltration (DLP):** Agents freely pass API keys, credit card numbers, database credentials, and national ID tokens in tool payloads.
- **Infinite Tool Loops:** Hallucinations or circular reasoning can trigger thousands of repeated API calls, causing denial-of-service and massive token billing spikes.

FaradAiWire acts as an **in-line Policy Enforcement Point (PEP)**, inspecting, sanitizing, and authorizing every JSON-RPC tool interaction through an in-memory fast-path pipeline.

---

## Core Capabilities

| Capability | Execution Layer | Execution Path / Mechanism | Description |
| :--- | :--- | :--- | :--- |
| **Assistant Prefill Guard** | Fast Path | In-memory Go | Neutralizes sockpuppeting and conversational prefill hijacking attempts. |
| **Runtime JSON Schema Pinning** | Fast Path | RFC 8785 JCS + SHA-256 | Pins tool schemas and toolsets; blocks runtime schema drift and unapproved tool injection (`-32007`) alongside versioned Tool Source revisions. |
| **Data Loss Prevention (DLP)** | Fast Path | Linear-time Go RE2 | Identifies credentials, private keys, and PII across requests and responses; applies `block`, `hitl`, `audit`, or `mask` redaction. |
| **Loop & Rate Protection** | Fast Path | In-memory sliding window | Token-bucket rate limiting and duplicate tool call detection (`max_repeat`). |
| **AI Guard (Prompt Injection Defense)** | Deep Path | Local model inference | Optional semantic scoring via local AI Guard models (Laya MLX Guard, Qwen3Guard, Granite Guardian, Liquid AI d1, Perplexity Decider Flash, Mica). |
| **Human-In-The-Loop (HITL)** | Intercept Layer | Interactive / deferred (`-32005`) | Zero-OS approval for destructive tool actions via MCP Elicitation, Web Console `/ws`, Deferred Approval (`-32005`), or Webhook. |
| **Tamper-Evident Telemetry** | Async Logger | Non-blocking async writer | Hash-chained JSONL audit logging and embedded DuckDB analytics with zero remote telemetry egress. |

---

## Architecture Principles

### 1. Physical Port Segregation
FaradAiWire enforces strict port segregation:
- **Port 19410 (Proxy Ingress):** Dedicated to agent tool traffic. Operates in fail-closed mode requiring `Authorization: Bearer <API_KEY>`.
- **Port 19415 (Admin Console):** Dedicated to system administration, runtime metrics, Web Console, and configuration inspection. Bound to loopback (`127.0.0.1`) by default.

### 2. Single-Tenant Native Host Daemon
FaradAiWire is distributed as a host-native Go binary. Because most local developer MCP servers run as `stdio` subprocesses (`npx`, `python`, `git`), running FaradAiWire directly on the workstation preserves host tool paths, host credentials, and operating system performance without container virtualization overhead.

### 3. Open Core Purity
The open-source FaradAiWire Core binary is offline-first and contains zero external cloud dependencies. Enterprise multi-tenant governance, Open Policy Agent (OPA) compiler engines, and centralized fleet control planes are strictly segregated into **FaradAiLab Enterprise Edition**.

---

## Quick Navigation

- **[Quickstart Guide](/docs/wire/01-getting-started/quickstart/):** Launch the gateway and run your first verified tool call in under 5 minutes.
- **[Installation](/docs/wire/01-getting-started/installation/):** Homebrew, curl shell installer, PowerShell, Docker, or building from source.
- **[Docker Deployment](/docs/wire/01-getting-started/docker/):** HTTP/SSE-only containerized gateway setup, port mappings, and feature support matrix.
- **[Agent Integration](/docs/wire/01-getting-started/agent-setup/):** Connect Claude Code, Cursor, Windsurf, or custom LLM runners.
- **[Security Filters](/docs/wire/03-security-filters/overview/):** Configure DLP, AI Guard, HITL, Loop/Rate Protection, and Schema Validation.
- **[Web Console & Policy Packs](/docs/wire/08-web-console/overview/):** Navigate [Profile Studio](/docs/wire/08-web-console/profile-studio/), Snapshot Rollback, 10 built-in [Policy Packs](/docs/wire/08-web-console/policy-packs/), `#dlp-rules`, Live DLP Sandbox, and Skill Audit (`#skill-audit`).
- **[CLI Reference](/docs/wire/05-cli-reference/overview/):** Master `faradaiwire run`, `adopt`, `export`, `mcp`, `doctor`, `skill-audit`, `audit verify`, and `guard`.
