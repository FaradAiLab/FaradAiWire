---
title: "Frequently Asked Questions (FAQ)"
description: "Answers to common questions about FaradAiWire latency, GPU requirements, zero-egress privacy, Docker mode, and Enterprise Edition."
---

# Frequently Asked Questions (FAQ)

## How much latency does FaradAiWire add to tool calls?
For tool invocations evaluated only by fast-path filters (Prefill Guard, Rate Limiting, Loop Protection, Schema Validation, and linear-time Go RE2 DLP matching), checks run synchronously in memory without external network calls. When the optional Deep-Path AI Guard is enabled for ambiguous or untrusted content, local model inference adds overhead that depends on the selected model, payload size, and hardware. No fixed latency SLA is enforced in code.

## Do I need a GPU to run FaradAiWire?
**No.** FaradAiWire's core gateway, RE2 DLP engine, schema pinning, rate limiter, and loop protector are compiled Go code with a low CPU and memory footprint. If you enable the optional Deep-Path AI Guard, quantized models such as `qwen3guard` or `laya-mlx` run locally on CPU or Apple Silicon (M1/M2/M3/M4) unified memory via Ollama or MLX without requiring discrete NVIDIA GPUs.

## Does FaradAiWire transmit my code or tool data to any third-party cloud?
**No.** The open-source FaradAiWire Core binary operates offline-first with zero remote telemetry egress:
- All regex pattern matching runs in local memory.
- AI Guard inference runs on your machine via Ollama, local MLX runtimes, or a local FaradAiGuard Docker sidecar.
- Audit logs and analytics are written to local files (`~/.faradaiwire/logs/faradai_audit.jsonl` and `~/.faradaiwire/wire.duckdb`).
- No prompts, tool parameters, or audit metadata are sent to FaradAiLab servers.

## Why is FaradAiWire distributed as a native daemon instead of Docker by default?
Most local developer MCP servers (filesystem, git, sqlite, local scripts) run as `stdio` subprocesses (`npx`, `python`, `git`). Running FaradAiWire in a Docker container isolates it from host directories and runtimes unless bind mounts and toolchains are recreated inside the container. Running as a native binary preserves direct host tool execution and filesystem access.

## Can I run FaradAiWire in containerized environments?
Yes. Deploy with `deploy/docker/docker-compose.yml` (`FARADAI_WIRE_ALLOW_STDIO=false`), which fronts Remote SSE and Streamable HTTP MCP upstreams and disables local `stdio` subprocesses. Compose maps host ports `19420` (ingress) and `19425` (admin). Recover your Bootstrap Master Key with `docker exec faradaiwire faradaiwire token --port 19425`. See the [Docker Deployment Guide](/docs/wire/01-getting-started/docker/) for the complete feature matrix.

## What is the difference between FaradAiWire Core and FaradAiLab Enterprise Edition?
- **FaradAiWire Core (Open Source):** Apache 2.0 single-tenant Policy Enforcement Point (PEP) running on local developer workstations or HTTP/SSE container gateways with deterministic fast-path filters and optional local AI Guard.
- **FaradAiLab Enterprise Edition (Commercial):** Multi-tenant control plane and fleet management offering centralized Open Policy Agent (OPA) policy distribution, KMS BYOK crypto-shredding, enterprise SSO, and SIEM audit streaming. Learn more in the [FaradAiLab Enterprise Edition Docs](/docs/wire-ee/).
