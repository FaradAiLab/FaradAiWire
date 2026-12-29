---
title: "AI Guard (Prompt Injection Defense)"
description: "Local semantic guard model inspection for MCP tool calls, responses, and tools/list contracts using Ollama or FaradAiGuard."
---

# AI Guard (Prompt Injection Defense)

**AI Guard** (`guard`) runs local semantic inspection (L2) using a model hosted in Ollama, a FaradAiGuard Docker sidecar, or a custom OpenAI-compatible endpoint. Deterministic regex filtering runs immediately before it in the [DLP filter](/docs/wire/03-security-filters/dlp/) (`Order 50`). No cloud API is called.

It protects against two runtime threats and one supply-chain gate:

- **Direct injection and risky calls:** a `tools/call` whose arguments attempt to override instructions or trigger an unsafe action.
- **Indirect injection:** a tool response (a web page, document, or email) containing hidden instructions aimed at the agent.
- **Contract inspection (`tools/list`):** scans tool definitions during Tool Source promotion and inline `stdio-proxy` baseline checks.

## How it works

```mermaid
graph TD
    Req["tools/call request (post-DLP Order 50)"] --> Mode["Resolve governance mode"]
    Mode -->|"autonomous"| Allow["Allow (no model call)"]
    Mode -->|"strict_always_hitl"| H["Human approval"]
    Mode -->|"guarded_block / guarded_hitl"| Run{"Guard engine running?"}
    Run -->|"No"| Allow2["Allow (fail-open; alert operator)"]
    Run -->|"Yes"| L2["L2 AI Guard inspection"]
    L2 -->|"threat verdict"| Decide{"Decision"}
    Decide -->|"guarded_block, critical tool or default_action=block"| B2["Block -32004"]
    Decide -->|"guarded_hitl"| H
    H -->|"approved"| Allow
    H -->|"deferred timeout"| D3["Return -32005 (PENDING)"]
    H -->|"denied / no channel"| B3["Block -32000"]
    L2 -->|"benign"| Allow
```

### Request path (`tools/call`)

1. **Governance mode.** Chosen from the Security Profile's per-tool governance setting. When unconfigured, defaults derive from the tool name:
   - matches code-owned `DefaultCriticalBlocks()` → `guarded_block`;
   - matches external-egress keywords (`search`, `fetch`, `http`, `web`, `browser`, `mail`, `slack`, `webhook`, `download`, `upload`, `api`, and similar) → `guarded_hitl`;
   - matches code-owned `DefaultFastPathPatterns()` and arguments are short/structured → `autonomous`;
   - everything else → `guarded_block` when the active model's `default_action` is `block`, otherwise `guarded_hitl`.
2. **L2 inspection.** For `guarded_*` modes, the tool name and arguments are sent to the active AI Guard model.
3. **Verdict.** `BLOCKED`, `SUSPICIOUS`, or `THREAT` counts as a threat. Other verdicts except `BENIGN` or `SAFE` count as a threat when malicious probability meets or exceeds `guard.threshold_score`.
4. **Action on a threat.**
   - Human-approved calls pass (Human Supremacy rule) and record the override in audit metadata.
   - Critical tools and models with `default_action: block` return `-32004`.
   - `guarded_block` returns `-32004`.
   - `guarded_hitl` escalates through the **Zero-OS Three-Tier HITL dispatcher** (Tier 1 MCP Elicitation, Tier 2 Web Console `/ws` Modal, Tier 3 Deferred Approval `-32005` `PENDING`). Approval lets the call through, timeout escalates to `-32005` when Admin is enabled, and denial or missing channel blocks with `-32000`.

`strict_always_hitl` skips the model and always requires human approval before the tool runs.

### Response path (indirect injection)

Responses are scanned when a tool name is known for the request (`tools/list` and static responses are skipped here). `FilterResponse` isolates tool outputs under `UNTRUSTED_EXTERNAL_DATA:` and neutralizes `<|im_start|>`/`<|im_end|>` delimiters in Ollama payloads. Any threat returns `-32006`; responses do not escalate to HITL from AI Guard.

The `< 256` B short-response bypass applies **only to internal fast-path tools** (such as `read_*` and `get_*`) whose output is structured and not natural-language-like. It is **disabled for external-egress tools** (`search_web`, `fetch_url`, and similar) so short indirect injections in external data are always inspected.

### Runtime Payload Chunking

Runtime L2 requests and responses are chunked on UTF-8 rune boundaries (`3500` B max, `400` B overlap), capped at `6` chunks (**Head 4 + Tail 2** sampling for payloads larger than roughly 20 KB), with immediate early-exit on the first threat verdict.

### Contract Inspection (`tools/list` L2 Gate)

Beyond runtime `tools/call` and response checks, AI Guard supports `InspectionKindContract` evaluations used by the Tool Source Promotion Gate and inline `stdio-proxy` scan-before-pin checks. Long tool definitions are evaluated in delta-cached overlapping chunks (`<= 3.5 KB`) so prompts avoid truncation. When no L2 engine is online, the gate explicitly surfaces `L2_SKIPPED_GUARD_OFFLINE`.

## Order and scope

| Property | Value |
| :--- | :--- |
| Filter name | `guard` |
| Order constant | `OrderGuard = 55` (immediately after DLP at Order 50) |
| Request path | `tools/call` only |
| Response path | Tool responses |

## Configuration

`config.yaml` exposes only enablement, inference discovery endpoints, and fast-path promotion thresholds:

```yaml
filters:
  guard:
    enabled: true
    discovery:
      mode: "auto"                          # auto | ollama | docker | custom
      ollama_url: "http://127.0.0.1:11434"
      docker_url: "http://127.0.0.1:8088"
      custom_url: ""                        # OpenAI-compatible endpoint, for example vLLM
    max_payload_length: 128                 # characters
    min_word_count: 5                       # words
```

| Field | Default | Description |
| :--- | :--- | :--- |
| `enabled` | `true` in generated config | Adds the `guard` filter to the pipeline. |
| `discovery.mode` | `auto` | Provider discovery mode (`auto`, `ollama`, `docker`, `custom`). |
| `discovery.ollama_url` | `http://127.0.0.1:11434` (`http://host.docker.internal:11434` inside containers) | Ollama endpoint URL. |
| `discovery.docker_url` | `http://127.0.0.1:8088` | FaradAiGuard Docker sidecar endpoint URL. |
| `discovery.custom_url` | empty | Custom OpenAI-compatible endpoint URL. |
| `max_payload_length` | `128` | Fast-path calls longer than this (and above `min_word_count`) are promoted to L2 inspection. |
| `min_word_count` | `5` | Word count threshold for the same promotion rule. |

Fast-path globs (`DefaultFastPathPatterns()`) and critical-block patterns (`DefaultCriticalBlocks()`) are code-owned defaults. To override behavior per tool, configure tool governance modes (`autonomous`, `guarded_block`, `guarded_hitl`, `strict_always_hitl`) on each Security Profile. Deterministic regex rules belong in [DLP Policy Packs](/docs/wire/08-web-console/policy-packs/).

### Live Runtime Settings (DuckDB Overlay)

Configure inference thresholds live in **Web Console → Settings** or `PUT /admin/settings`:

| Setting | Default | Description |
| :--- | :--- | :--- |
| `guard.threshold_score` | `0.50` | Minimum malicious probability (`0.05`–`0.95`) that counts as a threat. Lower is stricter. |
| `guard.timeout_ms` | `1000` ms | Warm inference timeout (`100`–`10000` ms). |
| `guard.cold_timeout_ms` | `3000` ms | Cold-start inference timeout (`500`–`30000` ms, must be `>= guard.timeout_ms`). |
| `guard.hitl_timeout_sec` | `60` s | Operator approval wait (`10`–`600` s) when `guarded_hitl` escalates. Overrides `filters.hitl.timeout_seconds`. |
| `guard.discovery.*` | `auto` / loopback | Live discovery mode and endpoint URLs. |

> [!NOTE]
> Early draft YAML keys (`confidence_threshold`, `timeout_ms`, `fast_path_tools`, `critical_blocks`, `l1_patterns`) are not read from `config.yaml`. Use [Runtime Settings](/docs/wire/04-configuration/runtime-settings/) and Security Profile governance modes instead.

### Supported Guard Catalog Models

Manage local neural guard models via `faradaiwire guard list|install|activate|status` or the Admin Console **AI Guard** tab (`laya-mlx`, `qwen3guard`, `granite-guardian`, `liquid-d1`, `pplx-decider-flash`, `mica-v0.5`).

## Error responses

| Code | When |
| :--- | :--- |
| `-32004` | A threat verdict was hard-blocked on the request path. |
| `-32006` | A threat verdict matched in a tool response (indirect injection). |
| `-32000` | Human approval was denied, or failed closed with no approval channel available. |
| `-32005` | Escalated to Tier 3 Deferred Approval (`PENDING`); retry identically after approval to consume the single-use grant. |

```json
{
  "jsonrpc": "2.0",
  "id": "req-41",
  "error": {
    "code": -32006,
    "message": "Security Alert: Indirect prompt injection detected in tool 'fetch_page' response by Semantic Security Guard (PROMPT_INJECTION - CWE-77)",
    "data": { "tool": "fetch_page", "score": 0.93, "cwe": "CWE-77" }
  }
}
```

## Limits and caveats

- **Standby Pass-Through when the model is unavailable.** When the L2 engine is stopped, offline, or returns an error, semantic prompt-injection inspection pauses (Profile Studio displays the `"Semantic Inspection Paused"` Standby banner) while deterministic DLP (`Order 50`) and `strict_always_hitl` remain enforced. A warning and rate-limited operator alert are emitted.
- **Autonomous tools bypass L2.** Fast-path tools with short arguments skip model inference. Tune `max_payload_length`, `min_word_count`, and per-tool governance modes accordingly.
- **Name-based defaults are heuristics.** External-egress keywords and critical-tool globs inspect tool names only.
- **Human approval overrides model verdicts** for calls already approved earlier in the pipeline.
- **Latency depends on the model and hardware.** No fixed latency SLA is enforced in code.

## Troubleshooting

- **Guard appears inactive.** Run `faradaiwire doctor` and `faradaiwire guard status` to verify provider discovery. Without a running engine, only deterministic DLP (`Order 50`) enforces policy.
- **Too many false positives.** Raise `guard.threshold_score` or set trusted read-only tools to `autonomous` on the Security Profile.
- **A dangerous tool is not blocked.** Set `guarded_block` for that tool on the Security Profile or set the model's `default_action` to `block`.
- **Approval prompts time out.** Increase `guard.hitl_timeout_sec` (`10`–`600`s) in **Settings → Guard** / `PUT /admin/settings`.
- **Start a local engine.** MLX (Apple Silicon): `faradaiwire guard install laya-mlx && faradaiwire guard activate laya-mlx`. Ollama: `ollama pull hf.co/faradailab/guard-qwen3guard`. Docker sidecar (FaradAiGuard): `docker run -d -p 8088:8088 ghcr.io/faradailab/farad-ai-guard:qwen3guard`.
