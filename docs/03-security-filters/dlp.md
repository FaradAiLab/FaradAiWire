---
title: "Data Loss Prevention (DLP)"
description: "Scan MCP tool requests and responses for secrets, private keys, and PII using linear-time Go RE2 rules and Policy Packs."
---

# Data Loss Prevention (DLP)

The `dlp` filter scans MCP traffic with regular expressions and then blocks, masks, audits, or escalates to a human whenever a pattern matches. Source: `internal/filter/dlp/` (`dlp.go`, `sanitizer.go`, `provider.go`, `types.go`).

## 1. What it does

It stops two kinds of leakage:

- **Outbound leakage (request path):** an agent, usually steered by a prompt or by injected content, passes a secret (private key, cloud credential, `.env` path, customer PII) as an argument to a tool.
- **Inbound leakage (response path):** a tool returns secrets or PII (a log file, a database row, a config dump) that would otherwise enter the LLM context window.

Matching is done with Go `regexp` (RE2). Patterns are compiled once, not per request.

## 2. How it works

```mermaid
flowchart TD
    A["Request: tools/call params<br/>or Response: result"] --> B{"Method is tools/call<br/>(request) or result present<br/>(response)?"}
    B -->|"No"| P["Pass through"]
    B -->|"Yes"| C["Resolve rules<br/>(agent dlp.json or baseline)"]
    C --> D{"Enabled and<br/>patterns present?"}
    D -->|"No"| P
    D -->|"Yes"| E{"Tool exempt for<br/>this direction?"}
    E -->|"Yes"| P
    E -->|"No"| F["Sanitize raw JSON text<br/>(plus URL-decoded variants)"]
    F --> G{"Any block rule matches<br/>for this direction?"}
    G -->|"Yes"| X["Error -32004"]
    G -->|"No"| H{"Any hitl rule matches<br/>for this direction?"}
    H -->|"Yes"| I["Ask human approver (dynamic guard.hitl_timeout_sec)"]
    I -->|"Denied / no dispatcher"| Y["Error -32000"]
    I -->|"Deferred timeout"| Z["Error -32005 (PENDING)"]
    I -->|"Approved"| J
    H -->|"No"| J["Record audit rules,<br/>apply mask rules in place"]
    J --> P2["Forward (possibly rewritten) payload"]
```

Verified behavior of `Sanitize` (`sanitizer.go`), applied in this order:

1. **Canonicalization.** If the payload contains `%`, extra variants are produced with path-unescape (up to 2 passes) and query-unescape (up to 2 passes). If there is no `%`, only the original string is scanned.
2. **Direction filtering.** Each rule specifies `direction`: `"request"`, `"response"`, or `"both"` (default when omitted). Rules only evaluate on matching traffic direction.
3. **Pass 1, block.** Any `block` pattern matching any variant aborts immediately. Block always wins over other actions.
4. **Pass 1.5, hitl.** Any `hitl` pattern matching any variant requests human approval through the Zero-OS Three-Tier HITL dispatcher.
5. **Pass 2, audit.** `audit` matches are collected by rule name (de-duplicated) and written into the request's audit metadata. The payload is not changed.
6. **Pass 3, mask.** Every pattern whose action is not `block`, `hitl`, or `audit` is applied with `ReplaceAllString` on the original payload, in pattern order. The replacement is the pattern's `placeholder` if set, otherwise `[REDACTED:<NAME>]` where the name is upper-cased and non-alphanumerics become `_` (for example `credit_card` becomes `[REDACTED:CREDIT_CARD]`). If the name normalizes to empty, `[REDACTED]` is used.

Actions:

| Action | Effect | Request path | Response path |
| :--- | :--- | :--- | :--- |
| `block` | Aborts the call | Yes | Yes |
| `hitl` | Human approval before forwarding | Yes | Yes (Zero-OS Three-Tier HITL) |
| `mask` | Replaces matches with a placeholder | Yes | Yes |
| `audit` | Logs the rule name, payload unchanged | Yes | Yes |

An empty `action` is treated as `mask`.

## 3. Pipeline order and scope

- **Order:** `OrderDLP = 50` (`pkg/filter/filter.go`). It runs after schema validation (30) and before AI Guard (55).
- **Paths:** both request and response (`RequestFilter` and `ResponseFilter`).
- **Request scope:** only `tools/call` requests with non-empty `params`. The whole `params` JSON is scanned, including the tool name and argument keys, not just argument values.
- **Response scope:** any response with a non-nil `result`, regardless of method.
- **Enablement:** the filter is only built when `filters.dlp.enabled` is `true` (`internal/filter/builder.go`).

## 4. Configuration

Global `config.yaml` only configures whether DLP is enabled and whether debug diff previews are retained:

```yaml
filters:
  dlp:
    enabled: true                      # default in generated config: true
    debug_retain_unmasked_diff: false  # default: false (Go zero value)
```

| Field | Type | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `enabled` | bool | `true` | Turns the DLP filter on in the pipeline. |
| `debug_retain_unmasked_diff` | bool | `false` | Passes `SetDebugRetainUnmaskedDiff` to retain bounded pre-mask diff previews in local telemetry. Do not enable in production. |

### Rule Management (Policy Packs & Baseline Fallback)

DLP rules are no longer declared inside `config.yaml`. Instead, FaradAiWire resolves rules from two sources:

1. **Per-agent `dlp.json` (compiled from DuckDB Policy Packs).** Managed in the Web Console under **Security Guardrails** (`#policy-packs` and `#dlp-rules`) or via `/admin/policy-packs` and `/admin/dlp/rules`.
2. **Code-owned baseline fallback (`DefaultBaselinePatterns()`).** Used automatically when an agent has no `dlp.json` file yet. It contains **4 rules** defined in `internal/filter/dlp/dlp.go`:

| Rule Name | Action | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| `private_keys` | `block` | `both` | Blocks PEM private keys (`RSA`, `EC`, `OPENSSH`, `DSA`, `PGP`). |
| `sensitive_files` | `block` | `request` | Blocks sensitive paths (`.env`, `.aws/credentials`, `id_rsa`, `id_ed25519`, `/etc/shadow`, `/etc/passwd`). |
| `sensitive_file_contents` | `block` | `response` | Blocks leaked `/etc/passwd`-style `root:` entries and secret assignments (`DATABASE_URL`, `JWT_SECRET`, `OPENAI_API_KEY`, etc.) returned by tools. |
| `aws_credentials` | `mask` | `both` | Masks AWS access and secret key values in place. |

### Per-agent `dlp.json` Schema

The provider looks up `<agentsDir>/<agent>/current/dlp.json`, then `<agentsDir>/<agent>/dlp.json`, then the same two layouts under `/etc/faradaiwire/agents` and `./agents`. If found and valid, it replaces the baseline rules and enabled flag for that agent.

```json
{
  "enabled": true,
  "patterns": [
    { "name": "iban", "regex": "TR\\d{24}", "action": "mask", "direction": "both" }
  ],
  "custom_patterns": [],
  "tool_exemptions": {
    "read_log": { "request": false, "response": true }
  }
}
```

- **`direction`:** `"request"`, `"response"`, or `"both"`. Empty defaults to `"both"`.
- **`tool_exemptions`:** directional exemptions keyed by exact tool name.
- **Policy packs:** `internal/policy` compiles attached packs, overrides, and custom rules into `dlp.json` atomically and triggers `Reload(agent)`. Action collisions resolve to the most restrictive action (`block > hitl > mask > audit`).
- **Reload:** Agent rules are cached in memory (including a negative cache for agents with no file). If a reload fails to parse or compile, the last-known-good rules are retained.

## 5. Error response

Defined in `pkg/mcp/protocol.go`: `ErrDLPViolation = -32004`.

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "error": {
    "code": -32004,
    "message": "DLP Policy Block: Sensitive data detected (Pattern: private_keys)"
  }
}
```

On the response path the message is `DLP Policy Block: Sensitive data detected in response (Pattern: <name>)`. The matched value is never included, only the rule name.

For `hitl` rules, a denied approval or headless failure (with Admin disabled) returns code `-32000` (`ErrHITLDenied`). Tier 3 deferred timeouts return `-32005` (`ErrHITLApprovalRequired`, verdict `PENDING`). Approval wait time follows `guard.hitl_timeout_sec` (default `60s`).

## 6. Limits and known caveats

- **Regex over serialized JSON.** The whole raw JSON text is scanned, so keys, tool names, and escaped strings are matched too. A broad pattern can mask JSON structure; the built-in `aws_credentials` pattern can leave JSON malformed if surrounding characters overlap.
- **Mask ignores URL-decoded variants.** Only `block`, `hitl`, and `audit` inspect percent-decoded variants. A percent-encoded secret will not be redacted by a `mask` rule.
- **No other decoding.** Base64, hex, Unicode escapes, or split secrets are not decoded by DLP.
- **`hitl` applies to both request and response paths.** Matches pause and escalate through the Zero-OS Three-Tier HITL dispatcher (MCP Elicitation, Web Console `/ws`, Deferred Approval `-32005`). See [Policy Packs](/docs/wire/08-web-console/policy-packs/) for rule management.
- **Unknown actions become mask.** In the sanitizer, any action string other than `block`, `hitl`, or `audit` is treated as `mask`. The policy compiler validates actions; direct `dlp.json` edits do not.
- **Agent `dlp.json` has no `placeholder` override.** Agent rules emit the default `[REDACTED:<NAME>]` format.
- **Agent override replaces the baseline.** A `dlp.json` file that omits baseline rules disables them for that agent. A malformed file on first load falls back to the baseline; on reload it keeps the last-known-good copy.
- **Exemptions match tool name exactly.** On the response path the tool name comes from pipeline context; if unavailable, no exemption applies.
- **Broad built-in patterns.** `sensitive_files` targets request parameters referencing `.env` variants, and `sensitive_file_contents` targets response payloads containing known secret key names or `root:` passwd lines. Narrow or exempt noisy tools per profile.
- **Performance.** Go RE2 guarantees linear-time matching in input length, and total latency scales with payload size and active rule count. No hard latency SLA is enforced in code.

## 7. Troubleshooting

| Symptom | Likely cause and fix |
| :--- | :--- |
| Legitimate calls blocked with `-32004` | The named pattern is too broad. Narrow the regex in `#dlp-rules` / `#policy-packs`, switch it to `audit` to observe, or add a per-agent `tool_exemptions` entry. |
| Secret not masked | Pattern does not match raw JSON text, the secret is percent-encoded, `direction` excludes that path, or the action is `audit`. Test in the Live DLP Sandbox. |
| Nothing is scanned | `filters.dlp.enabled` is `false`, tool is exempt for that direction, request method is not `tools/call`, or the agent's `dlp.json` sets `"enabled": false`. |
| Agent edits to `dlp.json` have no effect | Rules are cached. Trigger a reload via the policy compiler or Admin API, and check logs for `Failed to reload agent dlp.json, retaining LKG cache`. |
| `-32000` on a `hitl` rule | Approval was denied, or Admin is disabled with no live channel. Check `guard.hitl_timeout_sec` and Web Console `/ws` connectivity. |
| Audit hits missing | Audit rule names are recorded in pipeline audit metadata; confirm telemetry is enabled and the rule action is exactly `audit`. |
