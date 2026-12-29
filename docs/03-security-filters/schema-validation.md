---
title: "JSON Schema Validation & Drift Pinning"
description: "Validate MCP tool arguments and block silent schema mutations using RFC 8785 JCS SHA-256 pinning, -32007 drift alerts, and $ref SSRF guards."
---

# Runtime JSON Schema Validation & Drift Pinning

The `schema_validation` filter learns each tool's `inputSchema` from `tools/list` responses and validates every later `tools/call` argument object against that learned schema. This page describes only behavior verified in the source (`internal/filter/schema/schema.go`, `internal/filter/pipeline_exec.go`, `internal/config/provider.go`, `pkg/mcp/protocol.go`).

## 1. What it does and which attack it stops

- **Parameter injection / malformed arguments.** A `tools/call` whose `arguments` violate the tool's JSON Schema (missing required fields, wrong types, out-of-range values, enum violations, extra properties when the schema forbids them) is rejected before it reaches the upstream server.
- **Schema drift & tool poisoning enforcement.** Each tool contract is canonicalized via strict RFC 8785 JCS (rejecting duplicate JSON keys) and hashed (SHA-256) into a composite baseline keyed by `(tool_source_id, revision_id, tool_name)` plus a sorted toolset membership digest (`mcp_toolset_baselines`). Pinned tools and pinned toolsets return JSON-RPC **`-32007` (`mcp.ErrToolSchemaDrift`)** synchronously on contract mutation or unapproved tool injection without overwriting the baseline.
- **External `$ref` SSRF/LFI guard.** Non-local `$ref`/`$dynamicRef`/`$recursiveRef` (`http://`, `https://`, `file://`), nesting depth `> 64`, and local `$ref` cycles are hard-rejected before `gojsonschema.NewSchema` compilation.

## 2. How it works

```mermaid
flowchart TD
    subgraph Response path
        L["tools/list response"] --> N["Normalize inputSchema and SHA-256 hash"]
        N --> BP{"baseline_pinning?"}
        BP -->|"yes, no baseline"| P1["Pin hash, log 'Pinned baseline', queue write"]
        BP -->|"yes, hash differs (pinned)"| P2["Reject with -32007, preserve baseline"]
        BP -->|"yes, hash differs (unpinned)"| P2B["Log drift, refresh baseline, queue write"]
        BP -->|"yes, hash equal"| P3["No write"]
        BP -->|"no"| DC{"dynamic_capture?"}
        DC -->|"yes"| P4["Queue write of schema file"]
        DC -->|"no"| P5["No write"]
        P1 --> C["Update in-memory schema cache"]
        P2B --> C
        P3 --> C
        P4 --> C
        P5 --> C
    end
    subgraph Request path
        R["tools/call request"] --> F{"Schema cached for tool?"}
        F -->|"no"| S["Log warning, ALLOW (skip validation)"]
        F -->|"yes"| V["gojsonschema.Validate(schema, arguments)"]
        V -->|"valid"| OK["Forward"]
        V -->|"invalid or engine error"| E["Reject with -32002"]
    end
    C -.->|"cached schema used by"| F
```

Verified details:

1. **Capture (response path).** `FilterResponse` tries to parse any response `result` as `{"tools":[{name, description, inputSchema}]}`. If parsing fails or the list is empty, the response passes through untouched. For each tool the schema is normalized (unmarshal and re-marshal for a deterministic form) and hashed.
2. **Cache.** Regardless of the two flags above, every captured schema is placed in the in-memory cache (exact name and lowercase name). Validation therefore works as soon as a `tools/list` has been seen, even with `dynamic_capture: false` and `baseline_pinning: false`.
3. **Persistence.** File writes are asynchronous (write-behind worker, queue of 512 tasks). Each tool is written to `<schemas_dir>/<tool name>.json`, and the whole tool list to `<schemas_dir>/mcp_tools.json` (which accepts both array `[{name, inputSchema, ...}]` and map `{toolName: schema}` layouts during CLI migration). If the optional DuckDB schema store is wired, records are also saved there (5 second timeout per save).
4. **Startup load.** On construction, if `schemas_dir` is non-empty, every `*.json` file in it (except `mcp_tools.json`) is loaded into the cache and baseline map, so previously learned schemas are enforced immediately after a restart.
5. **Validation (request path).** The tool name and `arguments` are read from `params`. Missing or `null` arguments are validated as `{}`. Matching is by exact tool name first, then case-insensitive.

## 3. Pipeline order and scope

- Filter name: `schema_validation`. Order: `OrderSchemaValidation = 30` (after prefill 5, rate limit 10, loop protection 15 and policy 20; before DLP 50, guard 55, injection scanner 60 and HITL 70).
- **Request path:** acts only on method `tools/call`. All other methods (`initialize`, `tools/list`, `resources/*`, `prompts/*`, ...) are passed through unchanged.
- **Response path:** acts on any response whose `result` parses as a non-empty `tools` array, i.e. `tools/list` results.
- **Adaptive routing:** `schema_validation` is in `FastPathFilterNames`, so it runs on both the fast and deep paths.
- The filter is only added to the pipeline when `filters.schema_validation.enabled` is `true`.

## 4. Configuration

These values are configurable in `config.yaml`; the values below are the ones written into the default standalone config generated by `internal/config/provider.go`.

```yaml
filters:
  schema_validation:
    enabled: true
    schemas_dir: "<home>/.faradaiwire/schemas"   # default is derived from DefaultFaradAiWireDir()
    dynamic_capture: true
    baseline_pinning: true
```

| Field | Type | Default (generated config) | Effect |
|---|---|---|---|
| `enabled` | bool | `true` | Adds the filter to the pipeline. If `false`, no capture and no validation. |
| `schemas_dir` | string | `<wire dir>/schemas` | Directory for per-tool schema files and `mcp_tools.json`. Created with mode `0750`. If empty, nothing is loaded from or written to disk (in-memory only). |
| `dynamic_capture` | bool | `true` | Writes schema files from `tools/list` responses. Only takes effect when `baseline_pinning` is `false` (see caveats). |
| `baseline_pinning` | bool | `true` | Tracks a SHA-256 baseline per tool, logs first pin and later changes, writes files. |

Notes:

- If `schema_validation` is omitted from `config.yaml`, the Go struct zero values apply (`enabled: false`, empty `schemas_dir`, both flags `false`).
- When the filter is switched on at runtime through the settings overlay (`filters.schema_validation`), and `schemas_dir` is empty and both flags are false, the code fills `schemas_dir` with the default path and sets both flags to `true`.
- **Per-agent overrides:** none. `SchemaValidationConfig` has only the four fields above and no per-agent or per-tool override mechanism (unlike `loop_protection`, which has `overrides`).

## 5. Error response

Rejected calls return JSON-RPC error code `-32002` (`mcp.ErrSchemaValidation`). The message and `data` come from the filter:

```json
{
  "jsonrpc": "2.0",
  "id": "call-105",
  "error": {
    "code": -32002,
    "message": "Tool arguments validation failed: [port: Invalid type. Expected: integer, given: string]",
    "data": {
      "errors": ["port: Invalid type. Expected: integer, given: string"],
      "tool": "scan_port"
    }
  }
}
```

The exact error strings come from the `gojsonschema` library. Other cases:

- Unparseable `params` on a `tools/call`: code `-32602` (`ErrInvalidParams`), message `Failed to parse tool call params: ...`.
- Validation engine failure (for example a cached schema that is not valid JSON Schema): code `-32002`, message `JSON Schema validation engine error: ...`.

The pipeline records every block as a `BLOCKED` audit event with `filter_name = schema_validation` and the error code.

## 6. Limits and known caveats

- **Pinned vs. unpinned baselines.** Pinned tools/toolsets (`is_pinned: true`) are strictly immutable and reject contract drift or newly injected tools with JSON-RPC **`-32007` (`mcp.ErrToolSchemaDrift`)**. Unpinned entries refresh their observed baseline to preserve backward compatibility during initial discovery.
- **Inline `StdioProxy` scan-before-pin.** Standalone `config.yaml` `stdio.command` proxies use lock-free `0600` JSON baselines under `$FARADAI_WIRE_HOME/schemas/stdio-proxy/<stdio_hash12>.json`, run static/DLP/Guard scans before Day-1 pinning, and quarantine drifted/new tools until approved via MCP Elicitation or `faradaiwire mcp approve-baseline <target-id>`.
- **Fail-open when no schema is known.** A `tools/call` for a tool with no cached schema is allowed with only a warning log until a `tools/list` response has been scanned and cached.
- **Dropped persistence.** If the 512-task write queue is full, writes are dropped with a warning; in-memory validation and pinned drift blocking still run synchronously.
- **Flag interaction.** `dynamic_capture` only triggers writes when `baseline_pinning` is `false`. With `baseline_pinning: true`, `dynamic_capture` has no additional effect. Also, with `baseline_pinning: false`, an existing file is only rewritten when a response is captured (no hash comparison).
- **No input-schema fallbacks.** Tools without a valid `inputSchema` in `tools/list` are cached with whatever raw value was supplied; a schema that fails to normalize is skipped for that tool (error logged), so that tool stays unvalidated.
- **Arguments only.** Tool descriptions, output schemas and tool responses are not validated.
- **Extra properties and bounds** are enforced only as far as the tool's own schema declares them (for example `additionalProperties: false`, `minimum`, `maxLength`, `enum`). The filter does not add stricter rules of its own.
- **Name matching.** Names are matched exactly, then case-insensitively; a filename-unsafe tool name is subject to the sandboxed path check when writing and may fail to persist.
- **Startup read.** Schema files in `schemas_dir` that are not valid JSON are skipped (logged).

## 7. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| Log: `No JSON Schema cached for tool, skipping validation` | No `tools/list` has been seen for that tool through the gateway | Have the client call `tools/list` first, or place `<tool>.json` in `schemas_dir` and restart |
| Valid calls rejected with `-32002` or `-32007` after an upstream upgrade | Cached or pinned schema/toolset baseline differs from the upgraded tool | For pinned Tool Sources, review and promote the new revision via [`faradaiwire mcp`](/docs/wire/05-cli-reference/mcp/) (or Web Console). For inline stdio proxies, run `faradaiwire mcp approve-baseline <target-id>`. For unpinned legacy caches, clear baselines via `POST /admin/schemas/clear` |
| `JSON Schema validation engine error` | Cached schema is malformed | Inspect `<schemas_dir>/<tool>.json`; delete it and re-list tools |
| No files appear in `schemas_dir` | `schemas_dir` empty, both flags `false`, directory not writable, or write queue saturated | Check config, permissions and log lines `Failed to write schema file` / `Write-behind buffer saturated` |
| Filter not active | `enabled: false` or section missing | Set `filters.schema_validation.enabled: true` and reload |

Resetting baselines: `POST /admin/schemas/clear` (and inspecting learned schemas via `GET /admin/schemas`) on the admin server (authenticated with Admin Bearer token or Web Console session). It calls `ClearBaselines()`, which empties the in-memory cache and baselines and deletes all `*.json` files directly in `schemas_dir`. Deleting a single file on disk does not clear the in-memory entry until the process reloads or the baselines are cleared. Schemas are re-learned on the next `tools/list`.
