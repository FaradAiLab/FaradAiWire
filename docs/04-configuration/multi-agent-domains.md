---
title: "Multi-Agent Domain Isolation"
description: "Isolate per-agent Security Profiles, tool allowlists, governance modes, and DLP overrides inside FaradAiWire's agents_dir directory structure."
---

# Multi-Agent Domain Isolation

Developer environments frequently run multiple specialized AI agents at the same time, such as a `code-reviewer` agent, a `database-migrator`, and a `support-assistant`. Each agent requires different tool privileges and data access limits.

FaradAiWire supports **Per-Agent Domain Isolation**, letting you define granular Security Profiles inside the `agents/` directory (`agents_dir` in `config.yaml`).

```mermaid
graph TD
    A1["Client: /mcp/code-reviewer\n(or /sse/code-reviewer)"] --> Router["Profile URL Router"]
    A2["Client: /mcp/db-admin\n(or /sse/db-admin)"] --> Router

    Router --> P1["Profile: agents/code-reviewer/current/config.json\n- Read-only tools only\n- Strict DLP (dlp.json)"]
    Router --> P2["Profile: agents/db-admin/current/config.json\n- SQL tools allowed\n- strict_always_hitl for migrations"]
```

---

## 1. Defining Security Profiles

In your workspace's `agents/` directory (default `~/.faradaiwire/agents`), each Security Profile is stored as a versioned manifest (`agents/<profile>/current/config.json`) alongside its compiled DLP rule file (`agents/<profile>/current/dlp.json`). See [Profile Studio](/docs/wire/08-web-console/profile-studio/) for visual editing and snapshot rollback.

### Example: `agents/code-reviewer/current/config.json`
```json
{
  "agent_id": "code-reviewer",
  "agent_name": "code-reviewer",
  "description": "Read-only agent for pull request code review",
  "routing_mode": "aggregated",
  "protocols": [
    {
      "protocol_id": "github",
      "protocol_name": "github",
      "type": "stdio",
      "allowed_tools": ["read_file", "list_directory", "git_diff", "git_status"]
    }
  ],
  "enabled_tools": ["read_file", "list_directory", "git_diff", "git_status"],
  "tool_governance": {
    "read_file": "autonomous",
    "git_diff": "autonomous"
  },
  "loop_protection": {
    "max_repeat": 3,
    "window_seconds": 10,
    "exclude_tools": ["git_status"]
  },
  "schema_validation": { "mode": "enforce" },
  "guard": { "mode": "enforce" }
}
```

### Example: `agents/db-admin/current/config.json`
```json
{
  "agent_id": "db-admin",
  "agent_name": "db-admin",
  "description": "Database maintenance agent",
  "routing_mode": "aggregated",
  "protocols": [
    {
      "protocol_id": "postgres",
      "protocol_name": "postgres",
      "type": "stdio",
      "allowed_tools": ["query_db", "execute_migration"]
    }
  ],
  "tool_governance": {
    "query_db": "guarded_block",
    "execute_migration": "strict_always_hitl"
  },
  "require_out_of_band_approval": true
}
```

Supported `tool_governance` modes are `autonomous`, `guarded_block`, `guarded_hitl`, and `strict_always_hitl`. Set `require_out_of_band_approval: true` to skip inline IDE elicitation and require Tier 2/3 out-of-band approval. Per-agent DLP rules are compiled separately into `agents/<profile>/current/dlp.json` from attached Policy Packs (see [DLP](/docs/wire/03-security-filters/dlp/)).

---

## 2. Invoking a Security Profile via Canonical URL Paths

Clients target a Security Profile directly in the URL path (`Authorization: Bearer <agent-key>` only):
- **Aggregated mode:** `GET /sse/{profile}` or `POST /mcp/{profile}`
- **Direct mode:** `GET /sse/{profile}/{tool_source}` or `POST /mcp/{profile}/{tool_source}`

```bash
curl -X POST http://127.0.0.1:19410/mcp/code-reviewer \
  -H "Authorization: Bearer faw_live_your_agent_key" \
  -H "Content-Type: application/json" \
  -d '{
    "jsonrpc": "2.0",
    "id": "1",
    "method": "tools/call",
    "params": { "name": "execute_command", "arguments": { "cmd": "rm -rf /" } }
  }'
```

FaradAiWire evaluates the request against the `code-reviewer` profile. Because `execute_command` is not permitted, FaradAiWire rejects the call with JSON-RPC error `-32004` / `-32003`.

---

## 3. Root Endpoint Behavior (`/sse` and `/mcp`)

When a request omits `{profile}` in the URL path:
- **Scoped API keys** (bound to a specific Security Profile) automatically route to their bound profile.
- **Wildcard (`*`) keys** fail closed with `400 PROFILE_REQUIRED` (no silent fallback to a default profile). Legacy `?profile=` and `?agent=` query parameters also fail closed with `400 INVALID_ROUTING_PARAMETER`.

---

## 4. Exporting a Security Profile to Native MCP Config

If you want to migrate a curated Security Profile's MCP servers back to direct client execution (or temporarily bypass FaradAiWire), you can export the profile into native client JSON with dynamic `[KEY_NAME]` secret placeholders:

- **Studio UI:** Open **Security Profiles** on the Admin Console (`http://127.0.0.1:19415/admin/dashboard`), click **Export Native MCP** on the profile card, select your Target Client and Scope, review any degradation or merge-hazard warnings, and copy or download the JSON.
- **CLI:** Run `faradaiwire export --profile <name> --client <target> [--out ./export.json]`.

Clients that cannot enforce per-tool allowlists natively emit fail-open or denylist-drift warnings, Claude Desktop omits remote SSE/HTTP Tool Sources (which must be added under Claude Desktop **Settings → Connectors**), and Claude Code generates an optional `.claude/settings.json` `permissions.deny` companion snippet when tools are restricted.

For full target support, companion files, and step-by-step instructions on disconnecting FaradAiWire, see [`faradaiwire export`](/docs/wire/05-cli-reference/export/).
