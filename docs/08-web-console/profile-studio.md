---
title: "Profile Studio & Native MCP Export"
description: "Configure per-agent Security Profiles, tool governance, RFC 8785 schema pinning, snapshot rollback, and Direct Native Export in the console."
---

# Profile Studio & Native MCP Export

Each AI client profile (`agents/<name>/current/config.json`) isolates which **Tool Sources** an agent can reach, which tools are permitted, and how DLP, AI Guard, Rate Limiting, and Loop Protection behave for that identity.

---

## Four-Tab Profile Studio Drawer

Selecting **Configure** on any profile card opens **Profile Studio** with four dedicated tabs:

1. **General Settings:**
   - Profile identifier, description, and routing mode (`aggregated` at `/mcp/{profile}` or `/sse/{profile}`; `direct` at `/mcp/{profile}/{tool_source}` or `/sse/{profile}/{tool_source}`).
   - **Layer-2 Tool Scoping:** Attach global Tool Sources and toggle fine-grained per-tool allowlists (`enabled_tools`).
   - **Governance Retention & Restoration:** Detaching a Tool Source temporarily retains custom `tool_governance` rules in storage so re-attaching restores previous policies automatically (`restore_retained_protocols`).
2. **DLP Pipeline & Policy Packs:**
   - Attach built-in or custom **Policy Packs**, preview compiled precedence (`POST /admin/policies/preview`), toggle pack rules, or override individual actions (`mask`, `block`, `hitl`, `audit`).
   - Surface **Smart Recommendations** (`POST /admin/policy-packs/recommend`) tailored to the profile's attached MCP stack (e.g., PostgreSQL -> Database Sanitization, AWS -> Cloud Infrastructure).
   - Add per-agent custom regex rules and **Directional DLP Exemptions** (`Request`, `Response`, or both) without mutating upstream pack regexes.
3. **AI Guard & HITL:**
   - Assign **Tool Governance Mode** per tool (`autonomous`, `guarded_block`, `guarded_hitl`, `strict_always_hitl`) and per-agent schema validation / guard enforcement (`enforce`, `audit`, `off`).
   - Configure schema inspection & pinning (`GET /admin/schemas`, `POST /admin/schemas/{tool}/pin`, `POST /admin/schemas/clear`).
4. **Pipeline & Traffic:**
   - Set per-agent Token-Bucket rate limits (`max_burst`, `refill_rate`) and loop detection overrides (`max_repeat`, `window_seconds`, `exclude_tools`), backed by a live Traffic Projection & Behavior Simulator.

---

## Snapshot Rollback (`agents/<name>/archive/`)

Every profile save archives the prior configuration snapshot under `agents/<name>/archive/`. Click **Snapshot Rollback History** on any profile card (or inside Profile Studio) to inspect versioned timestamps (`GET /admin/agents/archives`) and restore a prior state atomically (`POST /admin/agents/rollback`) without dropping active SSE sessions.

> [!IMPORTANT]
> **Cross-Rollback Invariant (`Profile Tool Source Binding`):** Security Profiles store only binding overrides (`ExtraArgs`, profile `Env`, credentials, tool allowlists, and `tool_governance`) referencing a global `tool_source_id`. Rolling back a profile snapshot restores only those profile-level settings—every referenced Tool Source continues resolving against its **current global `active` revision**, preventing pruned, obsolete, or `revoked` revisions from being resurrected.

---

## Client Connection & Direct Native Export

- **Universal Client Config Modal:** Generates ready-to-paste `faradaiwire connect` or SSE/Streamable HTTP snippets scoped to the chosen Security Profile.
- **Direct Native MCP Export (`POST /admin/agents/{name}/export`):** Serializes the profile's attached Tool Sources directly into native MCP JSON for `claude-code`, `claude-desktop`, `cursor`, `cursor-workspace`, `windsurf`, `cline`, `roo-code`, `antigravity`, or `generic`:
  - Emits dynamic `[KEY_NAME]` secret placeholders rather than plaintext secrets.
  - Emits explicit **Lossy Export Warnings** whenever gateway policies (DLP, AI Guard, HITL, rate/loop limits) or tool allowlists cannot be represented natively (`SECURITY_POLICIES_EXCLUDED`, `VERSION_ISOLATION_NOT_ENFORCED_BY_CLIENT` — internal `mcp-store/` paths are never exported, plus companion `.claude/settings.json` `permissions.deny` rules with `merge_hazard: true` for Claude Code).
  - Available both in Profile Studio and via CLI (`faradaiwire export`). See [`faradaiwire export`](/docs/wire/05-cli-reference/export/).
