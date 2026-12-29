---
title: "Policy Packs & Live DLP Simulator"
description: "Manage 10 curated compliance Policy Packs, 47 canonical regex rules, direction filters, and the Go RE2 Live DLP Diagnostics Sandbox."
---

# Policy Packs & Live DLP Simulator

Under **Security Guardrails** (`#policy-packs` for Policy Packs and `#dlp-rules` for the dedicated DLP Rules catalog, alias `#policies`), FaradAiWire pairs declarative compliance bundles with a stateless Go RE2 diagnostics simulator so teams can enforce and verify DLP policies directly in the Web Console.

---

## Built-In Policy Packs (10 Packs, 47 Canonical Rules)

FaradAiWire seeds **10 immutable built-in Policy Packs** containing **47 curated rules** in embedded DuckDB (`internal/policy/seeder.go`) across regulatory jurisdictions and infrastructure domains:

| Pack ID | Domain / Jurisdiction |
| :--- | :--- |
| `pack:tr-kvkk` | Turkey KVKK personal data (national ID, IBAN, phone, passport patterns) |
| `pack:qa-qcb` | Qatar Central Bank (QCB) financial and national identity protections |
| `pack:eu-gdpr` | EU GDPR personal identifiers and payment data |
| `pack:us-privacy` | US SSN, ITIN, routing/account numbers, HIPAA-style health identifiers |
| `pack:cloud-infra` | AWS, GCP, Azure, Terraform, SSH private keys, `.env` secrets |
| `pack:saas-tokens` | GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, bearer tokens |
| `pack:db-sanitization` | Connection strings, DSN credentials, destructive SQL patterns |
| `pack:command-injection` | Shell metacharacters, encoded subshells, reverse-shell idioms |
| `pack:path-traversal` | Double-encoded `../`, `/etc/passwd`, `/etc/shadow`, cloud metadata files |
| `pack:ssrf-defense` | Metadata IPs (`169.254.169.254`, `metadata.google.internal`), internal scheme tricks |

Use the **DLP Rules (`#dlp-rules`)** sub-tab to search across all built-in and custom rules, inspect **direction badges** (`request`, `response`, or `both`), toggle rule actions, and create custom rules. When a pack is attached to one or more Security Profiles, editing rule toggles or creating custom rules (`POST/PUT/DELETE /admin/dlp/rules`, `POST/PUT/DELETE /admin/policy-packs`) triggers **Live Policy Propagation**, recompiling affected `agents/<name>/current/dlp.json` files automatically.

---

## Rule Actions, Direction & Precedence

Each rule specifies a traffic **`direction`** (`request`, `response`, or `both`) and evaluates canonicalized JSON arguments or tool responses (including single/double URL-decoded variants, such as secret content returned in tool outputs) using one of four actions:

- **`block`** (`-32004`): Rejects the request or response immediately before upstream dispatch or agent delivery.
- **`hitl`** (`-32000` / `-32005`): Halts request **or response** execution until approved through the Zero-OS Three-Tier HITL dispatcher (MCP Elicitation, Web Console WebSocket, Deferred `-32005` grant, or webhook) within `guard.hitl_timeout_sec`.
- **`mask`**: Replaces matched spans in place with `[REDACTED:<RULE>]` or custom placeholder text while preserving surrounding structure.
- **`audit`**: Records matched rule names in audit metadata without blocking or rewriting payload bytes.

---

## Live DLP Diagnostics Sandbox (`POST /admin/policies/simulate`)

The **Live DLP Diagnostics Sandbox** executes payloads directly through Go's production **RE2 regex + RFC 3986 URL-canonicalization** engine (`POST /admin/policies/simulate`) without generating fake audit log entries:

- Test payloads up to `262,144` bytes against active rules, selected `pack_ids`, or custom `rule_ids`.
- Inspect byte offsets (`index`..`end`), `canonicalized` flags (showing when percent-decoding exposed an obfuscated secret or traversal), `verdict` (`allow`, `audit`, `mask`, `hitl`, `block`), and the rendered `masked_text`.
- Click **Test Rule** on any catalog or custom rule to load that rule directly into the Sandbox before attaching packs to production Security Profiles.
