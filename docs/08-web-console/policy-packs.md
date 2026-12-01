---
title: "Policy Packs & Live DLP Simulator"
description: "Manage 10 curated compliance Policy Packs, 47 canonical regex rules, and test payloads in the Go RE2 Live Simulator."
---

# Policy Packs & Live DLP Simulator 🛡️

Under **Security Guardrails → DLP Pipeline (`#policy-packs`)**, FaradAiWire pairs declarative compliance bundles with a stateless Go RE2 diagnostics simulator so teams can enforce and verify DLP policies without guesswork.

---

## Built-In Policy Packs (10 Packs · 47 Canonical Rules)

FaradAiWire seeds **10 immutable built-in Policy Packs** containing **47 curated rules** in embedded DuckDB (`internal/policy/seeder.go`) across regulatory jurisdictions and infrastructure domains:

| Pack ID | Domain / Jurisdiction |
| :--- | :--- |
| `pack:tr-kvkk` | Turkey KVKK personal data (national ID, IBAN, phone, passport patterns) |
| `pack:qa-qcb` | Qatar Central Bank (QCB) financial & national identity protections |
| `pack:eu-gdpr` | EU GDPR personal identifiers and payment data |
| `pack:us-privacy` | US SSN, ITIN, routing/account numbers, HIPAA-style health identifiers |
| `pack:cloud-infra` | AWS, GCP, Azure, Terraform, SSH private keys, `.env` secrets |
| `pack:saas-tokens` | GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, bearer tokens |
| `pack:db-sanitization` | Connection strings, DSN credentials, destructive SQL patterns |
| `pack:command-injection` | Shell metacharacters, encoded subshells, reverse-shell idioms |
| `pack:path-traversal` | Double-encoded `../`, `/etc/passwd`, `/etc/shadow`, cloud metadata files |
| `pack:ssrf-defense` | Metadata IPs (`169.254.169.254`, `metadata.google.internal`), internal scheme tricks |

When a pack is attached to one or more Security Profiles, editing rule toggles or creating custom rules (`POST/PUT/DELETE /admin/dlp/rules`, `POST/PUT/DELETE /admin/policy-packs`) triggers **Live Policy Propagation**, recompiling affected `agents/<name>/current/dlp.json` files automatically.

---

## Rule Actions & Precedence

Each rule evaluates canonicalized JSON arguments and tool responses (including single/double URL-decoded variants) using one of four actions:

- **`block`** (`-32004`): Rejects the request or response immediately before upstream dispatch or agent delivery.
- **`hitl`** (`-32000`): Halts request **or response** execution until approved via CLI, Web Console WebSocket, macOS notification, or webhook within `guard.hitl_timeout_sec`.
- **`mask`**: Replaces matched spans in place with `[REDACTED:<RULE>]` or custom placeholder text while preserving surrounding structure.
- **`audit`**: Records matched rule names in audit metadata without blocking or rewriting payload bytes.

---

## Live DLP Diagnostics Sandbox (`POST /admin/policies/simulate`)

Added in `v0.1.8`, the **Live DLP Diagnostics Sandbox** executes payloads directly through Go's production **RE2 regex + RFC 3986 URL-canonicalization** engine (`POST /admin/policies/simulate`) without generating fake audit log entries:

- Test payloads up to `262,144` bytes against active rules, selected `pack_ids`, or custom `rule_ids`.
- Inspect byte offsets (`index`..`end`), `canonicalized` flags (showing when percent-decoding exposed an obfuscated secret/traversal), `verdict` (`allow`, `audit`, `mask`, `hitl`, `block`), and the rendered `masked_text`.
- Click **Test Rule** on any catalog or custom rule to load that rule directly into the Sandbox for zero-risk verification before attaching packs to production Security Profiles.
