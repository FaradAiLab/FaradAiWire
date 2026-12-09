# Security Policy

## Supported Versions

Security updates and patches are provided for the latest release and the active `main` branch:

| Version | Supported |
| :--- | :--- |
| Latest release (`v0.x`) | :white_check_mark: |
| `main` branch | :white_check_mark: |
| Older releases | :x: |

---

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities through public GitHub issues, pull requests, or discussions.

Report vulnerabilities privately through GitHub Security Advisories:

👉 https://github.com/FaradAiLab/FaradAiWire/security/advisories/new

When submitting a report, please include as much detail as possible to help us reproduce and validate the issue:

- Affected component(s), version or commit SHA, and deployment mode (native daemon or Docker).
- Clear step-by-step reproduction instructions or a minimal proof of concept.
- Potential impact and any suggested remediation if known.

### Disclosure & Response Expectations

- We aim to acknowledge new reports within **3 business days** and provide an initial triage assessment within **7 business days**.
- Please allow reasonable time for investigation and a coordinated fix before any public disclosure.

---

## Security Scope

FaradAiWire acts as a single-tenant Policy Enforcement Point (PEP) for AI agents and MCP servers. Areas of primary security interest include:

- **Ingress Authentication & Authorization:** Fail-closed Bearer token enforcement, key scoping (`keys/api_keys.json`), and role segregation between Ingress (`19410`) and Admin (`19415`).
- **Admin Console Isolation:** Loopback binding defaults, CSRF / `Sec-Fetch-Site` protections, WebSocket CSWSH origin validation, and session handling.
- **Egress & SSRF Protection:** Upstream transport restrictions, DNS rebinding / private IP blocking, and `FARADAI_WIRE_ALLOW_LOCAL_TARGETS` boundaries.
- **Security Filter Pipeline:** Bypasses in DLP, AI Guard (L1 / neural classification), HITL approval gates, schema validation, prefill blocking, loop protection, or rate limiting.
- **CLI & Daemon Privilege Boundaries:** `adopt` / `export` / `connect` / `run` config discovery, stdio subprocess isolation, secret scrubbing, and process locking.
- **Audit Integrity:** Tamper-evident hash chain (`v2-hmac`) and audit log verification guarantees.
