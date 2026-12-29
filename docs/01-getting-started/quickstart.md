---
title: "5-Minute Quickstart"
description: "Install FaradAiWire, verify gateway health with doctor, and send your first inspected MCP tool call in under five minutes."
---

# 5-Minute Quickstart

Get FaradAiWire running on your workstation, verify its security filters, and send your first inspected Model Context Protocol (MCP) tool call.

---

## Step 1: Start FaradAiWire

Choose your preferred installation method (see [Installation Guide](/docs/wire/01-getting-started/installation/) for all options):

### Option A: macOS & Linux (Homebrew Cask)
```bash
brew tap FaradAiLab/tap
brew install --cask faradaiwire
faradaiwire run
```

### Option B: Linux & macOS (Shell Installer)
```bash
curl -fsSL https://raw.githubusercontent.com/FaradAiLab/FaradAiWire/main/install.sh | sh
faradaiwire run
```

### Option C: Native Go (Build from Source)
```bash
git clone https://github.com/FaradAiLab/FaradAiWire.git
cd FaradAiWire
make run
```

When started, FaradAiWire prints the startup banner and binds its physical listeners:
```text
FaradAiWire v0.1.10
├── Ingress Proxy   : http://127.0.0.1:19410 (MCP SSE / Stdio)
├── Admin Console   : http://127.0.0.1:19415
├── Bootstrap Key   : faw_live_•••• (recover full key & Magic Link: faradaiwire token)
└── Security Engine :
    ├── DLP & Secrets Redaction  : [ACTIVE]
    ├── Loop & Rate Protection   : [ACTIVE]
    └── AI Guard                 : [ACTIVE] ...
```

*(Alternatively, run `faradaiwire adopt` to automatically import your IDE/agent MCP configurations and connect them via `faradaiwire connect`.)*

---

## Step 2: Verify Gateway Health

Check that the daemon and its internal subsystems (configuration, ports, storage, and AI Guard discovery) are operational:

```bash
faradaiwire doctor
```

Alternatively, query the Admin status endpoint:
```bash
curl -s http://127.0.0.1:19415/admin/status | jq .
```

Expected JSON response:
```json
{
  "status": "healthy",
  "version": "v0.1.10",
  "uptime_sec": 12,
  "allow_stdio": true,
  "filters": {
    "dlp": true,
    "guard": true,
    "hitl": true,
    "loop_protection": true,
    "prefill_block": true,
    "rate_limiting": true,
    "schema_validation": true
  }
}
```

---

## Step 3: Send an Inspected MCP Tool Call

First create an Agent Ingress API key (`faw_live_...`) via the Web Console (**Admin → API Keys** or `POST /admin/api-keys`) targeting your Security Profile (`default` is seeded automatically when `agents/` is empty; targeting an unconfigured profile returns `404 AGENT_NOT_FOUND`). Then invoke a tool via the Streamable HTTP endpoint (`POST /mcp/{profile}`) on Ingress port `19410`:

```bash
curl -X POST http://127.0.0.1:19410/mcp/default \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer faw_live_your_agent_key" \
  -d '{
    "jsonrpc": "2.0",
    "id": "req-001",
    "method": "tools/call",
    "params": {
      "name": "read_file",
      "arguments": {
        "path": "/workspace/README.md"
      }
    }
  }'
```

The request passes through FaradAiWire's Fast-Path pipeline:
1. **Bearer Authentication:** Validates authorization token (`faw_live_...`) against `keys/api_keys.json` (fail-closed; Admin-role keys are rejected with `403 INGRESS_ROLE_REQUIRED`).
2. **Assistant Prefill Guard (`Order 5`):** Confirms no prompt hijack payloads are embedded.
3. **Rate Limiting (`Order 10`):** Enforces token-bucket quota (and HTTP rate limit when enabled).
4. **Loop Protection (`Order 15`):** Verifies tool call is not part of a runaway recursive loop.
5. **Schema Validation (`Order 30`):** Verifies parameter structure matches tool definition.
6. **Data Loss Prevention (`Order 50`):** Confirms arguments do not contain forbidden credentials.

---

## Step 4: Test DLP Threat Blocking

FaradAiWire's DLP engine inspects outgoing parameters. Test what happens when an agent inadvertently tries to access `/etc/shadow` or pass an AWS Secret Access Key:

```bash
curl -X POST http://127.0.0.1:19410/mcp/default \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer faw_live_your_agent_key" \
  -d '{
    "jsonrpc": "2.0",
    "id": "req-002",
    "method": "tools/call",
    "params": {
      "name": "fetch_config",
      "arguments": {
        "target": "/etc/shadow"
      }
    }
  }'
```

FaradAiWire immediately aborts the call synchronously in memory before forwarding it to the upstream tool:

```json
{
  "jsonrpc": "2.0",
  "id": "req-002",
  "error": {
    "code": -32004,
    "message": "Security policy violation: sensitive file pattern detected in parameters (sensitive_files)"
  }
}
```

---

## Step 5: Inspect Audit Telemetry

Open the Web Console in your browser:
**[http://localhost:19415/admin/dashboard](http://localhost:19415/admin/dashboard)**

You can view:
- **Verdict breakdown:** Allowed, Masked, Audit, Pending, and Blocked counts.
- **Audit stream:** Tamper-evident log entries recording the exact rule triggered (`sensitive_files`), timestamp, client agent, and target tool.
- **Underlying log file:** Inspect entries directly in `~/.faradaiwire/logs/faradai_audit.jsonl`:
  ```bash
  tail -f ~/.faradaiwire/logs/faradai_audit.jsonl | jq .
  ```

---

## Approvals (Zero OS Setup Required)

FaradAiWire requires **no OS notification permissions or terminal prompts** on macOS, Windows, Linux, or Docker. When a tool call requires human approval, FaradAiWire automatically chooses the best available channel:

1. **Inline IDE Elicitation (Tier 1):** Prompts directly inside MCP `2025-06-18` clients that advertise `capabilities.elicitation`.
2. **Web Console Modal (Tier 2):** Opens the live approval modal when the Admin Console (`http://127.0.0.1:19415/admin/dashboard`) is open in a browser.
3. **Deferred Approval (Tier 3):** Returns JSON-RPC `-32005` (`PENDING`) with an `approval_id` valid for 5 minutes. Approve it in the Web Console or via `POST /admin/guards/hitl/respond`, then let the agent retry the exact same tool call to consume its single-use grant.

---

## Next Steps

- **[Docker Deployment](/docs/wire/01-getting-started/docker/):** Run the HTTP/SSE-only containerized gateway with a full feature support matrix.
- **[Configure Your Agent](/docs/wire/01-getting-started/agent-setup/):** Connect Claude Code, Cursor, or Windsurf.
- **[Enable AI Guard](/docs/wire/03-security-filters/prompt-guard/):** Add local Laya MLX Guard, Qwen3Guard, or Granite Guardian inference.
- **[Customize DLP Rules](/docs/wire/08-web-console/policy-packs/):** Manage built-in Policy Packs, custom regex rules, and direction filters in the Web Console.
