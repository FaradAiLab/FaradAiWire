---
title: "Common Issues & Troubleshooting"
description: "Diagnostic steps and fixes for common FaradAiWire port conflicts, SSE connection drops, AI Guard timeouts, and SSRF loopback blocks."
---

# Common Issues & Troubleshooting

This guide provides immediate diagnostic steps and solutions for frequent operational issues.

---

## 1. Port Conflict (`EADDRINUSE` on Port 19410 or 19415)

**Symptom:**
```text
Error: listen tcp 127.0.0.1:19410: bind: address already in use
```

**Diagnosis & Fix:**
Another instance of FaradAiWire or another application is using Port 19410 or 19415.
1. Identify the blocking process:
   - **macOS / Linux:** `lsof -i :19410` or `lsof -i :19415`
   - **Windows:** `netstat -ano | findstr :19410`
2. Terminate the stale process, or start FaradAiWire on alternative ports:
   ```bash
   faradaiwire run --port 19420 --admin-port 19425
   ```

---

## 2. Agent Disconnection / SSE Stream Drops

**Symptom:**
Claude Code or Cursor reports `Connection to faradaiwire-gateway lost` after idling.

**Diagnosis & Fix:**
1. **HTTP Keep-Alives:** Some local firewalls drop idle SSE connections after 60 seconds. FaradAiWire transmits periodic SSE comment pings (`: ping\n\n`) every 15 seconds to prevent intermediate TCP socket teardowns.
2. **Process Lock Collision:** Ensure you are not running two daemon instances against the same configuration directory. Run `faradaiwire doctor` to check socket health.

---

## 3. Upstream Local Tool Blocked by SSRF Protection

**Symptom:**
An agent attempts to connect to an MCP tool on `http://127.0.0.1:5000` or `http://10.0.0.15:8080` (or an unallowed scheme/metadata IP), and FaradAiWire returns:
```json
{ "code": -32010, "message": "Outbound request blocked by SSRF egress policy: ..." }
```
*(Or JSON-RPC `-32603` `"Upstream MCP server unreachable: ..."` when a permitted upstream fails to connect or returns an HTTP 5xx response.)*

**Diagnosis & Fix:**
FaradAiWire blocks private IP ranges by default to prevent attackers from targeting internal microservices. If your upstream tool is legitimately hosted on your local machine or LAN:
- Set `FARADAI_WIRE_ALLOW_LOCAL_TARGETS=true` in your `.env` or shell.
- Or update `config.yaml`:
  ```yaml
  security:
    ssrf_protection:
      enabled: true
      block_private_ips: false
  ```

---

## 4. AI Guard Latency Timeout

**Symptom:**
```text
level=WARN msg="AI Guard inference timed out; falling back to L1 regex heuristics" ...
```

**Diagnosis & Fix:**
1. Check whether Ollama is overloaded or swapping model weights to CPU RAM.
2. Verify GPU acceleration is working:
   ```bash
   ollama ps
   ```
3. In the Web Console (**Settings → Guard**) or via `POST /admin/settings`, increase `guard.timeout_ms` (warm SLA, default `1000` ms) or `guard.cold_timeout_ms` (initial model load SLA, default `3000` ms).

---

## 5. DuckDB Process Lock Error

**Symptom:**
```text
Error: failed to open DuckDB: IO Error: Could not set lock on file "~/.faradaiwire/wire.duckdb"
```

**Diagnosis & Fix:**
DuckDB requires exclusive single-process access to its file store (`$FARADAI_WIRE_HOME/wire.duckdb`). For live verification while the daemon runs, query `GET http://127.0.0.1:19415/admin/audit/verify` or pass `faradaiwire audit verify --jsonl ~/.faradaiwire/logs/faradai_audit.jsonl`.
1. Check if a zombie background `faradaiwire` process is running:
   ```bash
   pgrep -fl faradaiwire
   ```
2. Kill any lingering processes: `pkill -9 faradaiwire`
3. Delete stale lock files if the system crashed: `rm -f ~/.faradaiwire/.faradaiwire.lock`

