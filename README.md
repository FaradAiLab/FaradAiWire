# FaradAiWire 🛡️

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.25+-00ADD8.svg)](go.mod)
[![Architecture: Open Core PEP](https://img.shields.io/badge/Architecture-Open_Core_PEP-success.svg)](#-open-core--enterprise-edition-fawee)

FaradAiWire is a lightweight, zero-trust security gateway for AI agents, specifically protecting against Model Context Protocol (MCP) threats, prompt injection, sensitive data leakage, and malicious agent skills.

Designed for enterprise and developer workflows, it acts as a high-performance Policy Enforcement Point (PEP) between AI agents (Claude Code, Cursor, Copilot, custom LLM runners) and upstream MCP servers.

---

## 🏗️ Architecture

FaradAiWire implements strict physical port segregation, dual-transport proxying (SSE & Stdio), and an adaptive security filter pipeline.

```mermaid
graph TD
    subgraph Client Layer
        Agent[AI Agent / IDE Client]
    end

    subgraph FaradAiWire PEP [Single-Tenant Daemon]
        subgraph Ports
            P1["Port 19410: Ingress Proxy (Fail-Closed Bearer Auth)"]
            P2["Port 19415: Admin Console & Embedded UI"]
        end

        subgraph Core Engine
            Router[Adaptive Fast/Deep Path Router]
            Pipeline[Security Filter Pipeline]
            Telemetry[Embedded DuckDB Analytics & Audit Trail]
        end
    end

    subgraph Upstream Targets
        RemoteMCP["Remote MCP Servers (HTTP / SSE)"]
        StdioMCP["Local MCP Subprocesses (Sanitized Stdio)"]
    end

    Agent -->|Bearer Token / JSON-RPC| P1
    Operator[Admin / Browser] -->|Dashboard / REST API| P2
    P1 --> Router
    Router -->|Fast Path: Prefill, RateLimit, LoopProtection, Schema, DLP| Pipeline
    Router -->|Deep Path: + AI Guard Injection Scanner, HITL| Pipeline
    Pipeline -->|Tamper-evident log| Telemetry
    Pipeline -->|SSRF-Safe Dial| RemoteMCP
    Pipeline -->|Process Group Isolation| StdioMCP
```

---

## ⚡ Quick Start (Native Installation)

FaradAiWire runs as a lightweight, single-tenant native background daemon on developer workstations with zero virtualization overhead.

### 🍎 macOS & Linux (Homebrew Cask - Recommended)
```bash
brew tap FaradAiLab/tap
brew install --cask faradaiwire

# Run in foreground:
faradaiwire run

# Or adopt your AI IDEs (auto-starts the gateway in the background on connect):
faradaiwire adopt
```

### 🐧 Linux & macOS (Single-Command Shell)
```bash
curl -fsSL https://raw.githubusercontent.com/FaradAiLab/FaradAiWire/main/install.sh | sh
faradaiwire run
```

### 🪟 Windows (PowerShell)
```powershell
irm https://raw.githubusercontent.com/FaradAiLab/FaradAiWire/main/install.ps1 | iex
faradaiwire run
```

### 🐳 Docker (Containerized Security Gateway)
```bash
docker run -d --name faradaiwire -p 127.0.0.1:19410:19410 -p 127.0.0.1:19415:19415 -v faradaiwire_data:/data ghcr.io/faradailab/faradaiwire:latest

# Retrieve your Bootstrap Master Key & Magic Link:
docker exec faradaiwire faradaiwire token
```
*For Docker Compose (including the optional `--profile guard` sidecar) and local source builds (`docker-compose.build.yml`), see [deploy/docker/README.md](deploy/docker/README.md). If you map a custom host port for the Admin Console (e.g. `19425:19415` in Compose), pass `--port 19425` so the Magic Link matches your host port.*

### 🛠️ Build from Source (Go 1.25+)
```bash
git clone https://github.com/FaradAiLab/FaradAiWire.git
cd FaradAiWire
make run
```
*Auto-initializes `~/.faradaiwire/config.yaml` if missing (pass `CONFIG_FILE=./config.yaml` to override), compiles the binary with embedded DuckDB telemetry, and binds Ingress to `http://127.0.0.1:19410` and the Admin UI to `http://127.0.0.1:19415/admin/dashboard`.*

For fast developer iterations without building the binary:
```bash
make dev
```

---

## 🛡️ AI Guard (Deep-Path Prompt Injection Protection)

Out of the box, FaradAiWire inspects tool traffic with **sub-millisecond static heuristics & regex (<1ms)**. 
To elevate defense against complex zero-day indirect prompt injections and jailbreaks using a local **AI Guard** model (via FaradAiGuard):

1. **Start your preferred local inference engine:**
   - **Docker Sidecar (FaradAiGuard):**
     ```bash
     docker run -d -p 8088:8088 ghcr.io/faradailab/farad-ai-guard:qwen3guard
     ```
   - **Local Ollama:**
     ```bash
     ollama run hf.co/faradailab/guard-qwen3guard
     ```

2. **Diagnose and link in one command:**
   ```bash
   faradaiwire doctor
   ```
   *Farad Ai automatically discovers local engines on your host. You can also test and link them with one click in the Web Console at `http://localhost:19415/admin/dashboard`.*

---

## 🔌 Port Mapping & Segregation

| Port | Service | Endpoints | Authentication |
| :--- | :--- | :--- | :--- |
| **19410** | **Proxy Ingress** | `/sse/{profile}`, `/mcp/{profile}`, `/sse/{profile}/{tool_source}`, `/mcp/{profile}/{tool_source}` | Fail-closed (`Agent` API key via `Authorization: Bearer` only; `Admin` keys rejected with `403 INGRESS_ROLE_REQUIRED`) |
| **19415** | **Admin Console** | `/admin/dashboard`, `/admin/status`, REST APIs | Loopback standalone or `Admin` key from `keys/api_keys.json` (`faradaiwire token [--rotate]`; `Agent` keys rejected with `403 ADMIN_ROLE_REQUIRED`) |

---

## ⚙️ Environment Variables

FaradAiWire can be configured via `config.yaml` or overridden through environment variables. See [.env.example](.env.example) for a quick starter template.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AGENT_API_KEY` | *(None)* | Optional client-side MCP Ingress Bearer token override for `faradaiwire connect` (scrubbed from child MCP subprocesses). |
| `ADMIN_API_KEY` | *(None)* | Optional client-side Admin Bearer token for remote HTTPS CLI commands (`faradaiwire adopt`, `faradaiwire export`, `faradaiwire guard`). Server Admin auth uses `keys/api_keys.json` exclusively (`faradaiwire token [--rotate]`). |
| `GATEWAY_ID` | *(Empty)* | Optional unique node identifier recorded in audit telemetry when set. |
| `FARADAI_WIRE_HOST` | `127.0.0.1` | Network interface to bind the proxy ingress listener (`0.0.0.0` for containers). |
| `FARADAI_WIRE_ADMIN_HOST` | `127.0.0.1` | Network interface to bind the Admin Console listener (defaults to strict loopback). |
| `FARADAI_WIRE_HOME` | `~/.faradaiwire` | Data directory for runtime state, keys, and DuckDB analytics. |
| `FARADAI_WIRE_ALLOW_LOCAL_TARGETS` | `false` | Set to `true` to allow upstream MCP targets on loopback/private IPs. |
| `FARADAI_WIRE_ALLOW_STDIO` | `true` | Set to `false` in containers to disable local stdio subprocesses and relax local SSRF checks for Docker networking. |
| `FARADAI_WIRE_ENV` | `production` | Set to `development` to allow local SSRF targets (for verbose logs set `FARADAI_WIRE_LOG_LEVEL=debug`). |
| `FARADAI_WIRE_DISABLE_PROCESS_LOCK` | `false` | Set to `true` only in CI/testing to bypass flock single-instance guard. |

---

## 📋 API Contracts & OpenAPI Specification

The complete OpenAPI 3.1 contract for the FaradAiWire Open Core Admin and Ingress APIs is maintained in:
👉 [api/openapi.yaml](api/openapi.yaml)

You can inspect or test endpoints directly via your preferred OpenAPI tool (e.g. Swagger UI, Postman, or scalar).

---

## 🧪 Testing & Verification

Run the comprehensive test suite:
```bash
make test
```

Scan downloaded AI agent skills, multi-skill packs, or remote Git repositories (incl. `--list-rules`, clustered v2 `--json`, and `--format sarif`):
```bash
./faradaiwire skill-audit /path/to/skill-folder
./faradaiwire skill-audit --list-rules
```

---

## 🤝 Community & Contributing

Contributions are warmly welcomed! Please read our [Contributing Guide](.github/CONTRIBUTING.md) to get started.

- **Security Disclosures:** Please report vulnerabilities privately via our [Security Policy](SECURITY.md) instead of opening a public issue.

All contributions adhere to the **Developer Certificate of Origin (DCO)** via Git sign-off:
```bash
git commit -s -m "feat(dlp): your clear commit message"
```

---

## 🏢 Open Core & Enterprise Edition (FAWEE)

FaradAiWire follows a strict **Open Core Purity** model:
- **FaradAiWire Core (This Repository):** 100% open source under Apache 2.0. Single-tenant local Policy Enforcement Point (PEP), offline-first, zero egress.
- **FaradAiWire Enterprise Edition (FAWEE):** Multi-tenant centralized fleet control plane, OPA policy distribution, corporate cluster gateways (`gateway-ee`), aggregated SIEM audit streaming, and compliance baselines (KVKK, GDPR, SOC-2).

---

## 📜 License & Trademarks

- **Code License:** FaradAiWire Core is licensed under the [Apache License, Version 2.0](LICENSE).
- **Trademarks:** The names "FaradAiWire", "Farad AI", "FAWEE", and project logos are protected marks. See [TRADEMARK.md](TRADEMARK.md) for usage guidelines.
