# caldera-mcp-server

> 🔴 Lightweight MCP server for MITRE CALDERA — AI-driven adversary emulation via IBM watsonx Orchestrate or any MCP-compatible AI assistant.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://python.org)
[![CALDERA](https://img.shields.io/badge/CALDERA-v5.3.0-red)](https://github.com/apache/caldera)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP-green)](https://modelcontextprotocol.io)

---

## What Is This?

This is a **standalone MCP (Model Context Protocol) server** that exposes [MITRE CALDERA's](https://github.com/apache/caldera) REST API v2 as **25 structured tools** for use with any MCP-compatible AI assistant.

It bridges the gap between AI reasoning (Orchestrate, Claude, GPT, etc.) and adversary emulation execution (CALDERA), enabling fully AI-driven red team operations.

```
IBM watsonx Orchestrate / Claude / GPT
              ↓  HTTPS + Bearer Token (MCP)
      caldera-mcp-server  ←── this repo
              ↓  REST API v2
       MITRE CALDERA v5.x
              ↓  Agent beacon
     Sandcat Agent on Lab Endpoint
```

---

## Why This Exists

| | Existing Solutions | This Project |
|--|-------------------|--------------|
| `mitre/mcp` plugin | Requires spacy, dspy, mlflow (~2GB) | ~5MB — just fastmcp + requests |
| Transport | stdio only | **Streamable HTTP** (remote-ready) |
| CALDERA v5 support | Partial | ✅ Full REST API v2 |
| Write tools | ❌ None | ✅ 15 write tools |
| Clean output decoding | ❌ Raw bytes | ✅ stdout/stderr/exit_code |
| Standalone service | ❌ Internal plugin | ✅ Runs independently |
| IBM watsonx Orchestrate | ❌ Not tested | ✅ Validated |

---

## Tools (25 Total)

### 🔍 Read Tools (10)
| Tool | Description |
|------|-------------|
| `caldera_health` | Check CALDERA availability |
| `list_caldera_agents` | List registered agents |
| `list_caldera_abilities` | List ATT&CK abilities (filterable by tactic/technique) |
| `get_caldera_ability` | Get ability details by ID |
| `list_caldera_adversaries` | List adversary profiles |
| `get_caldera_adversary` | Get adversary details by ID |
| `list_caldera_operations` | List all operations |
| `get_caldera_operation` | Get operation details |
| `get_caldera_operation_report` | Get full report with clean stdout/stderr/exit_code |
| `get_attack_technique_mapping` | ATT&CK technique → ability mapping |

### ✍️ Write Tools (15)
| Tool | Description |
|------|-------------|
| `create_operation` | Start adversary emulation operation |
| `update_operation` | Pause / resume / stop operation |
| `delete_operation` | Delete operation and results |
| `create_adversary` | Build custom adversary profile |
| `update_adversary` | Modify existing adversary |
| `delete_adversary` | Remove adversary profile |
| `create_ability` | Define custom ATT&CK technique |
| `delete_ability` | Remove custom ability |
| `update_agent` | Reconfigure a registered agent |
| `kill_agent` | Terminate agent on endpoint |
| `get_operation_links` | Get execution chain with clean output |
| `generate_agent_deploy_command` | Generate agent one-liner for lab endpoint |
| `list_caldera_planners` | List available operation planners |
| `list_caldera_sources` | List available fact sources |
| `get_operation_facts` | Get facts discovered during operation |

---

## Quick Start

### Option 1 — Docker Compose (Recommended)

```bash
git clone https://github.com/Soul309/caldera-mcp-server
cd caldera-mcp-server
cp .env.example .env
# Edit .env with your CALDERA API key
docker compose up -d
```

### Option 2 — Manual

```bash
git clone https://github.com/Soul309/caldera-mcp-server
cd caldera-mcp-server
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your CALDERA URL and API key
python src/caldera_mcp_server.py
```

---

## Configuration

Edit `.env`:

```env
CALDERA_URL=http://127.0.0.1:8888
CALDERA_API_KEY=your-caldera-api-key
MCP_HOST=127.0.0.1
MCP_PORT=8891
REQUEST_TIMEOUT=15
LOG_FILE=/var/log/caldera-mcp.log
```

---

## Connecting to IBM watsonx Orchestrate

1. Go to **Tools → MCP Servers → Add MCP Server**
2. Set endpoint URL: `https://your-server/mcp`
3. Set auth type: **Bearer Token**
4. Paste your bearer token
5. Click **Connect** — Orchestrate discovers all 25 tools automatically

See [docs/deployment/phase-6-orchestrate.md](docs/deployment/phase-6-orchestrate.md) for full setup guide.

---

## Securing the Endpoint

Use a reverse proxy (Caddy, nginx) with bearer token authentication:

```
# Caddy example
your-domain.com {
    @unauthorized {
        not header Authorization "Bearer YOUR_TOKEN"
    }
    handle @unauthorized {
        respond "Unauthorized" 401
    }
    handle /mcp* {
        reverse_proxy 127.0.0.1:8891 {
            flush_interval -1
        }
    }
}
```

---

## Example AI Workflows

**"Run a discovery operation on my lab"**
```
1. list_caldera_agents()                          → find agent PAW
2. list_caldera_adversaries()                     → find Discovery adversary
3. create_operation(name="Lab-Discovery", ...)    → start operation
4. get_caldera_operation_report(operation_id)     → get clean results
```

**"Simulate APT29 lateral movement"**
```
1. list_caldera_adversaries()                     → find APT29 profile (emu plugin)
2. list_caldera_agents()                          → find target agents
3. create_operation(adversary_id="apt29-id", ...) → run campaign
4. get_operation_links(operation_id)              → see what executed
```

---

## Requirements

- Python 3.10+
- MITRE CALDERA v5.x running and accessible
- `fastmcp>=4.0.0`
- `requests>=2.31.0`

---

## Tested With

- ✅ MITRE CALDERA v5.3.0
- ✅ IBM watsonx Orchestrate (Cloud)
- ✅ FastMCP v4.2.10
- ✅ Ubuntu 24.04 LTS
- ✅ Caddy v2.11.9 (reverse proxy)

---

## Project Structure

```
caldera-mcp-server/
├── src/
│   └── caldera_mcp_server.py     ← Main MCP server (25 tools)
├── docs/
│   ├── deployment/               ← Step-by-step deployment guides
│   ├── architecture/             ← System design & diagrams
│   └── operations/               ← How to run operations
├── docker-compose.yml            ← Full stack deployment
├── Dockerfile                    ← MCP server container
├── requirements.txt
├── .env.example
└── README.md
```

---

## Roadmap

- [ ] Phase D — Security hardening (non-root, rate limiting, IP allowlist)
- [ ] Phase E — Detection gap analysis tools
- [ ] Phase F — AI enhancement (plan from threat actor, ATT&CK Navigator export)
- [ ] PyPI package (`pip install caldera-mcp-server`)
- [ ] GitHub Actions CI

---

## License

MIT — free to use, modify, and distribute.

---

## Author

**Soul309** — Security researcher  
Repos: [Detection-Diaries](https://github.com/Soul309/Detection-Diaries) | [Detection_Rules](https://github.com/Soul309/Detection_Rules)
