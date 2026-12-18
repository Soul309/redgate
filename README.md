# REDGATE

> **The gap between AI assistants and adversary emulation has been open for too long. REDGATE closes it.**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue)](https://python.org)
[![CALDERA](https://img.shields.io/badge/CALDERA-v5.3.0-red)](https://github.com/apache/caldera)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP-green)](https://modelcontextprotocol.io)
[![Tools](https://img.shields.io/badge/MCP%20Tools-25-orange)](docs/mcp-tools-reference.md)

---

## What Is REDGATE?

REDGATE is a **lightweight MCP (Model Context Protocol) bridge** between any AI assistant and MITRE CALDERA — the gold standard for adversary emulation.

Before REDGATE, there was no way to connect an AI assistant directly to CALDERA. You had to manually pick techniques, build adversary profiles, launch operations, and decode results yourself.

**REDGATE eliminates all of that.**

```
You:         "Simulate APT29 lateral movement on my lab"
              ↓
REDGATE:     bridges the command to CALDERA
              ↓
CALDERA:     builds the adversary, selects techniques, executes
              ↓
You:         get clean results — stdout, stderr, exit codes
```

---

![Architecture](docs/architecture/architecture.svg)

---

## What Can You Do With It?

### Simulate Any Adversary Behavior
Tell the AI what threat actor or scenario you want to emulate. It picks the techniques from **2,072 ATT&CK abilities**, builds the adversary profile, and runs the operation against your lab agents — all from a single prompt.

### Run Custom Commands On The Fly
Don't want a pre-built technique? Just describe what you want. The AI uses `create_ability` to build a custom command from scratch, wraps it in an adversary profile, and executes it on your target.

```
"Find all .env files on the target"
→ AI builds: find / -name ".env" 2>/dev/null
→ Runs it on the agent
→ Returns every .env file found with contents
```

### Full ATT&CK Kill Chain Coverage

| Phase | Examples |
|-------|---------|
| 🔍 Reconnaissance | Network scan, ARP sweep, SSH known_hosts |
| 🔎 Discovery | Users, processes, services, env files, kernel info |
| 🏃 Execution | Any shell command, script, or binary |
| 🪝 Persistence | Cron jobs, SSH key injection, systemd units |
| 🔑 Credential Access | /etc/shadow, SSH keys, .env files, browser creds |
| 🚀 Privilege Escalation | SUID hunting, sudo misconfigs, capability abuse |
| 🌐 Lateral Movement | SSH pivoting, known_hosts reuse, token reuse |
| 📤 Exfiltration | File staging, archive & compress, data out |
| 🧹 Defense Evasion | Clear logs, history wipe, timestomping |
| 💣 Impact | File deletion, service disruption, resource exhaustion |

---

## Why REDGATE Exists

| | Before REDGATE | With REDGATE |
|--|----------------|--------------|
| **Technique selection** | Manual — browse CALDERA UI | AI picks from 2,072 techniques |
| **Custom commands** | Write YAML ability files by hand | Describe it in plain English |
| **Operation results** | Raw bytes, manual decoding | Clean stdout/stderr/exit_code |
| **Adversary profiles** | Built manually in UI | AI builds them on the fly |
| **Speed** | Minutes per operation | Seconds |
| **Existing MCP solutions** | Heavy ML deps (~2GB), internal plugin only | 5MB, standalone, remote-ready |

---

## Tools (25 Total)

### 🔍 Read Tools (10)
| Tool | Description |
|------|-------------|
| `caldera_health` | Check CALDERA availability |
| `list_caldera_agents` | List registered agents and their status |
| `list_caldera_abilities` | List ATT&CK abilities — filter by tactic or technique ID |
| `get_caldera_ability` | Get full details of one ability |
| `list_caldera_adversaries` | List all adversary profiles |
| `get_caldera_adversary` | Get full adversary profile details |
| `list_caldera_operations` | List all operations and their state |
| `get_caldera_operation` | Get full operation details |
| `get_caldera_operation_report` | Full report — clean stdout/stderr/exit_code per technique |
| `get_attack_technique_mapping` | Map ATT&CK technique IDs to available abilities |

### ✍️ Write Tools (15)
| Tool | Description |
|------|-------------|
| `create_operation` | Start an adversary emulation operation |
| `update_operation` | Pause / resume / stop an operation |
| `delete_operation` | Delete operation and results |
| `create_adversary` | Build a custom adversary profile |
| `update_adversary` | Modify an existing adversary |
| `delete_adversary` | Remove an adversary profile |
| `create_ability` | Define a **custom command** as an ATT&CK technique |
| `delete_ability` | Remove a custom ability |
| `update_agent` | Reconfigure a live agent |
| `kill_agent` | Terminate an agent on its endpoint |
| `get_operation_links` | Execution chain with clean decoded output |
| `generate_agent_deploy_command` | One-liner to deploy Sandcat on any lab endpoint |
| `list_caldera_planners` | List available operation planners |
| `list_caldera_sources` | List available fact sources |
| `get_operation_facts` | Get all facts discovered during an operation |

---

## Quick Start

### Option 1 — Docker Compose (Recommended)

```bash
git clone https://github.com/Soul309/redgate
cd redgate
cp .env.example .env
# Edit .env with your CALDERA URL and API key
docker compose up -d
```

### Option 2 — Manual

```bash
git clone https://github.com/Soul309/redgate
cd redgate
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit .env
python src/caldera_mcp_server.py
```

---

## Configuration

```env
CALDERA_URL=http://127.0.0.1:8888
CALDERA_API_KEY=your-caldera-api-key
MCP_HOST=127.0.0.1
MCP_PORT=8891
REQUEST_TIMEOUT=15
LOG_FILE=/var/log/caldera-mcp.log
```

---

## Securing the Endpoint

Use Caddy as a reverse proxy with bearer token auth:

```
your-domain.com {
    @unauthorized {
        not header Authorization "Bearer YOUR_SECRET_TOKEN"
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

## Connecting to IBM watsonx Orchestrate

1. Go to **Tools → MCP Servers → Add MCP Server**
2. URL: `https://your-domain.com/mcp`
3. Auth: **Bearer Token**
4. Paste your token
5. Click **Connect** — all 25 tools are auto-discovered

Works with any MCP-compatible AI: IBM watsonx Orchestrate, Claude, GPT, and more.

---

## Requirements

- Python 3.10+
- MITRE CALDERA v5.x
- `fastmcp>=4.0.0`
- `requests>=2.31.0`

---

## Tested With

- ✅ MITRE CALDERA v5.3.0
- ✅ IBM watsonx Orchestrate (Cloud)
- ✅ FastMCP v4.2.10
- ✅ Ubuntu 24.04 LTS
- ✅ Caddy v2.11.9

---

## Project Structure

```
redgate/
├── src/
│   └── caldera_mcp_server.py     ← 25-tool MCP server
├── docs/
│   ├── architecture/             ← System design & diagrams
│   ├── deployment/               ← Step-by-step deployment guide
│   └── mcp-tools-reference.md   ← All 25 tools documented
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── .env.example
├── CONTRIBUTING.md
└── README.md
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) — contributions welcome, especially:
- Detection gap analysis tools
- ATT&CK Navigator JSON export
- CTI report → adversary pipeline

---

## License

MIT — free to use, modify, and distribute.

---

## Author

**Soul309** — Security Researcher  
Repos: [Detection-Diaries](https://github.com/Soul309/Detection-Diaries) | [Detection_Rules](https://github.com/Soul309/Detection_Rules)
