# System Architecture

## Overview

```
┌─────────────────────────────────────────────────────────┐
│              IBM watsonx Orchestrate (Cloud)             │
│         (AI reasoning, tool selection, planning)         │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTPS + Bearer Token
                       │ MCP Streamable HTTP
                       ▼
┌─────────────────────────────────────────────────────────┐
│                  Caddy Reverse Proxy                     │
│         caldera-mcp.your-domain.com:8443                 │
│              (TLS termination, auth gate)                │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTP (internal)
                       ▼
┌─────────────────────────────────────────────────────────┐
│              caldera-mcp-server (this repo)              │
│                   127.0.0.1:8891                         │
│                    25 MCP tools                          │
└──────────────────────┬──────────────────────────────────┘
                       │ REST API v2
                       ▼
┌─────────────────────────────────────────────────────────┐
│              MITRE CALDERA v5.3.0                        │
│                   127.0.0.1:8890                         │
│         (operation engine, plugin host)                  │
└──────────────────────┬──────────────────────────────────┘
                       │ HTTP agent beacon
                       ▼
┌─────────────────────────────────────────────────────────┐
│           Sandcat Agents on Lab Endpoints                │
│        (Linux / Windows / macOS targets)                 │
└─────────────────────────────────────────────────────────┘
```

## Component Roles

| Component | Role | Location |
|-----------|------|----------|
| **Orchestrate** | AI reasoning, tool selection, result analysis | IBM Cloud |
| **Caddy** | TLS, bearer token auth, reverse proxy | VPS public |
| **caldera-mcp-server** | MCP protocol, tool definitions, API translation | VPS internal |
| **CALDERA** | Operation engine, agent management, technique execution | VPS internal |
| **Sandcat agents** | Technique execution on target endpoints | Lab endpoints |

## Port Map

| Port | Service | Bind | Public |
|------|---------|------|--------|
| 443 | Caddy HTTPS | 0.0.0.0 | ✅ |
| 8443 | Caddy MCP HTTPS | 0.0.0.0 | ✅ |
| 8890 | CALDERA REST API | 127.0.0.1 | ❌ |
| 8891 | MCP Server | 127.0.0.1 | ❌ |
| 7010 | CALDERA TCP contact | 127.0.0.1 | ❌ |
| 7012 | CALDERA WebSocket | 127.0.0.1 | ❌ |

## Security Model

- CALDERA admin API is **never exposed publicly**
- MCP endpoint requires **bearer token** on every request
- TLS is **automatic** via Caddy + Let's Encrypt
- Agents communicate via **dedicated beacon subdomain**
