# Deployment Guide

## Prerequisites

- Linux VPS (Ubuntu 20.04+)
- Python 3.10+
- MITRE CALDERA v5.x running
- Caddy or nginx for HTTPS

## Step 1 — Clone & Install

```bash
git clone https://github.com/Soul309/caldera-mcp-server
cd caldera-mcp-server
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Step 2 — Configure

```bash
cp .env.example .env
nano .env
```

Set your CALDERA URL and API key:
```env
CALDERA_URL=http://127.0.0.1:8888
CALDERA_API_KEY=your-api-key-here
MCP_HOST=127.0.0.1
MCP_PORT=8891
```

## Step 3 — Run as systemd Service

```bash
cat > /etc/systemd/system/caldera-mcp.service << EOF
[Unit]
Description=CALDERA MCP Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/caldera-mcp
EnvironmentFile=/opt/caldera-mcp/.env
ExecStart=/opt/caldera-mcp/venv/bin/python src/caldera_mcp_server.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now caldera-mcp
```

## Step 4 — Expose via Caddy (HTTPS + Auth)

Generate a bearer token:
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

Add to `/etc/caddy/Caddyfile`:
```
caldera-mcp.your-domain.com {
    @unauthorized {
        not header Authorization "Bearer YOUR_TOKEN_HERE"
    }
    handle @unauthorized {
        respond "Unauthorized" 401
    }
    handle /mcp* {
        reverse_proxy 127.0.0.1:8891 {
            flush_interval -1
        }
    }
    handle {
        respond "Not Found" 404
    }
}
```

```bash
systemctl reload caddy
```

## Step 5 — Verify

```bash
# Health check (no auth - should 401)
curl https://caldera-mcp.your-domain.com/mcp

# Initialize MCP (with auth)
curl -X POST https://caldera-mcp.your-domain.com/mcp \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}'
```

## Step 6 — Connect IBM watsonx Orchestrate

1. Go to **Tools → MCP Servers → Add MCP Server**
2. URL: `https://caldera-mcp.your-domain.com/mcp`
3. Auth: Bearer Token → paste your token
4. Click **Connect**
5. All 25 tools are auto-discovered
