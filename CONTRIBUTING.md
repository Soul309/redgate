# Contributing to caldera-mcp-server

Thanks for your interest in contributing! This project fills a real gap in the security community — a lightweight, production-ready MCP bridge for MITRE CALDERA.

---

## Ways to Contribute

### 🐛 Bug Reports
Open an issue with:
- CALDERA version
- FastMCP version
- Python version
- Steps to reproduce
- Expected vs actual behavior

### 💡 Feature Requests
Open an issue describing:
- The use case
- Which CALDERA API endpoint it would use
- Expected MCP tool input/output

### 🔧 Pull Requests

1. Fork the repo
2. Create a branch: `git checkout -b feature/your-feature`
3. Make your changes
4. Test against a live CALDERA instance
5. Submit a PR with a clear description

---

## Adding a New Tool

Each tool follows this pattern:

```python
@mcp.tool()
def your_tool_name(param: str) -> dict:
    """
    Clear description of what this tool does.
    Used by AI to decide when to call it.

    Args:
        param: Description of the parameter.
    """
    try:
        result = _caldera_get("/your/endpoint")
        return {"status": "ok", "data": result}
    except Exception as e:
        return {"error": str(e)}
```

Rules:
- Always return a `dict`
- Always handle exceptions and return `{"error": str(e)}`
- Use `_caldera_get`, `_caldera_post`, `_caldera_patch`, `_caldera_delete` helpers
- Write a clear docstring — the AI uses it to decide when to call the tool
- Log important actions with `log.info()`

---

## Priority Contributions Wanted

| Area | What's Needed |
|------|--------------|
| **Detection gap analysis** | Tool that compares executed techniques vs SIEM alerts |
| **ATT&CK Navigator export** | Export operation results as Navigator layer JSON |
| **Objective management** | CRUD tools for CALDERA objectives |
| **Fact management** | Tools to seed/read operation facts |
| **Agent filtering** | Filter agents by platform, group, privilege |
| **Docker improvements** | Health checks, multi-arch builds |
| **Tests** | pytest suite against a mock CALDERA API |

---

## Code Style

- Python 3.10+
- No external deps beyond `fastmcp` and `requests`
- Keep it lightweight — no ML, no heavy frameworks
- Type hints on all function signatures

---

## Questions?

Open an issue or start a discussion on GitHub.
