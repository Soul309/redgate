# Roadmap

## ✅ Completed

- **Phase A** — 25 MCP tools (10 read + 15 write)
- **Phase B** — CALDERA plugins (atomic 2072 techniques, emu APT plans, sandcat agents)
- **Phase C** — Agent infrastructure (Sandcat Linux/Windows/Mac builds, beacon endpoint)
- Self-test validated on live VPS

## 🔜 Planned

### Phase D — Security Hardening
- Run CALDERA as dedicated non-root user
- Rate limiting on MCP endpoint
- IP allowlist for CALDERA UI
- Secrets management (vault integration)

### Phase E — Detection Validation Pipeline
- `get_detection_gaps` tool — compare executed vs detected techniques
- ATT&CK Navigator JSON export
- SIEM webhook integration (Splunk/Elastic)
- Operation timeline export

### Phase F — AI Enhancement Tools
- `plan_operation_from_threat_actor` — "Simulate APT29" → full operation
- `get_technique_recommendations` — given a tactic, suggest best techniques
- `analyze_operation_gaps` — AI-driven gap analysis
- `build_adversary_from_cti` — CTI report → adversary profile

### Packaging
- `pip install caldera-mcp-server`
- PyPI publish
- GitHub Actions CI/CD
