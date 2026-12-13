# Optional: read-only AI triage (Day 4)
Not needed for the core lab. Billing: runs on your Claude subscription login via Claude Code; no API key.
Order: add the Dynatrace MCP server with the READ-ONLY token -> `python audit_mcp_config.py <your Claude config>`
-> `python triage.py --pin` -> `python triage.py --check` -> `python triage.py --once "..."`.
Safeguards and the MCP-security mapping: `../docs/WORKBOOK.md` section 6.
Files: `triage.py` (guards), `mcp_agent.py` (generic wrapper), `rules_dynatrace.txt` (rules), `audit_mcp_config.py` (config scanner from the MCP Security Best Practices skill), `server.pin` (created by --pin).
