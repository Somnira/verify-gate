# Changelog

## 0.1.0 (2026-12-26)

- Initial MIT open-source release extracted from `ai-dev-team` stateless verification gates.
- Added `vgate` CLI (`detect`, `scan`, `review`, `validate-rules`) with zero `.team/` state writes.
- Added `vgate-mcp` stdio server using `modelcontextprotocol/python-sdk` v2 (`MCPServer` + `Skills` SEP-2640).
- Added built-in `TestWeakeningScanner`, `SecretScanner`, 4 starter Python pitfall rules, `--rules-dir` loader, and `entry_points("vgate.scanners")` plugin discovery.
- Added GitHub Actions CI matrix (Python 3.11–3.13), `server.json` MCP Registry metadata, and `docs/demo.png`.
