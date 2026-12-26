# verify-gate

**Deterministic verification gate CLI + MCP/Skill server for AI coding agents.**

Catch AI coding failure modes *before* they land in your repo — zero background daemon, zero database, zero `.team/` clutter:

- **Anti-Test-Weakening Gate (`blocker`)**: Blocks diffs that delete assertions, comment out assertions, or add `@pytest.mark.skip` / `it.skip` just to turn tests green.
- **Secret Leak Gate (`blocker` / `high`)**: Detects PEM private keys, AWS/GitHub/Slack/Google/Stripe keys and hardcoded passwords inside diff hunks (with masked snippets).
- **Rule-Pack Gate**: Ships 4 starter Python pitfall rules (MIT) and mounts external rule packs via `--rules-dir` or `VGATE_RULES_DIRS`, plus third-party scanners via `entry_points("vgate.scanners")`.
- **MCP Python SDK v2 Native**: Built on `MCPServer` + `Skills` extension (`mcp[skills]>=2.4.1,<3`) over `stdio`.

## Quickstart

```bash
# Install with uv (Python 3.11+)
uv venv && uv pip install -e ".[dev]"

# 1. Detect project stacks (read-only)
vgate detect --root .

# 2. Run deterministic gate on working tree changes
vgate review --root . --mode working --strict

# 3. Run on committed branch diff against main
vgate review --root . --mode committed --changed main --strict --format json

# 4. Mount external / Pro rule packs
vgate review --root . --mode working --rules-dir /path/to/pro-rules --strict
```

## Run as MCP Server (SDK v2 `MCPServer` + `Skills`)

```bash
# Start stdio MCP server
vgate-mcp

# Or inspect locally with MCP Inspector
uv run mcp dev src/verify_gate/mcp_server.py
```

Example MCP client config:

```json
{
  "mcpServers": {
    "verify-gate": {
      "command": "vgate-mcp"
    }
  }
}
```

## License

MIT — see [LICENSE](LICENSE).
