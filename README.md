# verify-gate

**Stop AI coding agents from deleting test assertions, adding `@pytest.mark.skip`, or committing hardcoded secrets before claiming a task is done.**

`verify-gate` is a zero-ops, deterministic verification gate **CLI + MCP Server + Agent Skill** built on **`modelcontextprotocol/python-sdk` v2 (`MCPServer` + `Skills`)**. It runs locally over `stdio`, writes zero state files into your repo, and fails closed with verifiable citations.

<!-- mcp-name: io.github.Somnira/verify-gate -->

![verify-gate terminal demo](docs/demo.png)

## Why `verify-gate`?

- **Catch "Fake Green" AI Edits (`blocker`)**: Inspects raw `git diff` hunks in test files and blocks deleted assertions (`TEST-ASSERT-DELETED`), commented-out assertions (`TEST-ASSERT-COMMENTED`), and newly added skips (`@pytest.mark.skip`, `it.skip`).
- **Secret Leak Guard (`blocker` / `high`)**: Scans added lines for PEM private keys, AWS/GitHub/Slack/Google/Stripe keys, and hardcoded credentials—masking matches in reports.
- **Deterministic Citation Gate**: Every finding carries an explicit citation (`SAST:...` or `pitfalls/<stack>.md#<ID>`); unverified findings cannot block.
- **Zero-Ops & Stateless**: Pure local `stdio` + read-only `git` (`--no-ext-diff --no-textconv`, `stdin=DEVNULL`). Never creates `.team/`, never requires a database or background daemon.
- **Built for MCP Python SDK 2.x**: Uses `from mcp.server import MCPServer` (`FastMCP` was removed in `mcp>=2`) and the native `Skills` extension (`SEP-2640`) so compatible clients discover `skill://verify-gate/SKILL.md` automatically.

---

## Install (Python 3.11+)

```bash
# Install with uv (recommended)
uv add verify-gate

# Or run directly / install as a global CLI tool
uv tool install verify-gate
```

For local development from source:

```bash
git clone https://github.com/Somnira/verify-gate.git
cd verify-gate
uv venv && uv pip install -e ".[dev]"
```

---

## CLI Usage (`vgate`)

```bash
# 1. Detect project tech stacks (read-only)
vgate detect --root .

# 2. Gate uncommitted working-tree edits (exits 1 if blocked)
vgate review --root . --mode working --strict

# 3. Gate committed branch changes against main with JSON output
vgate review --root . --mode committed --changed main --strict --format json

# 4. Mount external / custom rule packs
vgate review --root . --mode working --rules-dir ./my-rules --strict

# 5. Validate custom rule markdown files
vgate validate-rules --rules-dir ./my-rules
```

---

## MCP Server Usage (`vgate-mcp`)

> **SDK v2 & stdio Note:** Built on `mcp[skills]>=2.4.1,<3` (`MCPServer`, not `FastMCP`). Never writes logs to `stdout` (all diagnostics go to `stderr` so JSON-RPC over `stdio` stays intact).

Add to your MCP client config (Claude Code, Cursor, Antigravity, Codex, etc.):

```json
{
  "mcpServers": {
    "verify-gate": {
      "command": "vgate-mcp"
    }
  }
}
```

Or inspect locally with MCP Inspector:

```bash
uv run mcp dev src/verify_gate/mcp_server.py
```

### Exposed MCP Tools & Skill Resource

| Type | Name / URI | Description |
|---|---|---|
| Tool | `detect_stack(root)` | Read-only stack detection (`python`, `react`, `vue3`, `springboot`, `agent`, etc.) |
| Tool | `scan_diff(root, mode, changed, stacks, rules_dirs)` | Deterministic diff-hunk scan returning structured candidates |
| Tool | `review_diff(root, mode, changed, stacks, rules_dirs)` | Full verification gates returning `verdict` (`passed` \| `with_fixes` \| `blocked`) |
| Skill | `skill://verify-gate/SKILL.md` | Agent workflow rules enforcing pre-delivery gating and zero self-dismissal |

---

## Extending with Custom or Pro Rule Packs (Zero-Ops, BYOK)

The MIT core ships 4 starter Python rules (`PY-0008`–`PY-0011`) plus the built-in anti-test-weakening and secret scanners. You can mount additional domain rule packs or custom scanners without modifying core code:

1. **Markdown Rule Packs (`--rules-dir` / `VGATE_RULES_DIRS`)**: Follow [the rule schema](src/verify_gate/rules/_schema.md) to load stack-specific pitfall libraries (`springboot`, `mysql`, `redis`, `react`, `vue3`, `agent`, `security-audit`, etc.).
2. **Python Scanner Plugins (`entry_points`)**: Implement `BaseScanner` (`verify_gate.scanners.base`) and register under `[project.entry-points."vgate.scanners"]`.

*(Curated **Pro Rule Packs & CI Presets**—covering multi-stack production pitfalls, Agent security/reliability rules, and pre-built GitHub Actions templates—are packaged separately as zero-ops offline downloads.)*

---

## License

MIT — see [LICENSE](LICENSE).
