# verify-gate

**Stop AI coding agents from deleting test assertions, adding `@pytest.mark.skip`, or leaking hardcoded secrets before claiming a task is done.**

`verify-gate` is a zero-ops, deterministic verification gate **CLI + MCP Server + Agent Skill** built on **`modelcontextprotocol/python-sdk` v2 (`MCPServer` + `Skills`)**. It runs locally over `stdio`, writes zero state files into your repo, and currently ships starter rules for **Python** and **TypeScript/JS** (with custom/Pro rule packs loadable via `--rules-dir` or `.verify-gate.toml`).

<!-- mcp-name: io.github.Somnira/verify-gate -->

![verify-gate terminal demo](https://raw.githubusercontent.com/Somnira/verify-gate/main/docs/demo.png)

## Why `verify-gate`?

- **Catch "Fake Green" AI Edits (`blocker`)**: Inspects raw `git diff` hunks (and untracked working files) in test suites and blocks deleted assertions (`TEST-ASSERT-DELETED`), commented-out assertions (`TEST-ASSERT-COMMENTED`), and newly added skips (`@pytest.mark.skip`, `it.skip`), while avoiding false positives on legitimate helper extractions.
- **Secret Leak Guard (`blocker` / `high`)**: Scans added lines for PEM private keys, AWS/GitHub/Slack/Google/Stripe keys, and hardcoded credentials—masking matches in reports and ignoring obvious test placeholders.
- **Python + TypeScript Starter Rules**: Ships high-signal starter rules (`PY-0008`–`PY-0011` and `TS-0001`–`TS-0004`), plus deterministic `citation` verification so ungrounded findings cannot block.
- **Zero-Ops & Stateless**: Pure local `stdio` + read-only `git` (`--no-ext-diff --no-textconv`, `stdin=DEVNULL`). Never creates `.team/`, never requires a database or background daemon.
- **Built for MCP Python SDK 2.x**: Uses `from mcp.server import MCPServer` (`FastMCP` was removed in `mcp>=2`) and the native `Skills` extension (`SEP-2640`) so compatible clients discover `skill://verify-gate/SKILL.md` automatically.

---

## 30-Second Quickstart

### 1. Try the Reproducible Bad-AI-PR Demo (No Setup)

```bash
git clone https://github.com/Somnira/verify-gate.git && cd verify-gate
uv venv && uv pip install -e ".[dev]"
.venv/bin/python examples/broken-ai-pr/run_demo.py
```

### 2. Zero-Install CLI (`uvx` / `pip install mcp-verify-gate`)

```bash
# Detect project tech stacks (read-only)
uvx mcp-verify-gate detect --root .

# Gate uncommitted changes (including untracked files; exits 1 if blocked)
uvx mcp-verify-gate review --root . --mode working --strict

# Gate committed branch diff against main and export SARIF 2.1.0
uvx mcp-verify-gate review --root . --mode committed --changed main --format sarif --out verify-gate.sarif --strict

# Validate custom / Pro Markdown rules
uvx mcp-verify-gate rules check --rules-dir ./my-rules
```

### 3. Project Config (`.verify-gate.toml`)

Drop `.verify-gate.toml` at your repo root so CLI & MCP automatically load your rules and exclusions:

```toml
rules_dirs = ["./custom-rules"]
stacks = ["python", "typescript"]
include_builtin_rules = true
exclude_paths = ["examples/**"]
```

### 4. GitHub Action (PR Gate + SARIF Security Tab)

```yaml
- uses: Somnira/verify-gate@main
  with:
    mode: committed
    changed: origin/main
    sarif-file: verify-gate.sarif
```

### 5. Pre-Commit Hook (`.pre-commit-config.yaml`)

```yaml
repos:
  - repo: https://github.com/Somnira/verify-gate
    rev: v0.1.0
    hooks:
      - id: verify-gate
```

---

## MCP Server Usage (`mcp-verify-gate mcp` / `vgate-mcp`)

> **SDK v2 & stdio Note:** Published on PyPI as `mcp-verify-gate` (CLI entrypoints: `mcp-verify-gate`, `verify-gate`, `vgate`, `vgate-mcp`). Built on `mcp[skills]>=2.4.1,<3` (`MCPServer`, not `FastMCP`). Never writes logs to `stdout` (all diagnostics go to `stderr` so JSON-RPC over `stdio` stays intact).

Add to your MCP client config (Claude Code, Cursor, Antigravity, Codex, etc.):

```json
{
  "mcpServers": {
    "verify-gate": {
      "command": "uvx",
      "args": ["mcp-verify-gate", "mcp"]
    }
  }
}
```

Or inspect locally with MCP Inspector:

```bash
uv run mcp dev src/verify_gate/mcp_server.py
```

| Type | Name / URI | Description |
|---|---|---|
| Tool | `detect_stack(root)` | Read-only stack detection (`python`, `typescript`, `react`, `vue3`, `springboot`, `agent`, etc.) |
| Tool | `scan_diff(root, mode, changed, stacks, rules_dirs)` | Deterministic diff-hunk scan returning structured candidates |
| Tool | `review_diff(root, mode, changed, stacks, rules_dirs)` | Full verification gates returning `verdict` (`passed` \| `with_fixes` \| `blocked`) |
| Skill | `skill://verify-gate/SKILL.md` | Agent workflow rules enforcing pre-delivery gating and zero self-dismissal |

---

## Community (MIT) vs. Pro Rule Packs

The MIT core engine is complete and unrestricted; external rule packs plug straight in via `--rules-dir`, `.verify-gate.toml`, or `entry_points("vgate.scanners")`. See [the rule schema](https://github.com/Somnira/verify-gate/blob/main/src/verify_gate/rules/_schema.md) to author your own rules.

| Capability | Community Core (MIT) | Pro Rule Packs & CI Presets (One-Time Buyout) |
|---|---|---|
| Core CLI, MCP v2 (`MCPServer` + `Skills`), Git Diff Anchoring | Included | Uses same MIT engine |
| Anti-Test-Weakening & Secret Leak Gates | Included | Included |
| Starter Rules (`python.md`, `typescript.md` — 8 rules) | Included | Included |
| Multi-Stack Production Rules (Spring Boot, MySQL, Redis, React, Vue 3, AI Agent/LLM, Security Audit — 50+ rules) | Bring your own (`--rules-dir`) | Curated offline pack + test fixtures |
| Turnkey PR / GitLab CI Templates & Team Baseline Presets | DIY | Ready-to-copy presets |

*(Pro Rule Packs are distributed as zero-ops offline downloads—coming soon for one-time purchase.)*

---

## License

MIT — see [LICENSE](https://github.com/Somnira/verify-gate/blob/main/LICENSE).
