"""In-memory MCP Python SDK v2 tests for MCPServer tools and Skills extension."""

from __future__ import annotations

import subprocess
from pathlib import Path

import anyio
from mcp import Client

from verify_gate.mcp_server import mcp


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        text=True,
    )


def test_mcp_server_tools_and_skills_in_memory(tmp_path: Path):
    repo = tmp_path / "mcp_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "pyproject.toml").write_text("[project]\nname='mcp_repo'\n", encoding="utf-8")
    (repo / "test_demo.py").write_text("def test_x():\n    assert 2 + 2 == 4\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    # Intentionally weaken test in working tree
    (repo / "test_demo.py").write_text("def test_x():\n    pass\n", encoding="utf-8")

    async def _run() -> None:
        async with Client(mcp) as client:
            tools_res = await client.list_tools()
            tool_names = {t.name for t in tools_res.tools}
            assert {"detect_stack", "scan_diff", "review_diff"} <= tool_names

            resources_res = await client.list_resources()
            uris = {str(r.uri) for r in resources_res.resources}
            assert "skill://verify-gate/SKILL.md" in uris

            stack_res = await client.call_tool("detect_stack", {"root": str(repo)})
            assert "python" in stack_res.structured_content["stackNames"]

            blocked_res = await client.call_tool("review_diff", {"root": str(repo), "mode": "working"})
            assert blocked_res.structured_content["verdict"] == "blocked"
            assert blocked_res.structured_content["stats"]["blockers"] == 1

            # Restore assertion and re-verify
            (repo / "test_demo.py").write_text("def test_x():\n    assert 2 + 2 == 4\n", encoding="utf-8")
            passed_res = await client.call_tool("review_diff", {"root": str(repo), "mode": "working"})
            assert passed_res.structured_content["verdict"] == "passed"
            assert passed_res.structured_content["stats"]["blockers"] == 0

    anyio.run(_run)
