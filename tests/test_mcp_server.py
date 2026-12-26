"""In-memory and real-subprocess stdio purity tests for MCPServer v2 + Skills."""

from __future__ import annotations

import json
import subprocess
import sys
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


def test_mcp_stdio_stdout_only_emits_valid_jsonrpc_frames(tmp_path: Path):
    """Spawn real mcp_server subprocess and verify every stdout line is strict JSON-RPC."""
    repo = tmp_path / "stdio_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "pyproject.toml").write_text("[project]\nname='stdio_repo'\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": {"name": "purity-test", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "detect_stack", "arguments": {"root": str(repo)}},
        },
    ]
    payload = "\n".join(json.dumps(req) for req in requests) + "\n"

    proc = subprocess.Popen(
        [sys.executable, "-m", "verify_gate.mcp_server"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdin is not None and proc.stdout is not None
    lines: list[str] = []
    try:
        for req in requests:
            proc.stdin.write(json.dumps(req) + "\n")
            proc.stdin.flush()
            if "id" in req:
                line = proc.stdout.readline()
                assert line, "Expected JSON-RPC response line on stdout"
                lines.append(line)
        proc.stdin.close()
        rc = proc.wait(timeout=15)
        assert rc == 0
        # Drain any trailing stdout lines to verify zero stray non-JSON output
        for extra in proc.stdout.read().splitlines():
            if extra.strip():
                lines.append(extra)
    finally:
        if proc.poll() is None:
            proc.kill()

    assert len(lines) == 3

    frames = []
    for line in lines:
        # Must never contain stray logs, banners, or non-JSON text on stdout
        parsed = json.loads(line)
        assert parsed.get("jsonrpc") == "2.0"
        frames.append(parsed)

    by_id = {f["id"]: f for f in frames if "id" in f}
    assert 1 in by_id and "result" in by_id[1]
    assert 2 in by_id and "tools" in by_id[2]["result"]
    assert 3 in by_id and "structuredContent" in by_id[3]["result"]
    assert "python" in by_id[3]["result"]["structuredContent"]["stackNames"]
