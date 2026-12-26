"""MCP stdio server for verify-gate built on modelcontextprotocol/python-sdk v2 (MCPServer + Skills)."""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any, Literal

from mcp.extensions.skills.server import Skills
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .errors import GateError
from .runner import run_review
from .stack_detect import detect_stack as _detect_stack_impl

# Stdio transport discipline: never log or print to stdout.
logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
logger = logging.getLogger("verify_gate.mcp")

_PKG_SKILLS_DIR = Path(__file__).resolve().parent / "skills"
_REPO_SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"
SKILLS_DIR = _PKG_SKILLS_DIR if _PKG_SKILLS_DIR.is_dir() else _REPO_SKILLS_DIR

mcp = MCPServer(
    "verify-gate",
    extensions=[Skills(SKILLS_DIR)],
)


@mcp.tool()
def detect_stack(root: str) -> dict[str, Any]:
    """Detect tech stacks under a project directory without modifying any files."""
    try:
        return _detect_stack_impl(root)
    except GateError as exc:
        raise ToolError(f"[{exc.code}] {exc.message}") from exc


@mcp.tool()
def scan_diff(
    root: str,
    mode: Literal["working", "staged", "committed"] = "working",
    changed: str | None = None,
    stacks: list[str] | None = None,
    rules_dirs: list[str] | None = None,
) -> dict[str, Any]:
    """Scan Git diff hunks for test-weakening, hardcoded secrets, and rule candidates."""
    try:
        res = run_review(
            root,
            mode=mode,
            changed=changed,
            stacks=stacks,
            rules_dirs=rules_dirs,
        )
        return {
            "root": res["root"],
            "stacks": res["stacks"],
            "anchors": res["anchors"],
            "candidates": res["candidates"],
            "stats": res["stats"],
            "kbWarnings": res["kbWarnings"],
        }
    except GateError as exc:
        raise ToolError(f"[{exc.code}] {exc.message}") from exc


@mcp.tool()
def review_diff(
    root: str,
    mode: Literal["working", "staged", "committed"] = "working",
    changed: str | None = None,
    stacks: list[str] | None = None,
    rules_dirs: list[str] | None = None,
) -> dict[str, Any]:
    """Run full deterministic verification gates and return verdict (`passed` | `with_fixes` | `blocked`)."""
    try:
        return run_review(
            root,
            mode=mode,
            changed=changed,
            stacks=stacks,
            rules_dirs=rules_dirs,
        )
    except GateError as exc:
        raise ToolError(f"[{exc.code}] {exc.message}") from exc


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
