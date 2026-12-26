"""Tests for path boundary checks and deterministic Git change anchoring."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from verify_gate.errors import GateError
from verify_gate.git_anchor import collect_anchors, validate_git_ref, validate_repo_relative_path


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        text=True,
    )


def _init_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "app.py").write_text("def hello():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    return repo


def test_validate_git_ref_rejects_injection():
    with pytest.raises(GateError):
        validate_git_ref("--exec=evil")
    with pytest.raises(GateError):
        validate_git_ref("main..HEAD")
    assert validate_git_ref("main") == "main"


def test_validate_repo_relative_path_blocks_traversal_and_symlinks(tmp_path: Path):
    repo = _init_repo(tmp_path)
    outside = tmp_path / "secret.txt"
    outside.write_text("topsecret", encoding="utf-8")
    link = repo / "leak.txt"
    os.symlink(outside, link)

    with pytest.raises(GateError):
        validate_repo_relative_path(repo, "../secret.txt")
    with pytest.raises(GateError):
        validate_repo_relative_path(repo, "leak.txt")
    assert validate_repo_relative_path(repo, "app.py") == "app.py"


def test_collect_anchors_working_and_committed(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("def hello():\n    return 2\n", encoding="utf-8")

    working = collect_anchors(repo, mode="working")
    assert working["mode"] == "working"
    assert [f["path"] for f in working["files"]] == ["app.py"]
    assert working["files"][0]["hunks"] == [{"startLine": 2, "lineCount": 1, "endLine": 2}]

    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "update")
    committed = collect_anchors(repo, mode="committed", base_ref="HEAD~1")
    assert committed["mode"] == "committed"
    assert [f["path"] for f in committed["files"]] == ["app.py"]
