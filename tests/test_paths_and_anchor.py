"""Tests for path boundary checks and extreme Git states."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from verify_gate.errors import GateError
from verify_gate.git_anchor import collect_anchors, validate_git_ref, validate_repo_relative_path


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        text=True,
    )
    return proc.stdout.strip()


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


def test_validate_repo_relative_path_blocks_traversal_and_symlinks_and_normalizes_backslash(tmp_path: Path):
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
    assert validate_repo_relative_path(repo, "sub\\mod.py") == "sub/mod.py"


def test_collect_anchors_working_staged_and_committed(tmp_path: Path):
    repo = _init_repo(tmp_path)
    (repo / "app.py").write_text("def hello():\n    return 2\n", encoding="utf-8")

    working = collect_anchors(repo, mode="working")
    assert working["mode"] == "working"
    assert [f["path"] for f in working["files"]] == ["app.py"]
    assert working["files"][0]["hunks"] == [{"startLine": 2, "lineCount": 1, "endLine": 2}]

    _git(repo, "add", "app.py")
    staged = collect_anchors(repo, mode="staged")
    assert [f["path"] for f in staged["files"]] == ["app.py"]

    _git(repo, "commit", "-m", "update")
    committed = collect_anchors(repo, mode="committed", base_ref="HEAD~1")
    assert committed["mode"] == "committed"
    assert [f["path"] for f in committed["files"]] == ["app.py"]


def test_shallow_clone_detached_head_and_first_commit(tmp_path: Path):
    upstream = _init_repo(tmp_path)
    (upstream / "app.py").write_text("def hello():\n    return 2\n", encoding="utf-8")
    _git(upstream, "add", ".")
    _git(upstream, "commit", "-m", "second")

    shallow = tmp_path / "shallow"
    _git(tmp_path, "clone", "--depth=1", f"file://{upstream}", str(shallow))

    # Shallow clone has no HEAD~1 -> clean NOT_FOUND error (never crashes)
    with pytest.raises(GateError) as exc_info:
        collect_anchors(shallow, mode="committed", base_ref="HEAD~1")
    assert exc_info.value.code == "NOT_FOUND"

    # Working mode and detached HEAD work cleanly on shallow clone
    head_sha = _git(shallow, "rev-parse", "HEAD")
    _git(shallow, "checkout", "--detach", head_sha)
    (shallow / "app.py").write_text("def hello():\n    return 3\n", encoding="utf-8")
    res = collect_anchors(shallow, mode="working")
    assert [f["path"] for f in res["files"]] == ["app.py"]


def test_unborn_head_untracked_and_unicode_paths(tmp_path: Path):
    repo = tmp_path / "fresh"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")

    sub = repo / "中文模块"
    sub.mkdir()
    (sub / "逻辑.py").write_text("x = 1\n", encoding="utf-8")

    # Working mode sees untracked unicode file before any commit exists
    working = collect_anchors(repo, mode="working")
    assert [f["path"] for f in working["files"]] == ["中文模块/逻辑.py"]
    assert working["files"][0]["changeType"] == "untracked"

    # Staged mode also works on unborn HEAD
    _git(repo, "add", ".")
    staged = collect_anchors(repo, mode="staged")
    assert [f["path"] for f in staged["files"]] == ["中文模块/逻辑.py"]
