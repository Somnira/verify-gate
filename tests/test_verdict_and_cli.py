"""Tests for verdict gates and stateless CLI behavior."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from verify_gate.cli import main as cli_main
from verify_gate.verdict import evaluate_gate


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        text=True,
    )


def test_citation_gate_downgrades_unknown_rule_to_nit():
    anchors = {"mode": "working", "files": [{"path": "a.py", "primaryAnchors": [{"side": "new", "startLine": 1, "endLine": 5}]}]}
    cands = [{
        "candidateId": "cand-0001",
        "ruleId": "FAKE-9999",
        "severity": "blocker",
        "file": "a.py",
        "line": 2,
        "citation": "pitfalls/python.md#FAKE-9999",
        "title": "Unknown rule",
    }]
    res = evaluate_gate(anchors, cands, loaded_rule_ids={"PY-0008"})
    assert res["verdict"] == "passed"
    assert res["confirmed"][0]["severity"] == "nit"
    assert res["autoAdjustments"][0]["gate"] == "citation"


def test_offline_disposition_cannot_dismiss_machine_blocker():
    anchors = {"mode": "working", "files": [{"path": "tests/test_a.py", "primaryAnchors": [{"side": "new", "startLine": 1, "endLine": 5}]}]}
    cands = [{
        "candidateId": "cand-0001",
        "ruleId": "TEST-ASSERT-DELETED",
        "severity": "blocker",
        "file": "tests/test_a.py",
        "line": 2,
        "citation": "SAST:test-weakening:TEST-ASSERT-DELETED",
        "title": "Deleted assertion",
    }]
    res = evaluate_gate(
        anchors,
        cands,
        dispositions=[{"targetId": "cand-0001", "disposition": "reject", "reason": "this is totally fine trust me"}],
    )
    assert res["verdict"] == "blocked"
    assert len(res["unresolvedBlockers"]) == 1


def test_cli_review_strict_json_and_no_team_dir(tmp_path: Path, capsys):
    repo = tmp_path / "cli_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "pyproject.toml").write_text("[project]\nname='cli_repo'\n", encoding="utf-8")
    (repo / "test_app.py").write_text("def test_ok():\n    assert 1 == 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    # Mutate test to drop assertion
    (repo / "test_app.py").write_text("def test_ok():\n    pass\n", encoding="utf-8")
    rc = cli_main(["review", "--root", str(repo), "--mode", "working", "--strict", "--format", "json"])
    assert rc == 1
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["verdict"] == "blocked"
    assert not (repo / ".team").exists()
