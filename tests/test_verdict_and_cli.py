"""Tests for deterministic verdict gates, .verify-gate.toml config, SARIF 2.1.0, and CLI."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from verify_gate.cli import main as cli_main
from verify_gate.errors import GateError
from verify_gate.runner import run_review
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


def test_cli_review_strict_json_sarif_and_rules_check(tmp_path: Path, capsys):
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
    payload = json.loads(capsys.readouterr().out)
    assert payload["verdict"] == "blocked"
    assert not (repo / ".team").exists()

    # Check SARIF 2.1.0 output
    rc_sarif = cli_main(["review", "--root", str(repo), "--mode", "working", "--strict", "--format", "sarif"])
    assert rc_sarif == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "verify-gate"
    assert sarif["runs"][0]["results"][0]["ruleId"] == "TEST-ASSERT-DELETED"
    assert sarif["runs"][0]["results"][0]["level"] == "error"

    # Check `rules check` subcommand
    rc_rules = cli_main(["rules", "check", str(Path(__file__).resolve().parents[1] / "src" / "verify_gate" / "rules")])
    assert rc_rules == 0
    capsys.readouterr()


def test_verify_gate_toml_config_and_symlink_rejection(tmp_path: Path):
    repo = tmp_path / "cfg_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "pyproject.toml").write_text("[project]\nname='cfg_repo'\n", encoding="utf-8")
    (repo / "custom_rules" / "pitfalls").mkdir(parents=True)
    (repo / "custom_rules" / "pitfalls" / "python.md").write_text(
        """## TEAM-0001 Ban debug pdb

```yaml
id: TEAM-0001
stack: python
title: Do not commit pdb.set_trace()
severity: blocker
review_check:
  - desc: Find pdb.set_trace
    pattern: 'pdb\\.set_trace\\s*\\('
    look_for: Remove debugger breakpoint
```
""",
        encoding="utf-8",
    )
    (repo / ".verify-gate.toml").write_text(
        'rules_dirs = ["./custom_rules"]\n'
        'stacks = ["python"]\n'
        'exclude_paths = ["ignored/**"]\n',
        encoding="utf-8",
    )
    (repo / "ignored").mkdir()
    (repo / "ignored" / "skip_me.py").write_text("import pdb\n", encoding="utf-8")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    (repo / "ignored" / "skip_me.py").write_text("import pdb; pdb.set_trace()\n", encoding="utf-8")
    (repo / "app.py").write_text("import pdb; pdb.set_trace()\n", encoding="utf-8")
    res = run_review(str(repo), mode="working")
    assert res["verdict"] == "blocked"
    assert [b["file"] for b in res["unresolvedBlockers"]] == ["app.py"]
    assert res["unresolvedBlockers"][0]["ruleId"] == "TEAM-0001"

    # Reject symlinked .verify-gate.toml
    outside = tmp_path / "evil.toml"
    outside.write_text('stacks = ["python"]\n', encoding="utf-8")
    (repo / ".verify-gate.toml").unlink()
    os.symlink(outside, repo / ".verify-gate.toml")
    with pytest.raises(GateError):
        run_review(str(repo), mode="working")
