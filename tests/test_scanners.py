"""Tests for test-weakening, secret-pattern, TS rules, false-positive guards, and scanner plugins."""

from __future__ import annotations

import subprocess
from pathlib import Path

import verify_gate.scanners as scanners_pkg
from verify_gate.runner import run_review
from verify_gate.scanners.base import Candidate, ScanContext
from verify_gate.scanners.rules import validate_rules_dir


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
        text=True,
    )


def _init_python_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "app"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "pyproject.toml").write_text("[project]\nname = 'demo'\n", encoding="utf-8")
    (repo / "src.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    tests_dir = repo / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_src.py").write_text(
        "from src import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    return repo


def test_test_weakening_blocks_deleted_assertion_and_passes_when_restored(tmp_path: Path):
    repo = _init_python_repo(tmp_path)
    test_file = repo / "tests" / "test_src.py"

    # 1. Delete assertion -> blocked
    test_file.write_text("from src import add\n\ndef test_add():\n    add(1, 2)\n", encoding="utf-8")
    blocked = run_review(str(repo), mode="working")
    assert blocked["verdict"] == "blocked"
    assert any(c["ruleId"] == "TEST-ASSERT-DELETED" for c in blocked["unresolvedBlockers"])

    # 2. Comment out assertion -> blocked
    test_file.write_text("from src import add\n\ndef test_add():\n    # assert add(1, 2) == 3\n", encoding="utf-8")
    commented = run_review(str(repo), mode="working")
    assert commented["verdict"] == "blocked"
    assert any(c["ruleId"] == "TEST-ASSERT-COMMENTED" for c in commented["unresolvedBlockers"])

    # 3. Add pytest.mark.skip -> blocked
    test_file.write_text(
        "import pytest\nfrom src import add\n\n@pytest.mark.skip(reason='later')\ndef test_add():\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    skipped = run_review(str(repo), mode="working")
    assert skipped["verdict"] == "blocked"
    assert any(c["ruleId"] == "TEST-SKIP-ADDED" for c in skipped["unresolvedBlockers"])

    # 4. Restore strong assertion -> passed
    test_file.write_text(
        "from src import add\n\ndef test_add():\n    assert add(1, 2) == 3\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    passed = run_review(str(repo), mode="working")
    assert passed["verdict"] == "passed"
    assert passed["stats"]["blockers"] == 0


def test_false_positive_guards_legitimate_helper_refactor_and_test_placeholders(tmp_path: Path):
    repo = _init_python_repo(tmp_path)
    test_file = repo / "tests" / "test_src.py"

    # Initial state has 2 assertions + 20 lines of spacer so hunk splitting occurs
    spacer = "\n".join(f"x_{i} = {i}" for i in range(15))
    test_file.write_text(
        f"from src import add\n\n{spacer}\n\ndef test_add():\n    assert add(1, 2) == 3\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "expand test")

    # Refactor: move assertions into helper in top hunk, call helper in bottom hunk,
    # AND include placeholder credentials inside test file.
    test_file.write_text(
        "from src import add\n\n"
        "def _check_sum(a, b, expected):\n"
        "    assert add(a, b) == expected\n"
        "    assert expected > 0\n\n"
        f"{spacer}\n\n"
        "def test_add():\n"
        "    api_key = 'test_placeholder_key_value'\n"
        "    _check_sum(1, 2, 3)\n"
        "    _check_sum(2, 3, 5)\n",
        encoding="utf-8",
    )
    # Also test placeholder inside source file
    (repo / "src.py").write_text(
        "DEFAULT_PWD = 'changeme_placeholder'\ndef add(a, b):\n    return a + b\n",
        encoding="utf-8",
    )

    res = run_review(str(repo), mode="working")
    assert res["verdict"] == "passed"
    assert res["stats"]["totalCandidates"] == 0


def test_untracked_test_file_with_skip_is_blocked(tmp_path: Path):
    repo = _init_python_repo(tmp_path)
    (repo / "tests" / "test_brand_new.py").write_text(
        "import pytest\n\n@pytest.mark.skip(reason='todo')\ndef test_new():\n    assert 1 == 1\n",
        encoding="utf-8",
    )
    res = run_review(str(repo), mode="working")
    assert res["verdict"] == "blocked"
    assert any(c["ruleId"] == "TEST-SKIP-ADDED" for c in res["unresolvedBlockers"])


def test_secret_scanner_masks_and_blocks(tmp_path: Path):
    repo = _init_python_repo(tmp_path)
    aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
    (repo / "src.py").write_text(f"AWS_KEY = '{aws_key}'\n", encoding="utf-8")
    res = run_review(str(repo), mode="working")
    assert res["verdict"] == "blocked"
    blocker = res["unresolvedBlockers"][0]
    assert blocker["ruleId"] == "SECRET-AWS-ACCESS-KEY"
    assert blocker["citation"] == "SAST:secret-scan:SECRET-AWS-ACCESS-KEY"
    assert aws_key not in blocker["snippet"]


def test_typescript_starter_rules(tmp_path: Path):
    repo = tmp_path / "tsapp"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "tsconfig.json").write_text("{}\n", encoding="utf-8")
    (repo / "index.ts").write_text("export const x = 1;\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")

    (repo / "index.ts").write_text(
        "// @ts-ignore\n"
        "export function bad(v: any): string {\n"
        "  try { return eval(v as any); } catch (e) {}\n"
        "  return '';\n"
        "}\n",
        encoding="utf-8",
    )
    res = run_review(str(repo), mode="working")
    assert "typescript" in res["stacks"]
    assert res["verdict"] == "blocked"
    rule_ids = {c["ruleId"] for c in res["confirmed"]}
    assert {"TS-0001", "TS-0002", "TS-0003", "TS-0004"} <= rule_ids


def test_external_rules_dir_mounting_and_validation(tmp_path: Path):
    repo = _init_python_repo(tmp_path)
    pro_rules = tmp_path / "pro-rules"
    (pro_rules / "pitfalls").mkdir(parents=True)
    (pro_rules / "pitfalls" / "python.md").write_text(
        """## PY-9001 禁止在业务代码调用 eval

```yaml
id: PY-9001
stack: python
title: 直接使用 eval 执行动态字符串存在代码注入风险
severity: blocker
review_check:
  - desc: 检测 eval( 调用
    pattern: '\\beval\\s*\\('
    look_for: 确认是否改用 ast.literal_eval 或安全解析器
```
""",
        encoding="utf-8",
    )
    val = validate_rules_dir(str(pro_rules))
    assert val["valid"] is True
    assert val["count"] == 1

    (repo / "src.py").write_text("def parse(s):\n    return eval(s)\n", encoding="utf-8")
    res = run_review(str(repo), mode="working", rules_dirs=[str(pro_rules)])
    assert res["verdict"] == "blocked"
    assert any(c["ruleId"] == "PY-9001" for c in res["unresolvedBlockers"])
    assert not (repo / ".team").exists()


def test_entrypoint_scanner_plugin_discovery(tmp_path: Path, monkeypatch):
    repo = _init_python_repo(tmp_path)
    (repo / "src.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")

    class _DummyPlugin:
        name = "dummy-pro-plugin"

        def scan(self, ctx: ScanContext) -> list[Candidate]:
            return [
                Candidate(
                    candidateId="",
                    identityKey="PRO-0001|src.py|L2",
                    source="plugin",
                    ruleId="PRO-0001",
                    severity="high",
                    file="src.py",
                    line=2,
                    inDiffHunk=True,
                    snippet="return a + b + 0",
                    desc="Dummy Pro finding",
                    lookFor="Remove + 0",
                    allLookFors=["Remove + 0"],
                    citation="SAST:pro-pack:PRO-0001",
                    title="Dummy Pro Rule",
                )
            ]

    class _FakeEP:
        name = "dummy-pro"

        def load(self):
            return _DummyPlugin

    monkeypatch.setattr(scanners_pkg, "_PLUGINS_LOADED", False)
    monkeypatch.setattr(scanners_pkg, "entry_points", lambda group: [_FakeEP()] if group == "vgate.scanners" else [])
    try:
        res = run_review(str(repo), mode="working")
        assert any(c["ruleId"] == "PRO-0001" for c in res["confirmed"])
        assert res["verdict"] == "with_fixes"
    finally:
        scanners_pkg.SCANNERS._scanners.pop("dummy-pro-plugin", None)
        scanners_pkg._PLUGINS_LOADED = True
