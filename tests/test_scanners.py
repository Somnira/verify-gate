"""Tests for test-weakening, secret-pattern, and external --rules-dir scanners."""

from __future__ import annotations

import subprocess
from pathlib import Path

from verify_gate.runner import run_review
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


def test_secret_scanner_masks_and_blocks(tmp_path: Path):
    repo = _init_python_repo(tmp_path)
    (repo / "src.py").write_text(
        "AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n",
        encoding="utf-8",
    )
    res = run_review(str(repo), mode="working")
    assert res["verdict"] == "blocked"
    blocker = res["unresolvedBlockers"][0]
    assert blocker["ruleId"] == "SECRET-AWS-ACCESS-KEY"
    assert blocker["citation"] == "SAST:secret-scan:SECRET-AWS-ACCESS-KEY"
    assert "AKIAIOSFODNN7EXAMPLE" not in blocker["snippet"]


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
