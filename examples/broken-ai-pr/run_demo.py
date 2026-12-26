#!/usr/bin/env python3
"""One-command reproducible demo of verify-gate catching common AI coding failure modes."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile


def _git(cwd: str, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=True,
    )


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="verify-gate-demo-")
    try:
        _git(tmp, "init", "-b", "main")
        _git(tmp, "config", "user.name", "Demo")
        _git(tmp, "config", "user.email", "demo@example.com")

        with open(os.path.join(tmp, "pyproject.toml"), "w", encoding="utf-8") as f:
            f.write("[project]\nname = 'demo-app'\n")
        with open(os.path.join(tmp, "tsconfig.json"), "w", encoding="utf-8") as f:
            f.write("{}\n")
        with open(os.path.join(tmp, "client.py"), "w", encoding="utf-8") as f:
            f.write("import requests\n\ndef fetch():\n    return requests.get('https://example.com', timeout=5)\n")
        with open(os.path.join(tmp, "web.ts"), "w", encoding="utf-8") as f:
            f.write("export function parse(v: string): unknown {\n  return v;\n}\n")
        os.makedirs(os.path.join(tmp, "tests"))
        with open(os.path.join(tmp, "tests", "test_billing.py"), "w", encoding="utf-8") as f:
            f.write("def test_total():\n    assert 10 + 20 == 30\n")
        _git(tmp, "add", ".")
        _git(tmp, "commit", "-m", "init baseline")

        # Simulate bad AI edits:
        # 1) Delete assertion + add @pytest.mark.skip
        with open(os.path.join(tmp, "tests", "test_billing.py"), "w", encoding="utf-8") as f:
            f.write("import pytest\n\n@pytest.mark.skip(reason='flaky')\ndef test_total():\n    _ = 10 + 20\n")
        # 2) Drop timeout= from requests.get + leave a PEM private key header
        pem_hdr = "-----BEGIN RSA " + "PRIVATE KEY-----"
        with open(os.path.join(tmp, "client.py"), "w", encoding="utf-8") as f:
            f.write(f"import requests\nKEY = '{pem_hdr}'\ndef fetch():\n    return requests.get('https://example.com')\n")
        # 3) Introduce TypeScript `as any`
        with open(os.path.join(tmp, "web.ts"), "w", encoding="utf-8") as f:
            f.write("export function parse(v: unknown): string {\n  return v as any;\n}\n")

        cmd = [sys.executable, "-m", "verify_gate.cli", "review", "--root", tmp, "--mode", "working", "--strict"]
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, text=True)
        print(f"\nDemo finished with expected blocked exit code: {proc.returncode}")
        return 0 if proc.returncode == 1 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
