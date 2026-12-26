"""Zero-dependency, read-only tech stack detection for verify-gate."""

from __future__ import annotations

import json
import os
import re
from typing import Any

from ._compat import now_iso
from .errors import fail

SKIP_DIRS = frozenset({
    "node_modules", ".git", "target", "dist", "build", ".idea", ".vscode", "out",
    "coverage", ".team", "venv", ".venv", "env", ".virtualenv", "site-packages",
    "__pycache__", ".tox", ".nox", "Library", "Temp", "Logs", "obj",
})


def _try_read(path: str) -> str | None:
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError:
        return None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    return data.decode("utf-8", errors="replace")


def _walk(directory: str, depth: int = 0, max_depth: int = 4, acc: list[str] | None = None) -> list[str]:
    if acc is None:
        acc = []
    if depth > max_depth:
        return acc
    try:
        entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
    except OSError:
        return acc
    for entry in entries:
        if entry.name in SKIP_DIRS:
            continue
        path = os.path.join(directory, entry.name)
        try:
            if entry.is_symlink():
                continue
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError:
            continue
        if is_dir:
            _walk(path, depth + 1, max_depth, acc)
        else:
            acc.append(path)
    return acc


def _find_by_name(files: list[str], names: list[str]) -> list[str]:
    wanted = {n.lower() for n in names}
    return [p for p in files if os.path.basename(p).lower() in wanted]


def _parse_json_file(path: str) -> dict[str, Any] | None:
    raw = _try_read(path)
    if raw is None:
        return None
    try:
        data = json.loads(raw)
        return data if isinstance(data, dict) else None
    except (ValueError, TypeError):
        return None


def detect_stack(root: str) -> dict[str, Any]:
    """Inspect repository manifests and file extensions to detect stacks (read-only)."""
    if not root or not os.path.isdir(root):
        fail("NOT_FOUND", f"Project directory does not exist: {root}")

    root_real = os.path.realpath(root)
    files = _walk(root_real)
    stacks: dict[str, dict[str, Any]] = {}
    unresolved: list[dict[str, str]] = []

    # 1. Python
    py_manifests = _find_by_name(files, ["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"])
    py_files = [p for p in files if p.endswith(".py")]
    if py_manifests or py_files:
        evidence = os.path.relpath(py_manifests[0], root_real) if py_manifests else f"{len(py_files)} .py files"
        stacks["python"] = {"confidence": "high" if py_manifests else "medium", "evidence": evidence}

    # 2. TypeScript / JavaScript / package.json ecosystems
    ts_configs = _find_by_name(files, ["tsconfig.json"])
    ts_files = [p for p in files if p.endswith((".ts", ".tsx", ".mts", ".cts"))]
    pkg_files = _find_by_name(files, ["package.json"])
    if ts_configs or ts_files:
        evidence = os.path.relpath(ts_configs[0], root_real) if ts_configs else f"{len(ts_files)} .ts/.tsx files"
        stacks["typescript"] = {"confidence": "high" if ts_configs else "medium", "evidence": evidence}
    for pkg_path in pkg_files:
        pkg = _parse_json_file(pkg_path)
        if not pkg:
            continue
        deps = {}
        for section in ("dependencies", "devDependencies"):
            val = pkg.get(section)
            if isinstance(val, dict):
                deps.update(val)
        rel_pkg = os.path.relpath(pkg_path, root_real)
        if "typescript" in deps and "typescript" not in stacks:
            stacks["typescript"] = {"confidence": "high", "version": str(deps["typescript"]), "evidence": f"{rel_pkg}: typescript"}
        if "vue" in deps:
            ver = str(deps["vue"])
            stacks["vue3"] = {"confidence": "high", "version": ver, "evidence": f"{rel_pkg}: vue {ver}"}
        if "react" in deps or "next" in deps:
            ver = str(deps.get("react") or deps.get("next"))
            stacks["react"] = {"confidence": "high", "version": ver, "evidence": f"{rel_pkg}: react/next {ver}"}
        if any(k in deps for k in ("@modelcontextprotocol/sdk", "openai", "@anthropic-ai/sdk", "langchain")):
            stacks["agent"] = {"confidence": "high", "evidence": f"{rel_pkg}: AI/MCP SDK dependency"}

    # 3. Spring Boot (pom.xml / build.gradle)
    java_manifests = _find_by_name(files, ["pom.xml", "build.gradle", "build.gradle.kts"])
    for mpath in java_manifests:
        content = _try_read(mpath) or ""
        if re.search(r"spring-boot-starter|org\.springframework\.boot", content, re.IGNORECASE):
            stacks["springboot"] = {"confidence": "high", "evidence": os.path.relpath(mpath, root_real)}
            break

    # 4. Agent Python signals
    for mpath in py_manifests:
        content = _try_read(mpath) or ""
        if re.search(r"\b(mcp|openai|anthropic|langchain|langgraph|autogen|crewai)\b", content, re.IGNORECASE):
            stacks["agent"] = {"confidence": "high", "evidence": f"{os.path.relpath(mpath, root_real)}: AI/MCP package"}
            break

    # 5. MySQL / Redis / Unity hints
    sql_files = [p for p in files if p.endswith(".sql")]
    if sql_files:
        stacks["mysql"] = {"confidence": "medium", "evidence": os.path.relpath(sql_files[0], root_real)}
    cs_files = [p for p in files if p.endswith(".cs")]
    if _find_by_name(files, ["ProjectSettings.asset"]) or cs_files:
        if any("UnityEngine" in (_try_read(p) or "") for p in cs_files[:10]):
            stacks["unity"] = {"confidence": "high", "evidence": "UnityEngine C# scripts"}

    if not stacks:
        unresolved.append({
            "kind": "unknown-stack",
            "reason": "No recognized manifest or source stack detected under repository root.",
        })

    return {
        "root": root_real,
        "detectedAt": now_iso(),
        "stacks": stacks,
        "stackNames": sorted(stacks.keys()),
        "unresolved": unresolved,
    }
