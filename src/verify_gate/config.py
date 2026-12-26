"""Project-level .verify-gate.toml loader (uses Python 3.11+ stdlib tomllib)."""

from __future__ import annotations

import os
import stat as stat_module
import tomllib
from dataclasses import dataclass, field
from typing import Any

from .errors import fail
from .paths import is_link, within


@dataclass(frozen=True)
class GateConfig:
    rules_dirs: tuple[str, ...] = ()
    stacks: tuple[str, ...] | None = None
    include_builtin_rules: bool = True
    exclude_paths: tuple[str, ...] = ()
    source_path: str | None = None


def load_project_config(repo_root: str) -> GateConfig:
    """Safely load optional <repo_root>/.verify-gate.toml without following symlinks."""
    cfg_path = os.path.join(repo_root, ".verify-gate.toml")
    try:
        info = os.lstat(cfg_path)
    except OSError:
        return GateConfig()
    if is_link(cfg_path, info) or not stat_module.S_ISREG(info.st_mode):
        fail("FORBIDDEN", ".verify-gate.toml must be a regular non-symlink file inside the repo")
    if info.st_size > 256 * 1024:
        fail("INVALID_INPUT", ".verify-gate.toml exceeds 256 KB limit")

    try:
        with open(cfg_path, "rb") as handle:
            raw: dict[str, Any] = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        fail("INVALID_INPUT", f"Failed to parse .verify-gate.toml: {exc}")

    rules_dirs: list[str] = []
    raw_dirs = raw.get("rules_dirs") or []
    if not isinstance(raw_dirs, list):
        fail("INVALID_INPUT", ".verify-gate.toml 'rules_dirs' must be a list of relative paths")
    for item in raw_dirs:
        if not isinstance(item, str) or not item.strip():
            fail("INVALID_INPUT", ".verify-gate.toml 'rules_dirs' entries must be non-empty strings")
        resolved = os.path.realpath(os.path.join(repo_root, item.strip()))
        if not within(repo_root, resolved):
            fail("FORBIDDEN", f".verify-gate.toml rules_dir escapes repo root: {item!r}")
        rules_dirs.append(resolved)

    stacks: tuple[str, ...] | None = None
    if "stacks" in raw:
        raw_stacks = raw["stacks"]
        if not isinstance(raw_stacks, list) or not all(isinstance(s, str) and s.strip() for s in raw_stacks):
            fail("INVALID_INPUT", ".verify-gate.toml 'stacks' must be a list of strings")
        stacks = tuple(s.strip().lower() for s in raw_stacks)

    include_builtin = raw.get("include_builtin_rules", True)
    if not isinstance(include_builtin, bool):
        fail("INVALID_INPUT", ".verify-gate.toml 'include_builtin_rules' must be a boolean")

    exclude_paths: list[str] = []
    raw_excludes = raw.get("exclude_paths") or []
    if not isinstance(raw_excludes, list) or not all(isinstance(p, str) and p.strip() for p in raw_excludes):
        fail("INVALID_INPUT", ".verify-gate.toml 'exclude_paths' must be a list of glob strings")
    exclude_paths = [p.strip().replace("\\", "/") for p in raw_excludes]

    return GateConfig(
        rules_dirs=tuple(rules_dirs),
        stacks=stacks,
        include_builtin_rules=include_builtin,
        exclude_paths=tuple(exclude_paths),
        source_path=cfg_path,
    )
