"""Cross-platform path safety boundary (fail-closed against symlinks, junctions, and traversal)."""

from __future__ import annotations

import os
import re
import stat as stat_module

from .errors import fail

_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")


def is_link(path: str, info: os.stat_result | None = None) -> bool:
    """Return True if path is a symlink or Windows NTFS junction/reparse point."""
    try:
        info = info if info is not None else os.lstat(path)
    except OSError:
        return False
    if stat_module.S_ISLNK(info.st_mode):
        return True
    checker = getattr(os.path, "isjunction", None)
    if checker is not None:
        try:
            return bool(checker(path))
        except OSError:
            return False
    if os.name == "nt":
        reparse_flag = getattr(stat_module, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        if getattr(info, "st_file_attributes", 0) & reparse_flag:
            reparse_tag = getattr(info, "st_reparse_tag", None)
            if reparse_tag is None:
                return True
            return reparse_tag in (0xA0000003, 0xA000000C)
    return False


def within(root: str, target: str) -> bool:
    try:
        rel = os.path.relpath(os.path.normcase(target), os.path.normcase(root))
    except ValueError:
        return False
    return rel == "." or (not rel.startswith(f"..{os.sep}") and rel != ".." and not os.path.isabs(rel))


def validate_repo_relative_path(root_real: str, rel_path: object) -> str:
    """Validate that rel_path stays inside root_real and traverses no symlinks/junctions."""
    if not isinstance(rel_path, str) or not rel_path:
        fail("INVALID_INPUT", "Repository relative path must be a non-empty string")
    if "\x00" in rel_path:
        fail("FORBIDDEN", "Repository relative path contains NUL byte")
    normalized = rel_path.replace("\\", "/")
    if normalized.startswith("/") or _DRIVE_PREFIX_RE.match(normalized):
        fail("FORBIDDEN", f"Repository relative path must not be absolute: {rel_path!r}")
    parts = normalized.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail("FORBIDDEN", f"Repository relative path contains invalid segment: {rel_path!r}")

    cur = root_real
    for part in parts:
        cur = os.path.join(cur, part)
        if is_link(cur):
            fail("FORBIDDEN", f"Repository path traverses symlink/junction: {rel_path!r}")
    candidate_real = os.path.realpath(cur)
    if not within(root_real, candidate_real):
        fail("FORBIDDEN", f"Repository path escapes repo root: {rel_path!r}")
    return normalized
