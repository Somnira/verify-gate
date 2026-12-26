"""Deterministic read-only Git change anchoring for verify-gate."""

from __future__ import annotations

import os
import re
import stat as stat_module
import subprocess
from typing import Any

from ._compat import is_int
from .errors import GateError, fail
from .paths import is_link, within

ANCHOR_MODES = ("committed", "staged", "working")
GIT_TIMEOUT_SECONDS = 30.0
MAX_GIT_OUTPUT_BYTES = 16 * 1024 * 1024

_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._/@^{}~+-]*$")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def canonical_repo_root(root: str | os.PathLike[str]) -> str:
    if not isinstance(root, (str, os.PathLike)):
        fail("INVALID_INPUT", "Repository root must be a path")
    raw = os.fspath(root)
    if not raw or not str(raw).strip():
        fail("INVALID_INPUT", "Repository root must be a non-empty path")
    try:
        canonical = os.path.realpath(raw, strict=True)
    except (OSError, ValueError):
        fail("NOT_FOUND", f"Repository root does not exist: {raw}")
    if not os.path.isdir(canonical):
        fail("INVALID_INPUT", f"Repository root must be a directory: {raw}")
    return canonical


def validate_git_ref(ref: Any, *, label: str = "base_ref") -> str:
    """Validate a single Git revision/ref name and reject option/range injection."""
    if not isinstance(ref, str) or not ref or ref != ref.strip():
        fail("INVALID_INPUT", f"{label} must be a non-empty Git ref string")
    if ref.startswith("-"):
        fail("INVALID_INPUT", f"{label} must not start with '-': {ref!r}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in ref):
        fail("INVALID_INPUT", f"{label} contains whitespace or control characters")
    if ".." in ref or "//" in ref or ref.startswith("/") or ref.endswith("/") or ref.endswith("."):
        fail("INVALID_INPUT", f"{label} contains unsupported ref syntax: {ref!r}")
    if not _SAFE_REF_RE.match(ref):
        fail("INVALID_INPUT", f"{label} contains unsupported characters: {ref!r}")
    return ref


def validate_repo_relative_path(root: str | os.PathLike[str], rel_path: Any) -> str:
    """Validate a Git-supplied path is repo-relative, normalized, and non-escaping."""
    return _validate_relative_path(canonical_repo_root(root), rel_path)


def _validate_relative_path(root_real: str, rel_path: Any) -> str:
    if not isinstance(rel_path, str) or not rel_path:
        fail("FORBIDDEN", "Git-supplied path must be a non-empty relative string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel_path):
        fail("FORBIDDEN", f"Git-supplied path contains control characters: {rel_path!r}")
    if _DRIVE_PREFIX_RE.match(rel_path) or rel_path.startswith("/") or rel_path.startswith("\\"):
        fail("FORBIDDEN", f"Git-supplied path must be relative: {rel_path!r}")
    if os.path.isabs(rel_path):
        fail("FORBIDDEN", f"Git-supplied path must be relative: {rel_path!r}")

    normalized = rel_path.replace("\\", "/")
    parts = normalized.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail("FORBIDDEN", f"Git-supplied path escapes repository root: {rel_path!r}")

    candidate = os.path.join(root_real, *parts)
    if not within(root_real, os.path.abspath(candidate)):
        fail("FORBIDDEN", f"Git-supplied path resolves outside repository root: {rel_path!r}")

    cur = root_real
    for part in parts:
        cur = os.path.join(cur, part)
        try:
            info = os.lstat(cur)
        except (FileNotFoundError, NotADirectoryError):
            break
        except OSError as error:
            fail("FORBIDDEN", f"Git-supplied path could not be inspected safely: {normalized!r} ({error})")
        if is_link(cur, info):
            try:
                resolved = os.path.realpath(cur)
            except OSError:
                fail("FORBIDDEN", f"Symlink path could not be resolved safely: {normalized!r}")
            if not within(root_real, resolved):
                fail("FORBIDDEN", f"Git-supplied path escapes repository via symlink: {normalized!r}")
    return normalized


def run_git_bytes(
    root_real: str,
    args: list[str],
    *,
    timeout: float = GIT_TIMEOUT_SECONDS,
    max_output_bytes: int = MAX_GIT_OUTPUT_BYTES,
) -> bytes:
    """Run git read-only with stdin=DEVNULL to prevent stdio/MCP pipe deadlocks."""
    cmd = ["git", "-c", "core.quotePath=false", "-c", "diff.interHunkContext=0", *args]
    try:
        result = subprocess.run(
            cmd,
            cwd=root_real,
            capture_output=True,
            check=False,
            timeout=timeout,
            shell=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired:
        fail("RUNTIME", f"Git command timed out after {timeout}s: {' '.join(args)}")
    except OSError as error:
        fail("RUNTIME", f"Failed to execute Git command ({' '.join(args)}): {error}")

    if len(result.stdout) > max_output_bytes or len(result.stderr) > max_output_bytes:
        fail("RUNTIME", f"Git output exceeded {max_output_bytes} bytes")
    if result.returncode != 0:
        err_text = result.stderr.decode("utf-8", errors="replace").strip()
        detail = err_text.splitlines()[0] if err_text else f"exit code {result.returncode}"
        fail("RUNTIME", f"Git command failed ({' '.join(args)}): {detail}")
    return result.stdout


def _ensure_git_repo(root_real: str, *, timeout: float) -> None:
    out = run_git_bytes(root_real, ["rev-parse", "--is-inside-work-tree"], timeout=timeout)
    if out.decode("utf-8", errors="replace").strip().lower() != "true":
        fail("INVALID_INPUT", f"Directory is not a Git work tree: {root_real}")


def _resolve_commit_sha(root_real: str, ref: str, *, label: str, timeout: float) -> str:
    try:
        raw = run_git_bytes(
            root_real,
            ["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
            timeout=timeout,
        )
    except GateError as error:
        fail("NOT_FOUND", f"Missing or unresolvable {label} ({ref}): {error.message}")
    sha = raw.decode("utf-8", errors="replace").strip()
    if not sha:
        fail("NOT_FOUND", f"Empty commit SHA resolved for {label}: {ref}")
    return sha


def _try_resolve_head_sha(root_real: str, *, timeout: float) -> str | None:
    try:
        raw = run_git_bytes(
            root_real,
            ["rev-parse", "--verify", "--end-of-options", "HEAD^{commit}"],
            timeout=timeout,
        )
    except GateError:
        return None
    sha = raw.decode("utf-8", errors="replace").strip()
    return sha or None


def _read_nul_token(data: bytes, pos: int) -> tuple[bytes, int]:
    nul_idx = data.find(b"\x00", pos)
    if nul_idx == -1:
        return data[pos:], len(data)
    return data[pos:nul_idx], nul_idx + 1


def _split_raw_and_patch(root_real: str, diff_bytes: bytes) -> tuple[list[dict[str, Any]], bytes]:
    if not diff_bytes:
        return [], b""

    entries: list[dict[str, Any]] = []
    pos = 0
    length = len(diff_bytes)

    while pos < length:
        if diff_bytes[pos : pos + 1] == b"\x00":
            return entries, diff_bytes[pos + 1 :]

        header_bytes, pos = _read_nul_token(diff_bytes, pos)
        header = header_bytes.decode("utf-8", errors="replace")
        if not header.startswith(":"):
            fail("RUNTIME", f"Unexpected git diff --raw record: {header!r}")
        parts = header[1:].split()
        if len(parts) < 5:
            fail("RUNTIME", f"Malformed git diff --raw record: {header!r}")
        status_code = parts[4][0]

        if pos > length:
            fail("RUNTIME", f"Truncated git diff --raw record for status {parts[4]!r}")
        first_path_bytes, next_pos = _read_nul_token(diff_bytes, pos)
        if next_pos == pos:
            fail("RUNTIME", f"Truncated git diff --raw record for status {parts[4]!r}")
        pos = next_pos
        first_path_raw = first_path_bytes.decode("utf-8", errors="replace")

        if status_code == "U":
            fail("RUNTIME", f"Unmerged path present in repository: {first_path_raw}")

        if status_code in ("R", "C"):
            if pos >= length:
                fail("RUNTIME", f"Truncated rename/copy record in git diff --raw: {first_path_raw!r}")
            second_path_bytes, pos = _read_nul_token(diff_bytes, pos)
            second_path_raw = second_path_bytes.decode("utf-8", errors="replace")
            old_path = _validate_relative_path(root_real, first_path_raw)
            new_path = _validate_relative_path(root_real, second_path_raw)
            if status_code == "R":
                entries.append({
                    "path": new_path,
                    "oldPath": old_path,
                    "changeType": "renamed",
                    "expectedHeader": f"diff --git a/{old_path} b/{new_path}",
                })
            else:
                entries.append({
                    "path": new_path,
                    "oldPath": None,
                    "changeType": "added",
                    "expectedHeader": f"diff --git a/{old_path} b/{new_path}",
                })
        elif status_code == "A":
            path = _validate_relative_path(root_real, first_path_raw)
            entries.append({
                "path": path,
                "oldPath": None,
                "changeType": "added",
                "expectedHeader": f"diff --git a/{path} b/{path}",
            })
        elif status_code == "D":
            path = _validate_relative_path(root_real, first_path_raw)
            entries.append({
                "path": path,
                "oldPath": None,
                "changeType": "deleted",
                "expectedHeader": f"diff --git a/{path} b/{path}",
            })
        elif status_code in ("M", "T"):
            path = _validate_relative_path(root_real, first_path_raw)
            entries.append({
                "path": path,
                "oldPath": None,
                "changeType": "modified",
                "expectedHeader": f"diff --git a/{path} b/{path}",
            })
        else:
            fail("RUNTIME", f"Unsupported git diff status {parts[4]!r} for {first_path_raw!r}")

    return entries, b""


def _build_raw_hunk(old_start: int, old_count: int, new_start: int, new_count: int) -> dict[str, Any]:
    if new_count > 0:
        primary_side = "new"
        primary_anchor = {
            "side": "new",
            "startLine": new_start,
            "lineCount": new_count,
            "endLine": new_start + new_count - 1,
        }
    else:
        primary_side = "old"
        end_line = old_start + old_count - 1 if old_count > 0 else old_start
        primary_anchor = {
            "side": "old",
            "startLine": old_start,
            "lineCount": old_count,
            "endLine": end_line,
        }
    return {
        "oldStart": old_start,
        "oldCount": old_count,
        "newStart": new_start,
        "newCount": new_count,
        "primarySide": primary_side,
        "primaryAnchor": primary_anchor,
    }


def _parse_unified_sections(diff_text: str) -> dict[str, dict[str, Any]]:
    sections: dict[str, dict[str, Any]] = {}
    lines = diff_text.split("\n")
    current_header: str | None = None
    current: dict[str, Any] | None = None
    old_rem = 0
    new_rem = 0
    in_hunks = False

    for raw_line in lines:
        line = raw_line.rstrip("\r")
        if old_rem > 0 or new_rem > 0:
            if line.startswith("+"):
                assert current is not None
                current["addedLineCount"] += 1
                new_rem -= 1
                continue
            if line.startswith("-"):
                assert current is not None
                current["deletedLineCount"] += 1
                old_rem -= 1
                continue
            if line.startswith("\\"):
                continue
            fail(
                "RUNTIME",
                f"Malformed hunk in {current_header!r}: expected {old_rem} old / {new_rem} new lines, got {line!r}",
            )

        if line.startswith("diff --git "):
            current_header = line
            if current_header in sections:
                fail("RUNTIME", f"Duplicate patch section header in git diff output: {current_header!r}")
            current = {
                "hunks": [],
                "rawHunks": [],
                "primaryAnchors": [],
                "addedLineCount": 0,
                "deletedLineCount": 0,
                "binary": False,
            }
            sections[current_header] = current
            in_hunks = False
            continue

        if current is None:
            if line:
                fail("RUNTIME", f"Unexpected git diff content before section header: {line!r}")
            continue

        if line.startswith("Binary files ") or line == "GIT binary patch":
            current["binary"] = True
            continue

        match = _HUNK_HEADER_RE.match(line)
        if match:
            in_hunks = True
            old_start = int(match.group(1))
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_count = int(match.group(4)) if match.group(4) is not None else 1

            raw_hunk = _build_raw_hunk(old_start, old_count, new_start, new_count)
            current["rawHunks"].append(raw_hunk)
            current["primaryAnchors"].append(dict(raw_hunk["primaryAnchor"]))
            if new_count > 0:
                current["hunks"].append({
                    "startLine": new_start,
                    "lineCount": new_count,
                    "endLine": new_start + new_count - 1,
                })
            old_rem = old_count
            new_rem = new_count
            continue

        if in_hunks and line.startswith(" "):
            fail("RUNTIME", f"Unexpected unchanged context line after hunk in {current_header!r}")

    if old_rem != 0 or new_rem != 0:
        fail("RUNTIME", f"Truncated hunk at end of git diff for {current_header!r}")

    return sections


def collect_anchors(
    root: str | os.PathLike[str],
    *,
    mode: str = "committed",
    base_ref: str | None = None,
    timeout: float = GIT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Collect read-only Git change anchors for `committed`, `staged`, or `working` mode."""
    if not isinstance(mode, str) or mode not in ANCHOR_MODES:
        fail("INVALID_INPUT", f"Unsupported anchor mode {mode!r}; expected one of {', '.join(ANCHOR_MODES)}")

    validated_base_ref: str | None = None
    if mode == "committed":
        if base_ref is None:
            fail("INVALID_INPUT", "base_ref is required when mode='committed'")
        validated_base_ref = validate_git_ref(base_ref, label="base_ref")
    elif base_ref is not None:
        fail("INVALID_INPUT", f"base_ref is only supported in 'committed' mode, not {mode!r}")

    root_real = canonical_repo_root(root)
    _ensure_git_repo(root_real, timeout=timeout)

    base_sha: str | None = None
    merge_base_sha: str | None = None
    head_sha: str | None = None

    if mode == "committed":
        assert validated_base_ref is not None
        head_sha = _resolve_commit_sha(root_real, "HEAD", label="HEAD", timeout=timeout)
        base_sha = _resolve_commit_sha(root_real, validated_base_ref, label="base_ref", timeout=timeout)
        merge_base_bytes = run_git_bytes(root_real, ["merge-base", base_sha, head_sha], timeout=timeout)
        merge_base_sha = merge_base_bytes.decode("utf-8", errors="replace").strip()
        if not merge_base_sha:
            fail("RUNTIME", f"No merge base found between {validated_base_ref} and HEAD")
        diff_scope = [merge_base_sha, head_sha]
    elif mode == "staged":
        head_sha = _try_resolve_head_sha(root_real, timeout=timeout)
        diff_scope = ["--cached", head_sha] if head_sha else ["--cached"]
    else:
        head_sha = _try_resolve_head_sha(root_real, timeout=timeout)
        diff_scope = []

    diff_bytes = run_git_bytes(
        root_real,
        [
            "diff",
            "--raw",
            "--patch",
            "-z",
            "--unified=0",
            "--inter-hunk-context=0",
            "-M",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            *diff_scope,
        ],
        timeout=timeout,
    )
    raw_entries, patch_bytes = _split_raw_and_patch(root_real, diff_bytes)
    sections = _parse_unified_sections(patch_bytes.decode("utf-8", errors="replace")) if raw_entries else {}
    if not raw_entries and patch_bytes.strip():
        fail("RUNTIME", "Unexpected git diff patch output without matching raw entries")

    files: list[dict[str, Any]] = []
    matched_headers: set[str] = set()
    for entry in raw_entries:
        expected_header = entry["expectedHeader"]
        parsed = sections.get(expected_header)
        if parsed is None:
            fail("RUNTIME", f"Git raw diff entry {entry['path']!r} has no matching patch section")
        matched_headers.add(expected_header)
        files.append({
            "path": entry["path"],
            "oldPath": entry["oldPath"],
            "changeType": entry["changeType"],
            "addedLineCount": parsed["addedLineCount"],
            "deletedLineCount": parsed["deletedLineCount"],
            "binary": parsed["binary"],
            "hunks": parsed["hunks"],
            "rawHunks": parsed["rawHunks"],
            "primaryAnchors": parsed["primaryAnchors"],
        })

    unmatched = sorted(set(sections.keys()) - matched_headers)
    if unmatched:
        fail("RUNTIME", f"Unmatched patch section(s) in git diff output: {', '.join(unmatched)}")

    # In working mode, also inspect untracked non-ignored regular files so brand-new
    # files written by AI agents cannot bypass secret/skip/rule gates.
    if mode == "working":
        tracked_paths = {f["path"] for f in files}
        untracked_raw = run_git_bytes(
            root_real,
            ["ls-files", "--others", "--exclude-standard", "-z"],
            timeout=timeout,
        )
        for token in untracked_raw.split(b"\x00"):
            if not token:
                continue
            rel = _validate_relative_path(root_real, token.decode("utf-8", errors="replace"))
            if rel in tracked_paths:
                continue
            disk = os.path.join(root_real, *rel.split("/"))
            try:
                info = os.stat(disk, follow_symlinks=False)
                if not stat_module.S_ISREG(info.st_mode) or info.st_size > MAX_GIT_OUTPUT_BYTES:
                    continue
                with open(disk, "rb") as handle:
                    raw = handle.read()
            except OSError:
                continue
            if b"\x00" in raw[:4096]:
                files.append({
                    "path": rel,
                    "oldPath": None,
                    "changeType": "untracked",
                    "addedLineCount": 0,
                    "deletedLineCount": 0,
                    "binary": True,
                    "hunks": [],
                    "rawHunks": [],
                    "primaryAnchors": [],
                })
                continue
            line_count = max(1, len(raw.decode("utf-8", errors="replace").splitlines()))
            hunk = {"startLine": 1, "lineCount": line_count, "endLine": line_count}
            files.append({
                "path": rel,
                "oldPath": None,
                "changeType": "untracked",
                "addedLineCount": line_count,
                "deletedLineCount": 0,
                "binary": False,
                "hunks": [hunk],
                "rawHunks": [_build_raw_hunk(0, 0, 1, line_count)],
                "primaryAnchors": [{"side": "new", "startLine": 1, "lineCount": line_count, "endLine": line_count}],
            })

    files.sort(key=lambda item: (item["path"], item["oldPath"] or ""))
    return {
        "mode": mode,
        "baseRef": validated_base_ref,
        "baseSha": base_sha,
        "mergeBaseSha": merge_base_sha,
        "headSha": head_sha,
        "files": files,
    }


def read_target_content(root_real: str, anchors: dict[str, Any], rel_path: str) -> str | None:
    """Safely read the new-side content referenced by anchors."""
    mode = anchors.get("mode")
    try:
        if mode == "committed":
            sha = anchors.get("headSha")
            if not sha:
                return None
            raw = run_git_bytes(root_real, ["show", f"{sha}:{rel_path}"])
        elif mode == "staged":
            raw = run_git_bytes(root_real, ["show", f":{rel_path}"])
        else:
            normalized = _validate_relative_path(root_real, rel_path)
            disk = os.path.join(root_real, *normalized.split("/"))
            info = os.stat(disk, follow_symlinks=False)
            if not stat_module.S_ISREG(info.st_mode) or info.st_size > MAX_GIT_OUTPUT_BYTES:
                return None
            with open(disk, "rb") as handle:
                raw = handle.read(MAX_GIT_OUTPUT_BYTES + 1)
            if len(raw) > MAX_GIT_OUTPUT_BYTES:
                return None
    except (GateError, OSError):
        return None
    return raw.decode("utf-8", errors="replace")


def _normalize_rel_for_lookup(file_path: str) -> str:
    if not isinstance(file_path, str) or not file_path.strip():
        fail("INVALID_INPUT", "file_path must be a non-empty relative path")
    normalized = file_path.strip().replace("\\", "/")
    if _DRIVE_PREFIX_RE.match(normalized) or normalized.startswith("/"):
        fail("INVALID_INPUT", f"file_path must be relative: {file_path!r}")
    parts = normalized.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail("INVALID_INPUT", f"file_path contains invalid segments: {file_path!r}")
    return normalized


def _find_file_anchor_entry(anchors: dict[str, Any], norm_path: str, side: str | None) -> dict[str, Any] | None:
    files = anchors.get("files") if isinstance(anchors, dict) else None
    if not isinstance(files, list):
        fail("INVALID_INPUT", "anchors must be a dict containing a 'files' list")
    for entry in files:
        if entry.get("path") == norm_path:
            return entry
    if side in (None, "old"):
        for entry in files:
            if entry.get("oldPath") == norm_path:
                return entry
    return None


def _match_anchor_in_entry(
    entry: dict[str, Any] | None,
    line: int,
    *,
    side: str | None,
    tolerance: int,
) -> dict[str, Any] | None:
    if entry is None:
        return None
    primary_anchors = entry.get("primaryAnchors") or []
    candidate_sides = (side,) if side is not None else ("new", "old")
    for want_side in candidate_sides:
        for anchor in primary_anchors:
            if anchor.get("side") != want_side:
                continue
            start = anchor["startLine"]
            end = anchor["endLine"]
            if (start - tolerance) <= line <= (end + tolerance):
                return anchor
    return None


def resolve_finding_anchor(
    anchors: dict[str, Any],
    file_path: str,
    line: int,
    *,
    side: str | None = None,
    tolerance: int = 0,
) -> dict[str, Any]:
    norm_path = _normalize_rel_for_lookup(file_path)
    if not is_int(line) or line < 1:
        fail("INVALID_INPUT", f"line must be a positive integer, got {line!r}")
    if side is not None and side not in ("new", "old"):
        fail("INVALID_INPUT", f"side must be 'new', 'old', or None, got {side!r}")
    if not is_int(tolerance) or tolerance < 0:
        fail("INVALID_INPUT", f"tolerance must be a non-negative integer, got {tolerance!r}")

    entry = _find_file_anchor_entry(anchors, norm_path, side)
    matched = _match_anchor_in_entry(entry, line, side=side, tolerance=tolerance)
    return {
        "file": norm_path,
        "line": line,
        "inDiff": matched is not None,
        "primarySide": matched["side"] if matched is not None else None,
        "matchedAnchor": dict(matched) if matched is not None else None,
    }


def current_head_sha(root: str | os.PathLike[str]) -> str | None:
    return _try_resolve_head_sha(canonical_repo_root(root), timeout=GIT_TIMEOUT_SECONDS)
