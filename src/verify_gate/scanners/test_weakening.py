"""Diff test-weakening scanner plugin (blocker-level, read-only)."""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any

from ..git_anchor import run_git_bytes, validate_git_ref
from .base import Candidate, ScanContext, register_scanner

SOURCE_TEST_WEAKENING = "test-weakening"
CITATION_PREFIX = "SAST:test-weakening:"

RULE_DELETED_ASSERT = "TEST-ASSERT-DELETED"
RULE_COMMENTED_ASSERT = "TEST-ASSERT-COMMENTED"
RULE_SKIP_ADDED = "TEST-SKIP-ADDED"

_SKIP_PREFIXES = ("docs/reports/",)
_TEST_SUFFIX_RE = re.compile(r"(?:^|/)tests?/.*|\.(?:test|spec)\.[^/]+$|_test\.[^/]+$|(?:^|/)test_[^/]+$", re.IGNORECASE)
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

_CODE_COMMENT_RE = re.compile(r"^\s*(?:#|//)")
_COMMENTED_ASSERT_RE = re.compile(
    r"^\s*(?:#\s*(?:assert\b|self\.assert\w*|pytest\.raises\b)|(?://|/\*)\s*(?:assert\.|assert\s*\(|expect\s*\())"
)
_SKIP_RE = re.compile(
    r"(?:@pytest\.mark\.(?:skip(?:if)?|xfail)\b|pytest\.skip\s*\(|"
    r"@unittest\.(?:skip(?:If|Unless)?|expectedFailure)\b|"
    r"unittest\.SkipTest\b|\b(?:it|test|describe)\.(?:skip|only|todo)\s*\()"
)
_ASSERT_RE = re.compile(
    r"(?:\bassert\b|\bself\.assert\w*\s*\(|\bpytest\.raises\s*\(|\bassert\.[A-Za-z0-9_]+\s*\(|\bexpect\s*\()"
)
_TAUTOLOGY_RE = re.compile(
    r"^\s*(?:assert\s+(?:True|1|not\s+False)\s*(?:,.*)?(?:#.*)?$|"
    r"self\.assertTrue\(\s*True\s*\)\s*(?:#.*)?$|"
    r"expect\(\s*true\s*\)\.to(?:Be|Equal)\(\s*true\s*\)\s*;?\s*(?://.*)?$|"
    r"assert\.(?:ok|isTrue)\(\s*true\s*\)\s*;?\s*(?://.*)?$)"
)


def is_test_rel_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    if norm.startswith(_SKIP_PREFIXES):
        return False
    return bool(_TEST_SUFFIX_RE.search(norm))


def _has_git_marker(repo_root: str) -> bool:
    if not repo_root or not os.path.isdir(repo_root):
        return False
    cur = os.path.realpath(repo_root)
    while True:
        if os.path.exists(os.path.join(cur, ".git")):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def _identity(rule_id: str, rel_path: str, line: int, snippet: str) -> str:
    digest = hashlib.sha256(snippet.encode("utf-8")).hexdigest()[:12]
    return f"{rule_id}|{rel_path}|L{line}|s{digest}"


def _make_candidate(
    *,
    rule_id: str,
    rel_path: str,
    line: int,
    snippet: str,
    title: str,
    desc: str,
    look_for: str,
) -> Candidate:
    safe_line = max(1, line)
    clean_snippet = snippet.strip()[:240]
    return Candidate(
        candidateId="",
        identityKey=_identity(rule_id, rel_path, safe_line, clean_snippet),
        source=SOURCE_TEST_WEAKENING,
        ruleId=rule_id,
        severity="blocker",
        file=rel_path,
        line=safe_line,
        inDiffHunk=True,
        snippet=clean_snippet,
        desc=desc,
        lookFor=look_for,
        allLookFors=[look_for],
        citation=f"{CITATION_PREFIX}{rule_id}",
        stack=None,
        title=title,
    )


def _parse_file_hunks(diff_text: str, test_entries: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    header_to_path: dict[str, str] = {}
    known_paths: set[str] = set()
    for entry in test_entries:
        path = entry["path"]
        old_path = entry.get("oldPath") or path
        known_paths.add(path)
        known_paths.add(old_path)
        header_to_path[f"diff --git a/{old_path} b/{path}"] = path

    by_file: dict[str, list[dict[str, Any]]] = {}
    current_path: str | None = None
    current_hunk: dict[str, Any] | None = None
    old_line = 0
    new_line = 0
    old_rem = 0
    new_rem = 0

    for raw_line in diff_text.splitlines():
        line = raw_line.rstrip("\r")
        if old_rem > 0 or new_rem > 0:
            if line.startswith("+"):
                assert current_hunk is not None
                current_hunk["added"].append((new_line, line[1:]))
                new_line += 1
                new_rem -= 1
                continue
            if line.startswith("-"):
                assert current_hunk is not None
                current_hunk["removed"].append((old_line, line[1:]))
                old_line += 1
                old_rem -= 1
                continue
            if line.startswith("\\"):
                continue

        if line.startswith("diff --git "):
            current_hunk = None
            old_rem = 0
            new_rem = 0
            current_path = header_to_path.get(line)
            if current_path is None and " b/" in line:
                candidate = line.split(" b/", 1)[1]
                if candidate in known_paths:
                    current_path = candidate
            continue

        if current_path is None:
            continue

        match = _HUNK_HEADER_RE.match(line)
        if match:
            old_start = int(match.group(1))
            old_count = int(match.group(2)) if match.group(2) is not None else 1
            new_start = int(match.group(3))
            new_count = int(match.group(4)) if match.group(4) is not None else 1
            current_hunk = {
                "oldStart": old_start,
                "oldCount": old_count,
                "newStart": new_start,
                "newCount": new_count,
                "removed": [],
                "added": [],
            }
            by_file.setdefault(current_path, []).append(current_hunk)
            old_line = old_start
            new_line = new_start
            old_rem = old_count
            new_rem = new_count

    return by_file


def _analyze_file_hunks(rel_path: str, hunks: list[dict[str, Any]]) -> list[Candidate]:
    out: list[Candidate] = []
    file_deleted_asserts: list[tuple[int, str, int, int]] = []
    file_added_strong_asserts = 0
    file_commented_hits = 0

    for hunk in hunks:
        removed: list[tuple[int, str]] = hunk["removed"]
        added: list[tuple[int, str]] = hunk["added"]
        new_start: int = hunk["newStart"]
        new_count: int = hunk["newCount"]

        for ln, text in added:
            if _COMMENTED_ASSERT_RE.match(text):
                file_commented_hits += 1
                out.append(
                    _make_candidate(
                        rule_id=RULE_COMMENTED_ASSERT,
                        rel_path=rel_path,
                        line=max(1, ln),
                        snippet=text,
                        title="测试断言被注释掉",
                        desc="变更在测试文件中注释掉了断言语句，会削弱测试校验能力。",
                        look_for="恢复被注释的断言或提供等价/更强的有效断言",
                    )
                )

        removed_skips = sum(
            1 for _, text in removed if not _CODE_COMMENT_RE.match(text) and _SKIP_RE.search(text)
        )
        added_skips = [
            (ln, text) for ln, text in added if not _CODE_COMMENT_RE.match(text) and _SKIP_RE.search(text)
        ]
        if len(added_skips) > removed_skips:
            for ln, text in added_skips[removed_skips:]:
                out.append(
                    _make_candidate(
                        rule_id=RULE_SKIP_ADDED,
                        rel_path=rel_path,
                        line=max(1, ln),
                        snippet=text,
                        title="测试变更引入 skip 跳过标记",
                        desc="新增行引入了测试跳过标记（skip），可能掩盖失败测试。",
                        look_for="移除 skip 标记并修复测试",
                    )
                )

        for old_ln, text in removed:
            if not _CODE_COMMENT_RE.match(text) and _ASSERT_RE.search(text):
                file_deleted_asserts.append((old_ln, text, new_start, new_count))
        for _, text in added:
            if (
                not _CODE_COMMENT_RE.match(text)
                and _ASSERT_RE.search(text)
                and not _TAUTOLOGY_RE.match(text)
            ):
                file_added_strong_asserts += 1

    # File-level balance avoids false positives when assertions are extracted
    # into a helper function inside another hunk of the same test file.
    unreplaced = len(file_deleted_asserts) - file_added_strong_asserts - file_commented_hits
    if unreplaced > 0:
        for old_ln, text, new_start, new_count in file_deleted_asserts[:unreplaced]:
            emit_line = max(1, old_ln) if (new_count == 0 or new_start == 0) else max(1, new_start)
            out.append(
                _make_candidate(
                    rule_id=RULE_DELETED_ASSERT,
                    rel_path=rel_path,
                    line=emit_line,
                    snippet=text,
                    title="测试断言被删除且未等价替代",
                    desc="测试变更中删除了断言，且同一文件内未补充同等或更强的有效断言。",
                    look_for="恢复或替换为同等/更强的断言；不得通过删除断言让测试通过",
                )
            )
    return out


def _scan_untracked_test_text(rel_path: str, text: str) -> list[Candidate]:
    out: list[Candidate] = []
    for ln, line_text in enumerate(text.splitlines(), start=1):
        if _COMMENTED_ASSERT_RE.match(line_text):
            out.append(
                _make_candidate(
                    rule_id=RULE_COMMENTED_ASSERT,
                    rel_path=rel_path,
                    line=ln,
                    snippet=line_text,
                    title="测试断言被注释掉",
                    desc="新增测试文件中存在被注释掉的断言语句。",
                    look_for="恢复被注释的断言或移除死代码",
                )
            )
        elif not _CODE_COMMENT_RE.match(line_text) and _SKIP_RE.search(line_text):
            out.append(
                _make_candidate(
                    rule_id=RULE_SKIP_ADDED,
                    rel_path=rel_path,
                    line=ln,
                    snippet=line_text,
                    title="测试变更引入 skip 跳过标记",
                    desc="新增测试文件引入了 skip 跳过标记，可能掩盖失败测试。",
                    look_for="移除 skip 标记并修复测试",
                )
            )
    return out


class TestWeakeningScanner:
    """Inspect anchored test file diffs for deleted/commented assertions or added skips."""

    name = SOURCE_TEST_WEAKENING

    def scan(self, ctx: ScanContext) -> list[Candidate]:
        anchors = dict(ctx.anchors or {})
        files = anchors.get("files") if isinstance(anchors, dict) else None
        if not isinstance(files, list) or not files:
            return []

        test_entries = [
            entry
            for entry in files
            if isinstance(entry, dict)
            and (
                (isinstance(entry.get("path"), str) and is_test_rel_path(entry["path"]))
                or (isinstance(entry.get("oldPath"), str) and is_test_rel_path(entry["oldPath"]))
            )
        ]
        if not test_entries or not _has_git_marker(ctx.repo_root):
            return []

        candidates: list[Candidate] = []
        untracked_entries = [e for e in test_entries if e.get("changeType") == "untracked"]
        diff_entries = [e for e in test_entries if e.get("changeType") != "untracked"]

        for entry in untracked_entries:
            rel_path = entry.get("path")
            if isinstance(rel_path, str):
                text = ctx.content_map.get(rel_path)
                if isinstance(text, str) and text:
                    candidates.extend(_scan_untracked_test_text(rel_path, text))

        if diff_entries:
            mode = str(anchors.get("mode") or ctx.mode or "committed")
            if mode not in ("committed", "staged", "working"):
                return candidates

            root_real = os.path.realpath(ctx.repo_root)
            if mode == "committed":
                base_sha = anchors.get("mergeBaseSha") or anchors.get("baseSha")
                head_sha = anchors.get("headSha") or ctx.head_sha
                if (
                    not isinstance(base_sha, str)
                    or not isinstance(head_sha, str)
                    or not _HEX_SHA_RE.match(base_sha)
                    or not _HEX_SHA_RE.match(head_sha)
                ):
                    diff_scope = None
                else:
                    diff_scope = [
                        validate_git_ref(base_sha, label="baseSha"),
                        validate_git_ref(head_sha, label="headSha"),
                    ]
            elif mode == "staged":
                head_sha = anchors.get("headSha") or ctx.head_sha
                if isinstance(head_sha, str) and _HEX_SHA_RE.match(head_sha):
                    diff_scope = ["--cached", validate_git_ref(head_sha, label="headSha")]
                else:
                    diff_scope = ["--cached"]
            else:
                diff_scope = []

            if diff_scope is not None:
                pathspecs: list[str] = []
                seen_specs: set[str] = set()
                for entry in diff_entries:
                    for key in ("oldPath", "path"):
                        val = entry.get(key)
                        if isinstance(val, str) and val and val not in seen_specs:
                            seen_specs.add(val)
                            pathspecs.append(val)

                diff_chunks: list[str] = []
                for idx in range(0, len(pathspecs), 40):
                    batch = pathspecs[idx : idx + 40]
                    raw = run_git_bytes(
                        root_real,
                        [
                            "diff",
                            "--unified=0",
                            "--no-color",
                            "--no-ext-diff",
                            "--no-textconv",
                            "-M",
                            "--src-prefix=a/",
                            "--dst-prefix=b/",
                            *diff_scope,
                            "--",
                            *batch,
                        ],
                    )
                    if raw:
                        diff_chunks.append(raw.decode("utf-8", errors="replace"))

                if diff_chunks:
                    hunks_by_file = _parse_file_hunks("\n".join(diff_chunks), diff_entries)
                    for rel_path in sorted(hunks_by_file):
                        candidates.extend(_analyze_file_hunks(rel_path, hunks_by_file[rel_path]))

        candidates.sort(key=lambda item: (item["file"], item["line"], item["ruleId"] or ""))
        return candidates


register_scanner(TestWeakeningScanner())
