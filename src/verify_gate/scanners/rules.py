"""Rule-pack parser, external --rules-dir loader, and diff-scoped regex scanner."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any

from ..errors import fail
from .base import Candidate, ScanContext, register_scanner

SOURCE_RULE = "pitfall-regex"
BUILTIN_RULES_DIR = str(Path(__file__).resolve().parents[1] / "rules")

STACK_EXTS: dict[str, tuple[str, ...]] = {
    "springboot": (".java",),
    "typescript": (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"),
    "javascript": (".js", ".jsx", ".mjs", ".cjs"),
    "vue3": (".vue", ".js", ".ts", ".jsx", ".tsx"),
    "react": (".jsx", ".tsx", ".ts", ".js"),
    "mysql": (".xml", ".sql"),
    "redis": (".java",),
    "python": (".py",),
    "unity": (".cs",),
    "agent": (".py", ".ts", ".js", ".tsx", ".jsx", ".json", ".yaml", ".yml"),
}

_VALID_SEVERITIES = frozenset({"blocker", "high", "medium", "low"})
_PROSE_EXTS = frozenset({".md", ".markdown", ".txt", ".rst", ".adoc"})
_SKIP_PREFIXES = ("docs/reports/",)
_JS_WS_CHARS = r" \f\n\r\t\v\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"


def unquote(raw: str) -> str | None:
    if raw in ("null", '""', "''"):
        return None
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1].replace("\\\\", "\\").replace('\\"', '"')
    if raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
        return raw[1:-1].replace("''", "'")
    return raw


def _expand_js_space(pattern: str) -> str:
    if re.search(r"\[(?:\^)?\]", pattern):
        return pattern
    out: list[str] = []
    in_class = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            nxt = pattern[i + 1]
            if nxt == "s":
                out.append(_JS_WS_CHARS if in_class else "[" + _JS_WS_CHARS + "]")
                i += 2
                continue
            if nxt == "S" and not in_class:
                out.append("[^" + _JS_WS_CHARS + "]")
                i += 2
                continue
            out.append(pattern[i : i + 2])
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        out.append(ch)
        i += 1
    return "".join(out)


def compile_rule_regex(pattern: str) -> re.Pattern[str]:
    expanded = _expand_js_space(pattern)
    if re.search(r"\\[wWdDbB]", expanded):
        return re.compile(f"(?a:{expanded})")
    return re.compile(expanded)


def _resolve_pitfall_files(rules_dir: str) -> list[Path]:
    base = Path(rules_dir)
    if not base.exists():
        fail("NOT_FOUND", f"Rules directory does not exist: {rules_dir}")
    pitfalls_dir = base / "pitfalls"
    search_dir = pitfalls_dir if pitfalls_dir.is_dir() else base
    return sorted(
        p for p in search_dir.glob("*.md")
        if p.is_file() and not p.name.startswith("_")
    )


def parse_rules_dir(rules_dir: str, warnings: list[str] | None = None) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for file_path in _resolve_pitfall_files(rules_dir):
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        stack_from_file = file_path.stem
        current: dict[str, Any] | None = None
        for line in re.split(r"\r?\n", text):
            head = re.match(r"^##\s+([A-Za-z0-9]+-[0-9]{4})\s+(.+?)\s*$", line)
            if head:
                if current:
                    entries.append(current)
                current = {
                    "id": head.group(1),
                    "title": head.group(2),
                    "stack": stack_from_file,
                    "severity": None,
                    "checks": [],
                    "sourceFile": file_path.name,
                }
                continue
            if not current:
                continue
            sev = re.match(r"^severity:\s*(.+?)\s*$", line)
            if sev and not current["severity"]:
                value = sev.group(1).strip().strip("'\"")
                if value.lower() in _VALID_SEVERITIES:
                    current["severity"] = value.lower()
                elif warnings is not None:
                    warnings.append(f"{file_path.name}: {current['id']} invalid severity {value!r}")
            stack_line = re.match(r"^stack:\s*(.+?)\s*$", line)
            if stack_line:
                current["stack"] = stack_line.group(1).strip().strip("'\"").lower()
            desc = re.match(r"^\s*-\s+desc:\s*(.*)$", line)
            if desc:
                current["checks"].append({"desc": desc.group(1).strip(), "pattern": None, "look_for": None})
            pat = re.match(r"^\s+pattern:\s*(.*)$", line)
            if pat and current["checks"]:
                current["checks"][-1]["pattern"] = unquote(pat.group(1).strip())
            look = re.match(r"^\s+look_for:\s*(.*)$", line)
            if look and current["checks"]:
                current["checks"][-1]["look_for"] = look.group(1).strip()
        if current:
            entries.append(current)
    return entries


def load_rules(rules_dirs: list[str] | tuple[str, ...] | None = None, *, include_builtin: bool = True) -> tuple[list[dict[str, Any]], list[str]]:
    dirs: list[str] = []
    if include_builtin:
        dirs.append(BUILTIN_RULES_DIR)
    env_dirs = os.environ.get("VGATE_RULES_DIRS", "")
    if env_dirs:
        dirs.extend(p for p in env_dirs.split(os.pathsep) if p.strip())
    if rules_dirs:
        dirs.extend(p for p in rules_dirs if p and str(p).strip())

    by_id: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    for directory in dirs:
        for entry in parse_rules_dir(directory, warnings=warnings):
            by_id[entry["id"]] = entry
    return list(by_id.values()), warnings


def validate_rules_dir(rules_dir: str) -> dict[str, Any]:
    """Validate rule markdown schema and regex compilation for a directory."""
    warnings: list[str] = []
    entries = parse_rules_dir(rules_dir, warnings=warnings)
    errors: list[str] = []
    if not entries:
        errors.append(f"No rule entries found in {rules_dir}")
    for entry in entries:
        rid = entry["id"]
        if not entry.get("severity"):
            errors.append(f"{rid}: missing or invalid severity")
        if not entry.get("checks"):
            errors.append(f"{rid}: missing review_check items")
            continue
        for idx, chk in enumerate(entry["checks"], start=1):
            if not chk.get("desc"):
                errors.append(f"{rid} check #{idx}: missing desc")
            if not chk.get("look_for"):
                errors.append(f"{rid} check #{idx}: missing look_for")
            pat = chk.get("pattern")
            if pat:
                try:
                    compile_rule_regex(pat)
                except re.error as exc:
                    errors.append(f"{rid} check #{idx}: invalid regex {pat!r}: {exc}")
    return {"valid": not errors and not warnings, "count": len(entries), "errors": errors, "warnings": warnings}


def _hunk_spans(anchors: dict[str, Any]) -> dict[str, list[tuple[int, int]]]:
    spans: dict[str, list[tuple[int, int]]] = {}
    for entry in anchors.get("files", []) if isinstance(anchors, dict) else []:
        if isinstance(entry, dict) and isinstance(entry.get("path"), str):
            spans[entry["path"]] = [
                (h["startLine"], h["endLine"])
                for h in entry.get("hunks", [])
                if isinstance(h, dict) and "startLine" in h and "endLine" in h
            ]
    return spans


def _in_hunks(spans: list[tuple[int, int]], line: int) -> bool:
    return any(start <= line <= end for start, end in spans)


def _identity(rule_id: str, rel_path: str, line: int, snippet: str) -> str:
    digest = hashlib.sha256(snippet.encode("utf-8")).hexdigest()[:12]
    return f"{rule_id}|{rel_path}|L{line}|s{digest}"


class RulesScanner:
    """Scan new lines inside diff hunks against built-in + external rule packs."""

    name = SOURCE_RULE

    def scan(self, ctx: ScanContext) -> list[Candidate]:
        spans = _hunk_spans(dict(ctx.anchors or {}))
        if not spans:
            return []
        include_builtin = bool(ctx.option("include_builtin_rules", True))
        entries, _ = load_rules(ctx.rules_dirs, include_builtin=include_builtin)
        if not entries:
            return []

        wanted_stacks = set(ctx.stacks) if ctx.stacks else None
        compiled: list[tuple[dict[str, Any], dict[str, Any], re.Pattern[str], tuple[str, ...] | None]] = []
        for entry in entries:
            stack = str(entry.get("stack") or "").lower()
            if wanted_stacks is not None and stack not in wanted_stacks:
                continue
            exts = STACK_EXTS.get(stack)
            for chk in entry.get("checks", []):
                pat = chk.get("pattern")
                if not pat:
                    continue
                try:
                    regex = compile_rule_regex(pat)
                except re.error:
                    continue
                compiled.append((entry, chk, regex, exts))

        candidates: list[Candidate] = []
        seen: set[tuple[str, str, int]] = set()
        for rel_path in sorted(spans):
            if rel_path.startswith(_SKIP_PREFIXES):
                continue
            ext = os.path.splitext(rel_path)[1].lower()
            if ext in _PROSE_EXTS:
                continue
            text = ctx.content_map.get(rel_path)
            if not isinstance(text, str) or not text:
                continue
            lines = text.splitlines()
            for line_no, line_text in enumerate(lines, start=1):
                if not _in_hunks(spans[rel_path], line_no):
                    continue
                for entry, chk, regex, exts in compiled:
                    if exts is not None and ext not in exts:
                        continue
                    if regex.search(line_text) is None:
                        continue
                    key = (entry["id"], rel_path, line_no)
                    if key in seen:
                        continue
                    seen.add(key)
                    snippet = line_text.strip()[:240]
                    look_for = chk.get("look_for") or ""
                    stack = entry.get("stack") or "custom"
                    candidates.append(
                        Candidate(
                            candidateId="",
                            identityKey=_identity(entry["id"], rel_path, line_no, snippet),
                            source=SOURCE_RULE,
                            ruleId=entry["id"],
                            severity=entry.get("severity") or "medium",
                            file=rel_path,
                            line=line_no,
                            inDiffHunk=True,
                            snippet=snippet,
                            desc=chk.get("desc"),
                            lookFor=look_for,
                            allLookFors=[look_for] if look_for else [],
                            citation=f"pitfalls/{stack}.md#{entry['id']}",
                            stack=stack,
                            title=entry.get("title"),
                        )
                    )
        candidates.sort(key=lambda item: (item["file"], item["line"], item["ruleId"] or ""))
        return candidates


register_scanner(RulesScanner())
