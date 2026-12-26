"""Shared stateless scan/review pipeline used by both vgate CLI and MCPServer."""

from __future__ import annotations

import os
from typing import Any

from .git_anchor import canonical_repo_root, collect_anchors, read_target_content
from .scanners import load_entrypoint_scanners, scan_all
from .scanners.base import ScanContext
from .scanners.rules import load_rules
from .stack_detect import detect_stack
from .verdict import evaluate_gate


def run_review(
    root: str,
    *,
    mode: str = "working",
    changed: str | None = None,
    stacks: list[str] | None = None,
    rules_dirs: list[str] | None = None,
    include_builtin_rules: bool = True,
    scanner_names: list[str] | None = None,
    dispositions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run deterministic anchor -> scan -> verdict pipeline without writing state files."""
    load_entrypoint_scanners()
    root_real = canonical_repo_root(root)
    anchors = collect_anchors(root_real, mode=mode, base_ref=changed)

    resolved_stacks = list(stacks) if stacks is not None else detect_stack(root_real)["stackNames"]

    content_map: dict[str, str] = {}
    for entry in anchors.get("files", []):
        rel_path = entry.get("path")
        if not isinstance(rel_path, str):
            continue
        if entry.get("changeType") == "deleted" or entry.get("binary"):
            continue
        content = read_target_content(root_real, anchors, rel_path)
        if content is not None:
            content_map[rel_path] = content

    ctx = ScanContext(
        repo_root=root_real,
        head_sha=str(anchors.get("headSha") or ""),
        mode=mode,
        base_ref=changed,
        stacks=tuple(resolved_stacks),
        rules_dirs=tuple(os.path.abspath(d) for d in (rules_dirs or ())),
        changed_files=tuple(e["path"] for e in anchors.get("files", []) if isinstance(e.get("path"), str)),
        anchors=anchors,
        content_map=content_map,
        options={"include_builtin_rules": include_builtin_rules},
    )

    candidates = scan_all(ctx, names=scanner_names)
    loaded_entries, kb_warnings = load_rules(ctx.rules_dirs, include_builtin=include_builtin_rules)
    loaded_rule_ids = {entry["id"] for entry in loaded_entries}

    verdict_result = evaluate_gate(
        anchors,
        candidates,
        loaded_rule_ids=loaded_rule_ids,
        dispositions=dispositions,
    )

    return {
        "root": root_real,
        "stacks": resolved_stacks,
        "anchors": {
            "mode": anchors["mode"],
            "baseRef": anchors["baseRef"],
            "baseSha": anchors["baseSha"],
            "mergeBaseSha": anchors["mergeBaseSha"],
            "headSha": anchors["headSha"],
            "files": [
                {
                    "path": f["path"],
                    "oldPath": f["oldPath"],
                    "changeType": f["changeType"],
                    "addedLineCount": f["addedLineCount"],
                    "deletedLineCount": f["deletedLineCount"],
                }
                for f in anchors["files"]
            ],
        },
        "candidates": candidates,
        "kbWarnings": kb_warnings,
        "verdict": verdict_result["verdict"],
        "status": verdict_result["status"],
        "stats": verdict_result["stats"],
        "confirmed": verdict_result["confirmed"],
        "unresolvedBlockers": verdict_result["unresolvedBlockers"],
        "autoAdjustments": verdict_result["autoAdjustments"],
        "rejected": verdict_result["rejected"],
        "report": verdict_result["report"],
    }
