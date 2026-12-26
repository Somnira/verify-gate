"""Deterministic verification gate verdict engine (stateless, fail-closed)."""

from __future__ import annotations

import re
from typing import Any

from .errors import fail
from .git_anchor import resolve_finding_anchor

SEVERITIES = ("blocker", "high", "medium", "low", "nit", "fyi")
_SEV_RANK = {sev: idx for idx, sev in enumerate(SEVERITIES)}
_SAST_CITATION_RE = re.compile(r"^SAST:[^:\s]+:[^:\s]+$")
_PITFALL_CITATION_RE = re.compile(r"^pitfalls/[A-Za-z0-9_-]+\.md#([A-Za-z0-9]+-[0-9]{4})$")


def _rank(severity: Any) -> int:
    return _SEV_RANK.get(severity, len(SEVERITIES))


def _is_valid_citation(citation: Any, loaded_rule_ids: set[str] | None) -> bool:
    if not isinstance(citation, str) or not citation.strip():
        return False
    c = citation.strip()
    if _SAST_CITATION_RE.match(c):
        return True
    match = _PITFALL_CITATION_RE.match(c)
    if match:
        rule_id = match.group(1)
        return loaded_rule_ids is None or rule_id in loaded_rule_ids
    return False


def evaluate_gate(
    anchors: dict[str, Any],
    candidates: list[dict[str, Any]],
    *,
    loaded_rule_ids: set[str] | None = None,
    dispositions: list[dict[str, Any]] | None = None,
    min_reason_chars: int = 15,
) -> dict[str, Any]:
    """Run deterministic scope, citation, safety-bottom-line, and clustering gates."""
    if not isinstance(anchors, dict) or not isinstance(anchors.get("files"), list):
        fail("INVALID_INPUT", "anchors must be a dict with 'files'")
    if not isinstance(candidates, list):
        fail("INVALID_INPUT", "candidates must be a list")

    files = anchors.get("files") or []
    if not files:
        result = {
            "status": "empty_diff",
            "verdict": "passed",
            "stats": {
                "totalCandidates": 0,
                "blockers": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
                "nit": 0,
                "fyi": 0,
                "clusteredCount": 0,
            },
            "confirmed": [],
            "unresolvedBlockers": [],
            "autoAdjustments": [],
            "rejected": [],
        }
        result["report"] = render_report(anchors, result)
        return result

    disp_by_id: dict[str, dict[str, Any]] = {}
    for item in dispositions or []:
        if isinstance(item, dict) and isinstance(item.get("targetId"), str):
            disp_by_id[item["targetId"]] = item

    confirmed: list[dict[str, Any]] = []
    unresolved_blockers: list[dict[str, Any]] = []
    auto_adjustments: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []

    for idx, raw in enumerate(candidates, start=1):
        cand = dict(raw)
        if not cand.get("candidateId"):
            cand["candidateId"] = f"cand-{idx:04d}"

        severity = cand.get("severity") or "medium"
        file_path = cand.get("file") or ""
        line = cand.get("line") or 1
        citation = cand.get("citation")

        # Gate 1: Scope gate — hits outside anchored diff cannot block
        try:
            resolved = resolve_finding_anchor(anchors, file_path, int(line), tolerance=2)
            in_diff = bool(resolved["inDiff"])
        except Exception:
            in_diff = False

        if not in_diff and severity in ("blocker", "high"):
            auto_adjustments.append({
                "target": cand["candidateId"],
                "gate": "scope",
                "from": severity,
                "to": "fyi",
                "reason": "Finding location is outside anchored diff hunks",
            })
            severity = "fyi"

        # Gate 2: Citation gate — unverified citations downgrade to nit
        if not _is_valid_citation(citation, loaded_rule_ids) and severity != "fyi":
            auto_adjustments.append({
                "target": cand["candidateId"],
                "gate": "citation",
                "from": severity,
                "to": "nit",
                "reason": f"Unverified or missing citation: {citation!r}",
            })
            severity = "nit"

        cand["severity"] = severity

        # Gate 3: Safety bottom line — blockers stay blocked unless confirmed externally;
        # stateless CLI/MCP never accepts offline self-dismissal of machine blockers.
        if severity == "blocker":
            disp = disp_by_id.get(cand["candidateId"])
            if disp and disp.get("disposition") in ("reject", "downgrade"):
                reason = str(disp.get("reason") or "").strip()
                msg = (
                    "Machine blocker cannot be dismissed offline; maintainer confirmation required"
                    if len(reason) >= min_reason_chars
                    else f"Reject/downgrade reason must be >= {min_reason_chars} chars"
                )
                unresolved_blockers.append({**cand, "reason": msg})
            else:
                unresolved_blockers.append({
                    **cand,
                    "reason": cand.get("lookFor") or cand.get("desc") or "Machine blocker requires fix",
                })
            confirmed.append(cand)
        else:
            disp = disp_by_id.get(cand["candidateId"])
            if disp and disp.get("disposition") == "reject" and len(str(disp.get("reason") or "").strip()) >= min_reason_chars:
                rejected.append({**cand, "rejectReason": disp["reason"]})
            else:
                confirmed.append(cand)

    # Gate 4: Root-cause clustering by (ruleId, citation)
    clusters: dict[tuple[str, str], dict[str, Any]] = {}
    clustered: list[dict[str, Any]] = []
    clustered_count = 0
    confirmed.sort(key=lambda c: (_rank(c.get("severity")), c.get("file", ""), c.get("line", 0)))
    for entry in confirmed:
        rule_id = entry.get("ruleId") or ""
        citation = entry.get("citation") or ""
        if rule_id:
            key = (rule_id, citation)
            if key in clusters:
                primary = clusters[key]
                primary.setdefault("relatedLocations", []).append({"file": entry["file"], "line": entry["line"]})
                primary["clusteredCount"] = primary.get("clusteredCount", 0) + 1
                clustered_count += 1
                continue
            item = {**entry, "relatedLocations": [], "clusteredCount": 0}
            clusters[key] = item
            clustered.append(item)
        else:
            clustered.append({**entry, "relatedLocations": [], "clusteredCount": 0})

    counts = {sev: 0 for sev in ("blocker", "high", "medium", "low", "nit", "fyi")}
    for entry in clustered:
        sev = entry.get("severity", "medium")
        if sev in counts:
            counts[sev] += 1

    if unresolved_blockers or counts["blocker"] > 0:
        verdict = "blocked"
        status = "blocked"
    elif counts["high"] > 0 or counts["medium"] > 0:
        verdict = "with_fixes"
        status = "reviewed"
    else:
        verdict = "passed"
        status = "reviewed"

    result = {
        "status": status,
        "verdict": verdict,
        "stats": {
            "totalCandidates": len(candidates),
            "blockers": counts["blocker"],
            "high": counts["high"],
            "medium": counts["medium"],
            "low": counts["low"],
            "nit": counts["nit"],
            "fyi": counts["fyi"],
            "clusteredCount": clustered_count,
        },
        "confirmed": clustered,
        "unresolvedBlockers": unresolved_blockers,
        "autoAdjustments": auto_adjustments,
        "rejected": rejected,
    }
    result["report"] = render_report(anchors, result)
    return result


def render_report(anchors: dict[str, Any], result: dict[str, Any]) -> str:
    stats = result["stats"]
    lines: list[str] = [
        "# verify-gate 确定性验证报告",
        "",
        f"> 模式：`{anchors.get('mode')}` ｜ 变更文件：{len(anchors.get('files', []))} ｜ **裁决：`{result['verdict']}`**",
        "",
        "## 统计摘要",
        f"- 原始候选：{stats['totalCandidates']}（聚合去重 {stats['clusteredCount']} 处）",
        f"- 严重度分布：blocker {stats['blockers']} / high {stats['high']} / medium {stats['medium']} / low {stats['low']} / nit {stats['nit']}",
        "",
    ]
    if result["unresolvedBlockers"]:
        lines.append("## ⛔ 阻断项（必须修复）")
        for b in result["unresolvedBlockers"]:
            lines.append(f"- `{b['file']}:{b['line']}` **{b.get('ruleId')}** — {b.get('title') or b.get('reason')}")
            lines.append(f"  - 出处：`{b.get('citation')}`")
            if b.get("lookFor"):
                lines.append(f"  - 修复/核查：{b['lookFor']}")
        lines.append("")
    if result["confirmed"]:
        lines.append("## 检出条目")
        for c in result["confirmed"]:
            extra = f"（另有 {c['clusteredCount']} 处同类命中）" if c.get("clusteredCount") else ""
            lines.append(f"- **[{c['severity']}]** `{c['file']}:{c['line']}` `{c.get('ruleId')}`{extra} — {c.get('title') or c.get('desc')}")
            lines.append(f"  - 出处：`{c.get('citation')}`")
        lines.append("")
    return "\n".join(lines)


_SARIF_LEVEL = {
    "blocker": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "nit": "note",
    "fyi": "note",
}


def render_sarif(review_result: dict[str, Any]) -> dict[str, Any]:
    """Render review findings as a SARIF 2.1.0 document for GitHub Code Scanning / PR annotations."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for entry in review_result.get("confirmed") or []:
        rule_id = str(entry.get("ruleId") or "VERIFY-GATE")
        sev = str(entry.get("severity") or "medium")
        level = _SARIF_LEVEL.get(sev, "warning")
        title = str(entry.get("title") or entry.get("desc") or rule_id)
        citation = str(entry.get("citation") or "")
        look_for = str(entry.get("lookFor") or "")

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": title},
                "help": {"text": f"Citation: {citation}\n{look_for}".strip()},
                "defaultConfiguration": {"level": level},
            }

        locations = [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": str(entry.get("file") or ""), "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": max(1, int(entry.get("line") or 1))},
                }
            }
        ]
        for rel in entry.get("relatedLocations") or []:
            locations.append(
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(rel.get("file") or ""), "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": max(1, int(rel.get("line") or 1))},
                    }
                }
            )

        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{title} ({citation})" if citation else title},
                "locations": locations,
                "properties": {"severity": sev, "citation": citation},
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "verify-gate",
                        "informationUri": "https://github.com/Somnira/verify-gate",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }

