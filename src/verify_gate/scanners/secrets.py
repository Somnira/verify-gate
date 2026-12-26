"""Hardcoded secret/private-key scanner plugin (read-only, masks matches)."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .base import Candidate, ScanContext, register_scanner

SOURCE_SECRET = "secret-pattern"
CITATION_PREFIX = "SAST:secret-scan:"

_SKIP_PREFIXES = ("docs/reports/",)
_PROSE_EXTS = {".md", ".markdown", ".txt", ".rst", ".adoc"}
_TEST_FILE_RE = re.compile(r"(?:^|/)tests?/.*|\.(?:test|spec)\.[^/]+$|_test\.[^/]+$|(?:^|/)test_[^/]+$", re.IGNORECASE)
_PLACEHOLDER_RE = re.compile(
    r"(?i)(?:changeme|placeholder|dummy|fake[_-]?|mock[_-]?|example[_-]?|sample[_-]?|"
    r"your[_-]?(?:api[_-]?key|token|secret|password)|test[_-]?(?:key|token|secret|pass)|xxxx+|0000+)"
)


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    desc: str
    look_for: str
    generic: bool = False


RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="SECRET-PRIVATE-KEY",
        title="硬编码私钥块",
        severity="blocker",
        pattern=re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
        desc="新增行出现 PEM 私钥头，私钥材料不得进入版本库。",
        look_for="删除私钥并改用环境变量或密钥管理服务，同时轮换已泄露密钥",
    ),
    SecretRule(
        rule_id="SECRET-AWS-ACCESS-KEY",
        title="硬编码 AWS Access Key",
        severity="blocker",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        desc="新增行出现 AWS 访问密钥 ID 形态的字面量。",
        look_for="改用 IAM 角色或环境变量注入，并立即禁用/轮换该密钥",
    ),
    SecretRule(
        rule_id="SECRET-GITHUB-TOKEN",
        title="硬编码 GitHub Token",
        severity="blocker",
        pattern=re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        desc="新增行出现 GitHub 个人访问令牌形态的字面量。",
        look_for="吊销该令牌，改用 GitHub Actions 机密或本地凭据存储",
    ),
    SecretRule(
        rule_id="SECRET-SLACK-TOKEN",
        title="硬编码 Slack Token",
        severity="high",
        pattern=re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        desc="新增行出现 Slack 令牌形态的字面量。",
        look_for="吊销令牌并改用环境变量或密钥管理服务",
    ),
    SecretRule(
        rule_id="SECRET-GOOGLE-API-KEY",
        title="硬编码 Google API Key",
        severity="high",
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        desc="新增行出现 Google API Key 形态的字面量。",
        look_for="限制并轮换该 API Key，改用环境变量注入",
    ),
    SecretRule(
        rule_id="SECRET-STRIPE-KEY",
        title="硬编码 Stripe Secret Key",
        severity="blocker",
        pattern=re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        desc="新增行出现 Stripe 密钥形态的字面量。",
        look_for="在 Stripe 控制台轮换密钥并改为服务端环境变量注入",
    ),
    SecretRule(
        rule_id="SECRET-GENERIC-ASSIGNMENT",
        title="疑似硬编码口令/密钥赋值",
        severity="high",
        pattern=re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b"
            r"\s*[:=]\s*['\"][^'\"\s]{8,}['\"]"
        ),
        desc="新增行把口令/密钥以字面量直接赋值给变量或配置项。",
        look_for="把凭据移到环境变量或密钥管理服务，代码只读取注入值",
        generic=True,
    ),
)


def _mask(match_text: str) -> str:
    head = match_text[:4]
    return f"{head}{'*' * max(4, min(16, len(match_text) - len(head)))}"


def _hunk_spans(anchors: dict) -> dict[str, list[tuple[int, int]]]:
    spans: dict[str, list[tuple[int, int]]] = {}
    for entry in anchors.get("files", []) if isinstance(anchors, dict) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            continue
        spans[entry["path"]] = [
            (hunk["startLine"], hunk["endLine"])
            for hunk in entry.get("hunks", [])
            if isinstance(hunk, dict) and "startLine" in hunk and "endLine" in hunk
        ]
    return spans


def _in_hunks(spans: list[tuple[int, int]], line: int) -> bool:
    return any(start <= line <= end for start, end in spans)


def _identity(rule_id: str, rel_path: str, line: int, snippet: str) -> str:
    digest = hashlib.sha256(snippet.encode("utf-8")).hexdigest()[:12]
    return f"{rule_id}|{rel_path}|L{line}|s{digest}"


class SecretScanner:
    """Scan new lines inside diff hunks for hardcoded secrets and private keys."""

    name = SOURCE_SECRET

    def scan(self, ctx: ScanContext) -> list[Candidate]:
        spans = _hunk_spans(dict(ctx.anchors or {}))
        if not spans:
            return []
        candidates: list[Candidate] = []
        for rel_path in sorted(spans):
            if rel_path.startswith(_SKIP_PREFIXES):
                continue
            text = ctx.content_map.get(rel_path)
            if not isinstance(text, str) or not text:
                continue
            lines = text.splitlines()
            is_prose = ("." + rel_path.rsplit(".", 1)[-1].lower()) in _PROSE_EXTS if "." in rel_path else False
            is_test = bool(_TEST_FILE_RE.search(rel_path.replace("\\", "/")))
            for index, line_text in enumerate(lines, start=1):
                if not _in_hunks(spans[rel_path], index):
                    continue
                for rule in RULES:
                    if rule.generic and (is_prose or is_test):
                        continue
                    match = rule.pattern.search(line_text)
                    if match is None:
                        continue
                    if rule.generic and _PLACEHOLDER_RE.search(match.group(0)):
                        continue
                    masked = line_text.strip().replace(match.group(0), _mask(match.group(0)))
                    snippet = masked[:240]
                    candidates.append(
                        Candidate(
                            candidateId="",
                            identityKey=_identity(rule.rule_id, rel_path, index, snippet),
                            source=SOURCE_SECRET,
                            ruleId=rule.rule_id,
                            severity=rule.severity,
                            file=rel_path,
                            line=index,
                            inDiffHunk=True,
                            snippet=snippet,
                            desc=rule.desc,
                            lookFor=rule.look_for,
                            allLookFors=[rule.look_for],
                            citation=f"{CITATION_PREFIX}{rule.rule_id}",
                            stack=None,
                            title=rule.title,
                        )
                    )
        candidates.sort(key=lambda item: (item["file"], item["line"], item["ruleId"] or ""))
        return candidates


register_scanner(SecretScanner())
