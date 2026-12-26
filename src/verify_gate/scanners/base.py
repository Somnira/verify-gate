"""Scanner plugin protocol: read-only ScanContext, standard Candidate, and ScannerRegistry."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, Sequence, TypedDict, runtime_checkable

__all__ = [
    "CANDIDATE_SOURCES",
    "Candidate",
    "ScanContext",
    "BaseScanner",
    "ScannerRegistry",
    "SCANNERS",
    "register_scanner",
    "get_scanner",
    "registered_scanner_names",
    "scan_all",
]

CANDIDATE_SOURCES = ("pitfall-regex", "secret-pattern", "test-weakening", "plugin")


class Candidate(TypedDict, total=False):
    candidateId: str
    identityKey: str
    source: str
    ruleId: str | None
    severity: str | None
    file: str
    line: int
    inDiffHunk: bool
    snippet: str
    desc: str | None
    lookFor: str | None
    allLookFors: list[str]
    citation: str
    stack: str | None
    title: str | None


@dataclass(frozen=True)
class ScanContext:
    """Read-only input snapshot passed to every scanner plugin."""

    repo_root: str
    head_sha: str
    mode: str = "committed"
    base_ref: str | None = None
    stacks: tuple[str, ...] = ()
    rules_dirs: tuple[str, ...] = ()
    changed_files: tuple[str, ...] = ()
    anchors: Mapping[str, Any] = field(default_factory=dict)
    content_map: Mapping[str, str] = field(default_factory=dict)
    options: Mapping[str, Any] = field(default_factory=dict)

    def option(self, name: str, default: Any = None) -> Any:
        return self.options.get(name, default)


@runtime_checkable
class BaseScanner(Protocol):
    """Plugin protocol: unique name + read-only scan returning Candidates."""

    name: str

    def scan(self, ctx: ScanContext) -> list[Candidate]:  # pragma: no cover
        ...


class ScannerRegistry:
    """Registry of scanners; rejects duplicate names instead of silently overwriting."""

    def __init__(self) -> None:
        self._scanners: dict[str, BaseScanner] = {}

    def register(self, scanner: BaseScanner) -> BaseScanner:
        name = getattr(scanner, "name", "") or ""
        if not name:
            raise ValueError("scanner.name cannot be empty")
        if name in self._scanners:
            raise ValueError(f"Duplicate scanner registration: {name}")
        self._scanners[name] = scanner
        return scanner

    def get(self, name: str) -> BaseScanner:
        try:
            return self._scanners[name]
        except KeyError:
            raise KeyError(f"Unknown scanner: {name}") from None

    def names(self) -> tuple[str, ...]:
        return tuple(self._scanners)

    def run(self, ctx: ScanContext, names: Sequence[str] | None = None) -> list[Candidate]:
        selected = [self.get(name) for name in names] if names is not None else list(self._scanners.values())
        candidates: list[Candidate] = []
        for scanner in selected:
            candidates.extend(scanner.scan(ctx))
        return candidates


SCANNERS = ScannerRegistry()


def register_scanner(scanner: BaseScanner) -> BaseScanner:
    return SCANNERS.register(scanner)


def get_scanner(name: str) -> BaseScanner:
    return SCANNERS.get(name)


def registered_scanner_names() -> tuple[str, ...]:
    return SCANNERS.names()


def scan_all(ctx: ScanContext, names: Sequence[str] | None = None) -> list[Candidate]:
    return SCANNERS.run(ctx, names)
