"""Built-in scanners and external entry_points('vgate.scanners') plugin loader."""

from __future__ import annotations

import sys
from importlib.metadata import entry_points

from . import rules as _rules  # noqa: F401
from . import secrets as _secrets  # noqa: F401
from . import test_weakening as _test_weakening  # noqa: F401
from .base import (
    BaseScanner,
    Candidate,
    SCANNERS,
    ScanContext,
    get_scanner,
    register_scanner,
    registered_scanner_names,
    scan_all,
)

_PLUGINS_LOADED = False


def load_entrypoint_scanners() -> list[str]:
    """Load optional third-party/Pro scanners via entry_points('vgate.scanners')."""
    global _PLUGINS_LOADED
    if _PLUGINS_LOADED:
        return []
    _PLUGINS_LOADED = True
    loaded: list[str] = []
    for ep in entry_points(group="vgate.scanners"):
        try:
            obj = ep.load()
            scanner = obj() if isinstance(obj, type) else obj
            if getattr(scanner, "name", None) and scanner.name not in SCANNERS.names():
                register_scanner(scanner)
                loaded.append(scanner.name)
        except Exception as exc:  # pragma: no cover - external plugin fault isolation
            print(f"[verify-gate] failed to load scanner plugin {ep.name!r}: {exc}", file=sys.stderr)
    return loaded


__all__ = [
    "BaseScanner",
    "Candidate",
    "SCANNERS",
    "ScanContext",
    "get_scanner",
    "load_entrypoint_scanners",
    "register_scanner",
    "registered_scanner_names",
    "scan_all",
]
