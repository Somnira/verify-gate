"""Domain errors for verify-gate."""

from __future__ import annotations


class GateError(Exception):
    """Structured domain error raised on invalid inputs or runtime failures."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def fail(code: str, message: str):
    raise GateError(code, message)


def assert_(condition: object, code: str, message: str) -> None:
    if not condition:
        fail(code, message)
