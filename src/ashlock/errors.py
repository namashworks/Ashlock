"""Ashlock error hierarchy."""

from __future__ import annotations

from typing import Optional


class AshlockError(Exception):
    """Base for all Ashlock errors."""


class AshlockSyntaxError(AshlockError):
    def __init__(self, message: str, line: Optional[int] = None):
        self.line = line
        super().__init__(f"line {line}: {message}" if line else message)


class AshlockRuntimeError(AshlockError):
    """A fault while executing compiled code in the VM."""


class TamperBreak(AshlockError):
    """Raised when tamper binding prevents the program from decrypting/running.

    This is the "code breaks entirely" outcome: the guard integrity hash did
    not match, so the correct key was never derived and the payload could not
    be authenticated. The program does not run in a degraded mode - it refuses.
    """


class CompileError(AshlockError):
    """A fault while lowering the AST to VM code."""


class AshlockTypeError(AshlockError):
    def __init__(self, message: str, line: Optional[int] = None):
        self.line = line
        super().__init__(f"line {line}: {message}" if line else message)
