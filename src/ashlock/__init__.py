"""Ashlock - a small security-oriented language with a metamorphic compiler.

Public API::

    from ashlock import compile_source, build_package, load_package, run_program
    from ashlock.config import Policy, BuildConfig

Pipeline: source (.cdr) -> compile_source -> Program -> build_package -> .cby
(encrypted, metamorphic, integrity-keyed) -> load_package -> run_program (VM).
"""

from __future__ import annotations

__version__ = "0.1.0"

from .compiler import Program, compile_source
from .config import BuildConfig, Policy
from .errors import (
    AshlockError,
    AshlockRuntimeError,
    AshlockSyntaxError,
    CompileError,
    TamperBreak,
)
from .keys import KeyRef
from .package import build_package, load_package
from .parser import parse
from .vm import VM, run_program

__all__ = [
    "__version__",
    "compile_source",
    "parse",
    "Program",
    "Policy",
    "BuildConfig",
    "KeyRef",
    "build_package",
    "load_package",
    "run_program",
    "VM",
    "AshlockError",
    "AshlockSyntaxError",
    "CompileError",
    "AshlockRuntimeError",
    "TamperBreak",
]
