"""Debugger / tracer / analysis-tool detection.

None of these are bulletproof - a determined analyst can patch them out, which
is exactly why the engine lets you combine several and respond however you
choose. They exist to detect casual-to-moderate interference and to make
automated analysis noisier and slower.
"""

from __future__ import annotations

import sys
import time
from typing import Iterable, Optional

from ..engine import Trigger
from ..types import Severity, Threat

# Modules whose mere presence in sys.modules strongly suggests live debugging
# or instrumentation.
_DEBUG_MODULES = (
    "pdb",
    "bdb",
    "pydevd",
    "debugpy",
    "_pydevd_bundle",
    "pydev",
)

# Dynamic-instrumentation / reverse-engineering frameworks.
_RE_MODULES = (
    "frida",
    "_frida",
    "frida_tools",
)


class TraceTrigger(Trigger):
    """Detect an installed trace/profile hook (``sys.gettrace``/``getprofile``).

    Debuggers and coverage tools install these. Note: coverage.py also does, so
    keep this disarmed in CI or exclude it there.
    """

    name = "debugger.trace_hook"
    severity = Severity.HIGH

    def check(self) -> Optional[Threat]:
        hooks = []
        if sys.gettrace() is not None:
            hooks.append("sys.gettrace")
        if sys.getprofile() is not None:
            hooks.append("sys.getprofile")
        if hooks:
            return self._threat("trace/profile hook installed", hooks=hooks)
        return None


class DebuggerTrigger(Trigger):
    """Detect an attached debugger via OS APIs and loaded debug modules."""

    name = "debugger.attached"
    severity = Severity.HIGH

    def __init__(self, *, extra_modules: Iterable[str] = (), **kw: object):
        super().__init__(**kw)  # type: ignore[arg-type]
        self._modules = tuple(_DEBUG_MODULES) + tuple(extra_modules)

    def _os_debugger(self) -> Optional[str]:
        # Windows
        if sys.platform.startswith("win"):
            try:
                import ctypes

                if ctypes.windll.kernel32.IsDebuggerPresent():  # type: ignore[attr-defined]
                    return "IsDebuggerPresent"
            except Exception:
                return None
        # Linux: TracerPid in /proc/self/status is non-zero under ptrace.
        elif sys.platform.startswith("linux"):
            try:
                with open("/proc/self/status", "r", encoding="ascii", errors="ignore") as fh:
                    for line in fh:
                        if line.startswith("TracerPid:"):
                            pid = int(line.split(":", 1)[1].strip() or "0")
                            if pid != 0:
                                return f"ptrace(TracerPid={pid})"
                            break
            except Exception:
                return None
        return None

    def check(self) -> Optional[Threat]:
        found_mods = [m for m in self._modules if m in sys.modules]
        os_hit = self._os_debugger()
        if found_mods or os_hit:
            return self._threat(
                "debugger indicators present",
                modules=found_mods,
                os=os_hit,
            )
        return None


class ReverseEngineeringToolTrigger(Trigger):
    """Detect dynamic-instrumentation frameworks such as Frida."""

    name = "debugger.re_tool"
    severity = Severity.CRITICAL

    def __init__(self, *, extra_modules: Iterable[str] = (), **kw: object):
        super().__init__(**kw)  # type: ignore[arg-type]
        self._modules = tuple(_RE_MODULES) + tuple(extra_modules)

    def check(self) -> Optional[Threat]:
        found = [m for m in self._modules if m in sys.modules]
        if found:
            return self._threat("instrumentation framework detected", modules=found)
        return None


class TimingTrigger(Trigger):
    """Flag execution that is suspiciously slow between two checkpoints.

    Single-stepping in a debugger inflates wall-clock time between calls.
    Call :meth:`mark` at the start of a hot path and let ``check`` compare.
    Timing is noisy (GC, scheduling), so use a generous ``threshold`` and a
    lower severity.
    """

    name = "debugger.timing"
    severity = Severity.LOW

    def __init__(self, threshold_seconds: float = 0.5, **kw: object):
        super().__init__(**kw)  # type: ignore[arg-type]
        self._threshold = threshold_seconds
        self._mark: Optional[float] = None

    def mark(self) -> None:
        self._mark = time.perf_counter()

    def check(self) -> Optional[Threat]:
        if self._mark is None:
            return None
        elapsed = time.perf_counter() - self._mark
        self._mark = None
        if elapsed > self._threshold:
            return self._threat("execution stalled (possible single-stepping)", elapsed=round(elapsed, 4))
        return None
