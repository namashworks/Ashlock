"""Environment-based triggers.

Deliberately conservative. Aggressive anti-VM / anti-sandbox evasion is a
hallmark of malware and tends to produce false positives on legitimate cloud
and CI hosts, so it is intentionally **not** included. These triggers are for
explicit, developer-set signals instead.
"""

from __future__ import annotations

import os
import sys
from typing import Optional

from ..engine import Trigger
from ..types import Severity, Threat


class EnvFlagTrigger(Trigger):
    """Fire when an environment variable holds (or differs from) a value.

    Two common uses:
      * A *kill signal*: fire if ``SHIELD_PANIC`` is set (``expected=None,
        present=True``).
      * A *required pin*: fire if ``APP_ENV`` is **not** ``production``
        (``expected="production"``).
    """

    name = "env.flag"
    severity = Severity.MEDIUM

    def __init__(self, var: str, *, expected: Optional[str] = None, present: bool = False, **kw: object):
        super().__init__(**kw)  # type: ignore[arg-type]
        self._var = var
        self._expected = expected
        self._present = present

    def check(self) -> Optional[Threat]:
        value = os.environ.get(self._var)
        if self._present:
            if value is not None:
                return self._threat(f"environment flag {self._var} is set", var=self._var)
            return None
        if self._expected is not None and value != self._expected:
            return self._threat(
                f"environment {self._var} != expected",
                var=self._var,
                got=value,
            )
        return None


class FrozenMismatchTrigger(Trigger):
    """Fire when frozen/packaged expectation does not match reality.

    Useful after shipping with PyInstaller/Nuitka: if you expect to always run
    frozen (``expect_frozen=True``) but ``sys.frozen`` is absent, someone is
    running your source directly - often a sign of extraction/analysis.
    """

    name = "env.frozen"
    severity = Severity.MEDIUM

    def __init__(self, *, expect_frozen: bool = True, **kw: object):
        super().__init__(**kw)  # type: ignore[arg-type]
        self._expect = expect_frozen

    def check(self) -> Optional[Threat]:
        is_frozen = bool(getattr(sys, "frozen", False))
        if is_frozen != self._expect:
            return self._threat(
                "frozen-state mismatch",
                expected_frozen=self._expect,
                actual_frozen=is_frozen,
            )
        return None
