"""Built-in responses you can map to triggers.

Design rule: destructive actions only ever touch state **you** handed to the
shield (secrets you called ``shield.protect(...)`` on, or objects you pass in
explicitly). smartshield never deletes files, wipes disks, or touches data it
was not given. Anything broader is your own ``Callback`` and your own
responsibility - see the README's "What this will not do" section.
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any, Callable, Sequence

from .engine import Action, Shield
from .exceptions import TamperDetected
from .secrets import SecureBytes
from .types import Severity, Threat

logger = logging.getLogger("smartshield")


class Log(Action):
    """Emit the threat to the ``smartshield`` logger (or a custom logger)."""

    def __init__(self, level: int = logging.WARNING, logger_: logging.Logger | None = None):
        self._level = level
        self._logger = logger_ or logger

    def __call__(self, threat: Threat, shield: Shield) -> None:
        self._logger.log(self._level, "threat detected: %s | detail=%s", threat, dict(threat.detail))


class Callback(Action):
    """Run your own handler. This is the developer's open-ended hook.

    The callable may accept ``(threat, shield)`` or just ``(threat)``. Use it
    to send an alert, revoke a token server-side, flip a feature flag, etc.
    """

    def __init__(self, func: Callable[..., None]):
        self._func = func

    def __call__(self, threat: Threat, shield: Shield) -> None:
        try:
            self._func(threat, shield)
        except TypeError:
            self._func(threat)


class Zeroize(Action):
    """Wipe secrets so keys/tokens cannot be recovered from memory.

    With no arguments, wipes everything registered via ``shield.protect(...)``.
    Pass specific :class:`SecureBytes` to wipe only those.
    """

    def __init__(self, *secrets: SecureBytes):
        self._explicit = secrets

    def __call__(self, threat: Threat, shield: Shield) -> None:
        targets: Sequence[SecureBytes] = self._explicit or shield.secrets
        for s in targets:
            s.wipe()
        logger.warning("zeroized %d secret(s) after %s", len(targets), threat.source)


class Scramble(Action):
    """Corrupt registered in-memory objects so leftover state is gibberish.

    This is the "turn to garbage" response, scoped to objects you opt in. For
    each target it zeroizes ``bytearray``s, clears ``dict``/``list``/``set``,
    and overwrites known attributes with random bytes. It does **not** reach
    arbitrary program state - pass the objects that hold sensitive data.
    """

    def __init__(self, *targets: Any, attrs: Sequence[str] = ()):
        self._targets = targets
        self._attrs = tuple(attrs)

    def _scramble_one(self, obj: Any) -> None:
        if isinstance(obj, SecureBytes):
            obj.wipe()
        elif isinstance(obj, bytearray):
            for i in range(len(obj)):
                obj[i] = 0
        elif isinstance(obj, dict):
            obj.clear()
        elif isinstance(obj, (list, set)):
            obj.clear()
        for attr in self._attrs:
            if hasattr(obj, attr):
                try:
                    setattr(obj, attr, os.urandom(16))
                except Exception:
                    pass

    def __call__(self, threat: Threat, shield: Shield) -> None:
        for obj in self._targets:
            self._scramble_one(obj)
        for s in shield.secrets:
            s.wipe()


class Raise(Action):
    """Raise :class:`TamperDetected`, aborting the current call stack.

    Use this to stop a sensitive function from proceeding. The exception
    carries the originating threat.
    """

    def __init__(self, message: str | None = None, exc_type: type[Exception] = TamperDetected):
        self._message = message
        self._exc_type = exc_type

    def __call__(self, threat: Threat, shield: Shield) -> None:
        msg = self._message or f"tamper detected: {threat}"
        if self._exc_type is TamperDetected:
            raise TamperDetected(msg, threat=threat)
        raise self._exc_type(msg)


class Halt(Action):
    """Zeroize protected secrets, then terminate the process.

    ``hard=False`` (default) uses ``sys.exit`` so ``finally`` blocks and
    ``atexit`` run. ``hard=True`` uses ``os._exit`` for an immediate stop that
    skips cleanup - closer to a "kill switch", but it also skips *your* cleanup.
    """

    def __init__(self, code: int = 1, *, hard: bool = False, zeroize: bool = True):
        self._code = code
        self._hard = hard
        self._zeroize = zeroize

    def __call__(self, threat: Threat, shield: Shield) -> None:
        if self._zeroize:
            for s in shield.secrets:
                s.wipe()
        logger.critical("halting process after %s (code=%s, hard=%s)", threat.source, self._code, self._hard)
        if self._hard:
            os._exit(self._code)
        sys.exit(self._code)


class Delay(Action):
    """Sleep to slow down automated probing/brute-forcing before the next action."""

    def __init__(self, seconds: float = 1.0):
        self._seconds = seconds

    def __call__(self, threat: Threat, shield: Shield) -> None:
        import time

        time.sleep(self._seconds)
