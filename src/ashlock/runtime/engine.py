"""The trigger-to-action policy engine.

Everything the developer controls lives here:

  * **Triggers** decide *when* something is wrong (``check() -> Threat | None``).
  * **Actions** decide *what to do* about it (``__call__(threat, shield)``).
  * **Shield** wires them together and runs the checks - on demand, as a
    decorator/guard around sensitive calls, or in a background thread.

The library ships built-in triggers (debugger, integrity, ...) and actions
(zeroize, halt, raise, callback, ...), but you can register your own. Nothing
fires unless *you* map a trigger to an action, so there are no surprise
side effects.
"""

from __future__ import annotations

import logging
import threading
from abc import ABC, abstractmethod
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from .exceptions import ConfigurationError
from .secrets import SecureBytes
from .types import Severity, Threat

logger = logging.getLogger("smartshield")


# --------------------------------------------------------------------------
# Trigger / Action base classes
# --------------------------------------------------------------------------
class Trigger(ABC):
    """A detection check. Subclass and implement :meth:`check`.

    ``check`` returns a :class:`~smartshield.types.Threat` when the condition
    is detected, or ``None`` when all is well. Keep checks cheap and free of
    side effects so they are safe to run often.
    """

    name: str = "trigger"
    severity: Severity = Severity.HIGH

    def __init__(self, *, name: str | None = None, severity: Severity | str | int | None = None):
        if name is not None:
            self.name = name
        if severity is not None:
            self.severity = Severity.coerce(severity)

    @abstractmethod
    def check(self) -> Optional[Threat]:
        ...

    def _threat(self, message: str, **detail: object) -> Threat:
        return Threat(source=self.name, severity=self.severity, message=message, detail=detail)


class FunctionTrigger(Trigger):
    """Wrap a plain callable as a trigger.

    The callable returns truthy to signal a threat. A returned string becomes
    the threat message; a returned :class:`Threat` is used as-is.
    """

    def __init__(self, func: Callable[[], object], *, name: str, severity: Severity | str | int = Severity.HIGH):
        super().__init__(name=name, severity=severity)
        self._func = func

    def check(self) -> Optional[Threat]:
        result = self._func()
        if not result:
            return None
        if isinstance(result, Threat):
            return result
        message = result if isinstance(result, str) else f"{self.name} fired"
        return self._threat(message)


class Action(ABC):
    """A response executed when a trigger fires.

    Actions receive the firing :class:`Threat` and the owning :class:`Shield`.
    Keep them idempotent where possible: several triggers may invoke the same
    action in one scan.
    """

    @abstractmethod
    def __call__(self, threat: Threat, shield: "Shield") -> None:
        ...


class FunctionAction(Action):
    """Wrap a callable ``fn(threat, shield)`` (or ``fn(threat)``) as an action."""

    def __init__(self, func: Callable[..., None]):
        self._func = func

    def __call__(self, threat: Threat, shield: "Shield") -> None:
        try:
            self._func(threat, shield)
        except TypeError:
            self._func(threat)  # support single-arg callbacks


def _as_action(obj: "Action | Callable[..., None]") -> Action:
    if isinstance(obj, Action):
        return obj
    if callable(obj):
        return FunctionAction(obj)
    raise ConfigurationError(f"{obj!r} is not an Action or callable")


# --------------------------------------------------------------------------
# Shield
# --------------------------------------------------------------------------
class Shield:
    """Central coordinator: holds triggers, actions, secrets, and runs scans.

    Parameters
    ----------
    name:
        Label used in logs.
    default_policy:
        Optional mapping of minimum :class:`Severity` to actions, applied to any
        trigger that was registered without its own actions.
    """

    def __init__(self, name: str = "shield", *, default_policy: Optional[Dict[Severity, Sequence]] = None):
        self.name = name
        self._registrations: List[Tuple[Trigger, List[Action]]] = []
        self._policy: List[Tuple[Severity, List[Action]]] = []
        self._secrets: List[SecureBytes] = []
        self._lock = threading.RLock()
        self._armed = True
        self._fired: List[Threat] = []
        self._watch_thread: Optional[threading.Thread] = None
        self._watch_stop = threading.Event()
        if default_policy:
            for sev, actions in default_policy.items():
                self.policy(sev, *actions)

    # -- configuration -----------------------------------------------------
    def register(self, trigger: Trigger, *actions: "Action | Callable[..., None]") -> "Shield":
        """Register a trigger and the action(s) to run when it fires.

        With no actions given, the trigger falls back to the severity policy
        set via :meth:`policy`. Returns ``self`` for chaining.
        """
        if not isinstance(trigger, Trigger):
            raise ConfigurationError("first argument must be a Trigger")
        with self._lock:
            self._registrations.append((trigger, [_as_action(a) for a in actions]))
        return self

    def policy(self, min_severity: Severity | str | int, *actions: "Action | Callable[..., None]") -> "Shield":
        """Define default actions for triggers of at least ``min_severity``."""
        sev = Severity.coerce(min_severity)
        with self._lock:
            self._policy.append((sev, [_as_action(a) for a in actions]))
            self._policy.sort(key=lambda p: p[0], reverse=True)
        return self

    def protect(self, *secrets: SecureBytes) -> "Shield":
        """Track secrets so actions like ``Zeroize`` can wipe them all."""
        with self._lock:
            self._secrets.extend(secrets)
        return self

    @property
    def secrets(self) -> Tuple[SecureBytes, ...]:
        return tuple(self._secrets)

    # -- state -------------------------------------------------------------
    def arm(self) -> None:
        self._armed = True

    def disarm(self) -> None:
        """Stop evaluating triggers (useful in tests/CI)."""
        self._armed = False

    @property
    def armed(self) -> bool:
        return self._armed

    @property
    def history(self) -> Tuple[Threat, ...]:
        return tuple(self._fired)

    # -- execution ---------------------------------------------------------
    def _actions_for(self, trigger: Trigger, explicit: List[Action]) -> List[Action]:
        if explicit:
            return explicit
        for sev, actions in self._policy:  # sorted high->low
            if trigger.severity >= sev:
                return actions
        return []

    def dispatch(self, threat: Threat, actions: Sequence[Action]) -> None:
        """Run ``actions`` for an already-detected ``threat``."""
        self._fired.append(threat)
        logger.warning("smartshield threat: %s", threat)
        for action in actions:
            try:
                action(threat, self)
            except Exception:  # an action must not mask others
                logger.exception("smartshield action %r raised", action)

    def scan(self) -> List[Threat]:
        """Run every trigger once; dispatch actions for any that fire.

        Returns the list of threats detected in this pass.
        """
        if not self._armed:
            return []
        detected: List[Threat] = []
        with self._lock:
            registrations = list(self._registrations)
        for trigger, explicit in registrations:
            try:
                threat = trigger.check()
            except Exception:
                logger.exception("trigger %r raised during check", trigger.name)
                continue
            if threat is None:
                continue
            detected.append(threat)
            self.dispatch(threat, self._actions_for(trigger, explicit))
        return detected

    def panic(self, message: str = "manual panic", *, severity: Severity | str | int = Severity.CRITICAL,
              **detail: object) -> None:
        """Manually fire a threat through the full policy (a developer trigger).

        Runs the highest matching severity policy. Handy for your own checks:
        ``if bad: shield.panic("license invalid")``.
        """
        threat = Threat(source="manual", severity=Severity.coerce(severity), message=message, detail=detail)
        actions: List[Action] = []
        for sev, acts in self._policy:
            if threat.severity >= sev:
                actions = acts
                break
        self.dispatch(threat, actions)

    # -- integration surfaces ---------------------------------------------
    def guard(self, func: Callable) -> Callable:
        """Decorator: run :meth:`scan` before each call of ``func``.

        If an action raises (e.g. ``Raise``/``Halt``), the wrapped function is
        never entered.
        """
        import functools

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            self.scan()
            return func(*args, **kwargs)

        return wrapper

    def __enter__(self) -> "Shield":
        self.scan()
        return self

    def __exit__(self, *exc: object) -> None:
        self.scan()

    def watch(self, interval: float = 2.0) -> None:
        """Start a daemon thread that calls :meth:`scan` every ``interval`` s."""
        if self._watch_thread and self._watch_thread.is_alive():
            return
        self._watch_stop.clear()

        def _loop() -> None:
            while not self._watch_stop.wait(interval):
                try:
                    self.scan()
                except Exception:  # pragma: no cover
                    logger.exception("watch loop error")

        self._watch_thread = threading.Thread(target=_loop, name=f"{self.name}-watch", daemon=True)
        self._watch_thread.start()

    def stop(self) -> None:
        """Stop the background watcher started by :meth:`watch`."""
        self._watch_stop.set()
        if self._watch_thread:
            self._watch_thread.join(timeout=5)
            self._watch_thread = None
