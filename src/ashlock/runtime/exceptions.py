"""Exception hierarchy for smartshield."""

from __future__ import annotations


class SmartShieldError(Exception):
    """Base class for all smartshield errors."""


class TamperDetected(SmartShieldError):
    """Raised (by the built-in ``Raise`` action) when a threat trips a trigger.

    Carries the originating :class:`~smartshield.engine.Threat` so handlers can
    inspect which trigger fired and at what severity.
    """

    def __init__(self, message: str, threat: "object | None" = None) -> None:
        super().__init__(message)
        self.threat = threat


class IntegrityError(SmartShieldError):
    """The running code or a watched file does not match its signed manifest."""


class SecretWiped(SmartShieldError):
    """A :class:`~smartshield.secrets.SecureBytes` was accessed after wiping."""


class ConfigurationError(SmartShieldError):
    """Invalid shield/trigger/action configuration."""
