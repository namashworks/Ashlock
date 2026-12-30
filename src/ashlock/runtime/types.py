"""Shared value types: severity levels and threat records."""

from __future__ import annotations

import enum
import time
from dataclasses import dataclass, field
from typing import Any, Mapping


class Severity(enum.IntEnum):
    """Ordered severity levels. Higher is worse; use comparisons freely."""

    INFO = 10
    LOW = 20
    MEDIUM = 30
    HIGH = 40
    CRITICAL = 50

    @classmethod
    def coerce(cls, value: "Severity | str | int") -> "Severity":
        if isinstance(value, Severity):
            return value
        if isinstance(value, int):
            return cls(value)
        return cls[str(value).upper()]


@dataclass(frozen=True)
class Threat:
    """An immutable record describing a single detection event.

    Instances are passed to every action that runs in response, so actions can
    make decisions based on ``severity``, ``source`` and arbitrary ``detail``.
    """

    source: str
    severity: Severity
    message: str
    detail: Mapping[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"[{self.severity.name}] {self.source}: {self.message}"
