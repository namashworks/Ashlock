"""Internal hardened runtime for the Ashlock language.

Not a public, pip-installable security library - these are the building blocks
the Ashlock VM uses on-device: authenticated crypto, wipeable secrets, and
detection triggers.
"""

from __future__ import annotations

from . import crypto  # noqa: F401
from .secrets import SecureBytes, wipe_all  # noqa: F401

__all__ = ["crypto", "SecureBytes", "wipe_all"]
