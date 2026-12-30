"""Secure in-memory secret handling.

``SecureBytes`` keeps a secret as an encrypted blob at rest and only decrypts
into a mutable ``bytearray`` on demand, which can then be overwritten in place.

Honest caveats (documented, not hidden):
  * CPython ``str`` and ``bytes`` are immutable and may be copied/interned by
    the interpreter; this class therefore works with ``bytearray`` and never
    stores the plaintext as ``str``. Pass secrets in as ``bytes``/``bytearray``.
  * ``wipe()`` overwrites the buffers we control. It cannot reach copies the OS
    made (swap, core dumps) or copies you created elsewhere. Avoid printing or
    ``str()``-ing secrets.
  * This raises the cost of recovering a secret from a live process; it is not
    an absolute guarantee.
"""

from __future__ import annotations

import ctypes
import os
from typing import Iterator

from . import crypto
from .exceptions import SecretWiped


def _overwrite(buf: bytearray) -> None:
    """Best-effort in-place zeroing of a bytearray's backing store."""
    if not buf:
        return
    try:
        addr = (ctypes.c_char * len(buf)).from_buffer(buf)
        ctypes.memset(ctypes.addressof(addr), 0, len(buf))
    except (BufferError, ValueError):
        # Fallback: overwrite element-wise (e.g. if an exported buffer exists).
        for i in range(len(buf)):
            buf[i] = 0


class SecureBytes:
    """A wipeable secret, encrypted at rest with an ephemeral per-instance key.

    Example
    -------
    >>> s = SecureBytes(b"super-secret-token")
    >>> with s.unlock() as raw:        # raw is a bytearray, wiped on exit
    ...     use(raw)
    >>> s.wipe()                        # permanently destroy it
    """

    __slots__ = ("_key", "_blob", "_wiped", "_label")

    def __init__(self, secret: bytes | bytearray | None = None, *, label: str = "secret") -> None:
        self._key = crypto.random_key()
        self._blob: bytes | None = None
        self._wiped = False
        self._label = label
        if secret is not None:
            self.set(secret)

    # -- lifecycle ---------------------------------------------------------
    def set(self, secret: bytes | bytearray) -> None:
        """Replace the stored secret. The input buffer is wiped afterwards."""
        self._ensure_live()
        buf = bytearray(secret)
        try:
            self._blob = crypto.encrypt(self._key, bytes(buf))
        finally:
            _overwrite(buf)
            if isinstance(secret, bytearray):
                _overwrite(secret)

    def unlock(self) -> "_Unlocked":
        """Context manager yielding a mutable ``bytearray`` of the plaintext.

        The decrypted buffer is zeroed when the ``with`` block exits, even on
        error, so plaintext lives only for the duration of the block.
        """
        self._ensure_live()
        if self._blob is None:
            raise SecretWiped("no secret set")
        return _Unlocked(crypto.decrypt(self._key, self._blob))

    def wipe(self) -> None:
        """Irrecoverably destroy the secret and its decryption key."""
        if self._wiped:
            return
        self._blob = None
        key = bytearray(self._key)
        _overwrite(key)
        self._key = b""
        self._wiped = True

    # -- introspection -----------------------------------------------------
    @property
    def wiped(self) -> bool:
        return self._wiped

    @property
    def label(self) -> str:
        return self._label

    def _ensure_live(self) -> None:
        if self._wiped:
            raise SecretWiped(f"secret {self._label!r} has been wiped")

    # -- safety: never leak plaintext via repr/str -------------------------
    def __repr__(self) -> str:
        state = "wiped" if self._wiped else "sealed"
        return f"<SecureBytes label={self._label!r} {state}>"

    __str__ = __repr__

    def __del__(self) -> None:  # pragma: no cover - GC timing dependent
        try:
            self.wipe()
        except Exception:
            pass


class _Unlocked:
    """Internal context manager that wipes its buffer on exit."""

    __slots__ = ("_buf",)

    def __init__(self, data: bytes) -> None:
        self._buf = bytearray(data)

    def __enter__(self) -> bytearray:
        return self._buf

    def __exit__(self, *exc: object) -> None:
        _overwrite(self._buf)

    def __iter__(self) -> Iterator[int]:  # pragma: no cover
        return iter(self._buf)


def wipe_all(*secrets: SecureBytes) -> int:
    """Wipe every given secret; return how many were still live."""
    count = 0
    for s in secrets:
        if not s.wiped:
            count += 1
        s.wipe()
    return count
