"""Authenticated encryption and key-derivation helpers.

Thin, opinionated wrappers over :mod:`cryptography` so the rest of the library
never hand-rolls crypto. AES-256-GCM provides confidentiality + integrity;
scrypt derives keys from passwords. HMAC-SHA256 is used for manifest signing.
"""

from __future__ import annotations

import hmac
import os
from hashlib import sha256
from typing import Final

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES: Final = 12
KEY_BYTES: Final = 32  # AES-256
_SCRYPT_N: Final = 2 ** 15
_SCRYPT_R: Final = 8
_SCRYPT_P: Final = 1


def random_key() -> bytes:
    """Return a fresh 256-bit key from the OS CSPRNG."""
    return os.urandom(KEY_BYTES)


def derive_key(password: bytes, salt: bytes, *, length: int = KEY_BYTES) -> bytes:
    """Derive a key from ``password`` using scrypt.

    ``salt`` should be at least 16 random bytes and stored alongside the
    ciphertext. scrypt is memory-hard, which slows brute-force attacks.
    """
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    kdf = Scrypt(salt=salt, length=length, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P)
    return kdf.derive(password)


def encrypt(key: bytes, plaintext: bytes, *, aad: bytes | None = None) -> bytes:
    """AES-256-GCM encrypt. Output is ``nonce || ciphertext || tag``."""
    if len(key) != KEY_BYTES:
        raise ValueError(f"key must be {KEY_BYTES} bytes, got {len(key)}")
    nonce = os.urandom(NONCE_BYTES)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct


def decrypt(key: bytes, blob: bytes, *, aad: bytes | None = None) -> bytes:
    """Reverse :func:`encrypt`. Raises ``InvalidTag`` if tampered/wrong key."""
    if len(key) != KEY_BYTES:
        raise ValueError(f"key must be {KEY_BYTES} bytes, got {len(key)}")
    if len(blob) < NONCE_BYTES:
        raise ValueError("ciphertext too short")
    nonce, ct = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
    return AESGCM(key).decrypt(nonce, ct, aad)


def hash_bytes(data: bytes) -> str:
    """Hex SHA-256 of ``data``."""
    return sha256(data).hexdigest()


def sign(key: bytes, message: bytes) -> str:
    """Hex HMAC-SHA256 tag over ``message``."""
    return hmac.new(key, message, sha256).hexdigest()


def verify_signature(key: bytes, message: bytes, tag: str) -> bool:
    """Constant-time compare of an HMAC tag."""
    expected = sign(key, message)
    return hmac.compare_digest(expected, tag)
