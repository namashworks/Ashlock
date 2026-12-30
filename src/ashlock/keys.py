"""Key providers: where the AES key comes from, at build and at run time.

Ashlock's package can either embed a build seed (self-contained, convenient,
but the key material travels with the file) or hold **no key at all** and fetch
it from an external provider. The external modes are the real security upgrade:
the artifact alone cannot be decrypted, and your KMS/HSM can rotate, revoke,
rate-limit, and audit access.

Providers (vendor-neutral):

* ``env``     - key from an environment variable (hex / base64 / raw-32).
* ``file``    - key from a file path outside the artifact.
* ``command`` - run an operator-configured command and read the key from its
                stdout. This is the HSM/KMS hook: e.g. ``aws kms decrypt`` or a
                PKCS#11 tool unwraps a data key and prints it. Envelope
                encryption, with the unwrap done inside the HSM/KMS.
* ``remote``  - HTTPS GET to a key server, with an optional bearer token taken
                from an environment variable.

Honest limit: whichever provider you use, the (unwrapped) key and the decrypted
code still exist in the device's RAM while the program runs, so a privileged
attacker on that host can still dump them. External keys defeat
copy-the-file-and-run-elsewhere and enable revocation/rotation/audit; they do
not make a compromised host safe. For that you need the decryption to happen
*inside* tamper-resistant hardware.
"""

from __future__ import annotations

import base64
import os
import subprocess
from dataclasses import dataclass
from typing import Optional

from .errors import AshlockError

KEY_BYTES = 32  # AES-256


class KeyError_(AshlockError):
    """Could not obtain or parse key material."""


VALID_PROVIDERS = {"embedded", "external", "env", "file", "command", "remote"}


@dataclass
class KeyRef:
    """A *locator* for a key - never the key itself. Safe to store in a package."""

    provider: str = "embedded"
    locator: str = ""
    auth_env: Optional[str] = None   # for 'remote': env var holding a bearer token
    allow_insecure: bool = False     # for 'remote': permit plain http (discouraged)

    def to_dict(self) -> dict:
        d = {"provider": self.provider}
        if self.locator:
            d["locator"] = self.locator
        if self.auth_env:
            d["auth_env"] = self.auth_env
        if self.allow_insecure:
            d["allow_insecure"] = True
        return d

    @classmethod
    def from_dict(cls, d: Optional[dict]) -> "KeyRef":
        if not d:
            return cls()
        provider = str(d.get("provider", "embedded"))
        if provider not in VALID_PROVIDERS:
            raise KeyError_(f"unknown key provider {provider!r}; valid: {sorted(VALID_PROVIDERS)}")
        return cls(
            provider=provider,
            locator=str(d.get("locator", "")),
            auth_env=d.get("auth_env"),
            allow_insecure=bool(d.get("allow_insecure", False)),
        )

    @property
    def embeds_key(self) -> bool:
        """True when nothing about the key leaves with the artifact."""
        return self.provider not in ("embedded",)


# --------------------------------------------------------------------------
# key material parsing
# --------------------------------------------------------------------------
def coerce_key(data) -> bytes:
    """Accept raw-32 bytes, 64-char hex, or base64; return exactly 32 bytes."""
    if isinstance(data, (bytes, bytearray)):
        if len(data) == KEY_BYTES:
            return bytes(data)
        text = bytes(data).decode("ascii", "ignore").strip()
    else:
        text = str(data).strip()

    if len(text) == KEY_BYTES * 2:
        try:
            return bytes.fromhex(text)
        except ValueError:
            pass
    try:
        dec = base64.b64decode(text, validate=True)
        if len(dec) == KEY_BYTES:
            return dec
    except Exception:
        pass
    raise KeyError_(f"key material must be {KEY_BYTES} bytes (raw, {KEY_BYTES*2}-char hex, or base64)")


# --------------------------------------------------------------------------
# resolution
# --------------------------------------------------------------------------
def resolve_key(ref: KeyRef, *, timeout: float = 10.0) -> bytes:
    """Fetch the key described by ``ref``. Raises :class:`KeyError_` on failure."""
    if ref.provider in ("embedded", "external"):
        raise KeyError_(f"provider {ref.provider!r} is not externally resolvable")
    if ref.provider == "env":
        val = os.environ.get(ref.locator)
        if not val:
            raise KeyError_(f"environment variable {ref.locator!r} is not set")
        return coerce_key(val)
    if ref.provider == "file":
        try:
            with open(ref.locator, "rb") as fh:
                return coerce_key(fh.read())
        except OSError as exc:
            raise KeyError_(f"cannot read key file {ref.locator!r}: {exc}") from exc
    if ref.provider == "command":
        return _resolve_command(ref.locator, timeout)
    if ref.provider == "remote":
        return _resolve_remote(ref, timeout)
    raise KeyError_(f"unknown key provider {ref.provider!r}")


def _resolve_command(command: str, timeout: float) -> bytes:
    if not command:
        raise KeyError_("command provider requires a 'locator' command string")
    try:
        proc = subprocess.run(
            command, shell=True, capture_output=True, timeout=timeout, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise KeyError_("key command timed out") from exc
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace").strip()[:200]
        raise KeyError_(f"key command failed (exit {proc.returncode}): {err}")
    return coerce_key(proc.stdout.strip())


def _resolve_remote(ref: KeyRef, timeout: float) -> bytes:
    import json
    import urllib.request

    url = ref.locator
    if not url:
        raise KeyError_("remote provider requires a 'locator' URL")
    if not url.lower().startswith("https://") and not ref.allow_insecure:
        raise KeyError_("remote key URL must be https (set allow_insecure to override)")

    req = urllib.request.Request(url, method="GET")
    if ref.auth_env:
        token = os.environ.get(ref.auth_env)
        if not token:
            raise KeyError_(f"auth env var {ref.auth_env!r} is not set")
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (operator-set URL)
            body = resp.read()
    except Exception as exc:  # network / HTTP error -> refuse
        raise KeyError_(f"remote key fetch failed: {exc}") from exc

    text = body.strip()
    # Accept a bare key or a JSON object {"key": "..."}.
    if text[:1] == b"{":
        try:
            obj = json.loads(text)
            if "key" in obj:
                return coerce_key(obj["key"])
        except Exception:
            pass
    return coerce_key(text)
