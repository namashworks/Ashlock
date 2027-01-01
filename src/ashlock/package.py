"""The ``.cby`` container: metamorphic encoding + integrity-keyed encryption.

This is where "the compiler changes every build" and "tamper breaks the code"
actually live:

* **Metamorphic** - each build generates a fresh random permutation of the VM
  opcodes and a fresh key, so two builds of the same source produce different
  plaintext *and* different ciphertext. A crack for one build does not carry.
* **Integrity-as-key** - the AES key is derived from a hash of the runtime's
  own guard code (``integrity_bound``). If an attacker patches the guard (e.g.
  to strip anti-debug), the derived key is wrong, GCM authentication fails, and
  the payload cannot be decrypted. The program does not run degraded; it
  refuses. This is stronger than a boolean check an attacker can flip.
* **Node-lock / one-time** - optionally bind the key to the machine, and/or
  consume (overwrite) the artifact after a single successful run.

Honest limit: a self-contained artifact necessarily carries the build seed, so
an attacker running the *unmodified* runtime can derive the key and read the
code from memory. Integrity binding defeats *modification*, not observation.
For observation resistance you need a remote/HSM-held key, which this format
supports by simply not embedding the seed (see ``external_key``).
"""

from __future__ import annotations

import base64
import json
import os
import uuid
from hashlib import sha256
from typing import List, Optional, Tuple

from . import compiler as _c
from . import keys as _keys
from .config import Policy
from .errors import TamperBreak
from .keys import KeyRef
from .opcodes import ALL_OPS
from .runtime import crypto

MAGIC = "CBY1"
_SEED_CONST = b"ASHLOCK-SEED-OBFUSCATION-v1"

# Files whose bytes form the integrity hash. Patch any of them and the
# integrity-bound key changes.
_GUARD_FILES = ("vm.py", os.path.join("runtime", "detectors", "debugger.py"))


# --------------------------------------------------------------------------
# serialization of compiled code
# --------------------------------------------------------------------------
def _code_to_dict(c: "_c.Code") -> dict:
    return {
        "name": c.name,
        "params": list(c.params),
        "consts": list(c.consts),
        "names": list(c.names),
        "instrs": [[op, arg] for (op, arg) in c.instrs],
        "secret_names": list(c.secret_names),
    }


def _program_to_dict(p: "_c.Program") -> dict:
    return {
        "main": _code_to_dict(p.main),
        "functions": {k: _code_to_dict(v) for k, v in p.functions.items()},
        "protect": [[t, list(a)] for (t, a) in p.protect],
    }


# --------------------------------------------------------------------------
# metamorphic opcode permutation
# --------------------------------------------------------------------------
def _make_perm() -> Tuple[dict, dict]:
    canon = list(ALL_OPS)
    shuffled = list(ALL_OPS)
    # Fisher-Yates with os.urandom for a cryptographically random permutation.
    for i in range(len(shuffled) - 1, 0, -1):
        j = int.from_bytes(os.urandom(2), "big") % (i + 1)
        shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
    perm = {c: s for c, s in zip(canon, shuffled)}       # canonical -> build-local
    inv = {s: c for c, s in perm.items()}                 # build-local -> canonical
    return perm, inv


def _apply_perm(prog_dict: dict, perm: dict) -> None:
    def remap(code: dict) -> None:
        code["instrs"] = [[perm[op], arg] for (op, arg) in code["instrs"]]

    remap(prog_dict["main"])
    for code in prog_dict["functions"].values():
        remap(code)


def _unapply_perm(prog_dict: dict, inv: dict) -> None:
    def remap(code: dict) -> None:
        code["instrs"] = [[inv[op], arg] for (op, arg) in code["instrs"]]

    remap(prog_dict["main"])
    for code in prog_dict["functions"].values():
        remap(code)


# --------------------------------------------------------------------------
# key material
# --------------------------------------------------------------------------
def _keystream(n: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < n:
        out += sha256(_SEED_CONST + counter.to_bytes(4, "big")).digest()
        counter += 1
    return bytes(out[:n])


def _obfuscate(data: bytes) -> bytes:
    ks = _keystream(len(data))
    return bytes(a ^ b for a, b in zip(data, ks))


_deobfuscate = _obfuscate  # XOR is symmetric


def guard_hash() -> bytes:
    """SHA-256 over the runtime guard files' bytes (order-stable).

    Normalised for portability: forward-slash paths and LF line endings, so an
    integrity-bound artifact built on one platform or packaging (e.g. a Windows
    CRLF checkout vs a PyInstaller bundle) still decrypts on another.
    """
    base = os.path.dirname(os.path.abspath(__file__))
    h = sha256()
    for rel in _GUARD_FILES:
        norm = rel.replace(os.sep, "/")
        path = os.path.join(base, rel)
        try:
            with open(path, "rb") as fh:
                h.update(norm.encode())
                h.update(fh.read().replace(b"\r\n", b"\n"))
        except OSError:
            # Missing guard file is itself a tamper signal.
            h.update(b"MISSING:" + norm.encode())
    return h.digest()


def _node_id() -> bytes:
    return uuid.getnode().to_bytes(8, "big")


def _derive(seed: bytes, salt: bytes, policy: Policy) -> bytes:
    material = bytearray(seed)
    if policy.integrity_bound:
        material += guard_hash()
    if policy.node_lock:
        material += _node_id()
    return crypto.derive_key(bytes(material), salt)


def _aad(policy: Policy, salt_b64: str, seed_b64: str, key_field: dict,
         config_digest: str, backend: str) -> bytes:
    header = {
        "magic": MAGIC,
        "policy": policy.to_dict(),
        "salt": salt_b64,
        "seed": seed_b64,
        "key": key_field,
        "config_digest": config_digest,
        "backend": backend,
    }
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode()


# --------------------------------------------------------------------------
# build / load
# --------------------------------------------------------------------------
def _seal(payload_plain: bytes, policy: Policy, backend: str, *,
          key_ref: Optional[KeyRef], external_key: Optional[bytes],
          config_bytes: Optional[bytes]) -> bytes:
    """Encrypt an arbitrary payload into a ``.cby`` (shared by stack + IR)."""
    policy.validate()
    ref = key_ref or KeyRef()
    salt = os.urandom(16)
    if external_key is not None:
        key = external_key
        seed_field = b""
        key_field = {"provider": "external"}
    elif ref.provider == "embedded":
        seed = crypto.random_key()
        key = _derive(seed, salt, policy)
        seed_field = _obfuscate(seed)
        key_field = {"provider": "embedded"}
    else:
        key = _keys.resolve_key(ref)
        seed_field = b""
        key_field = ref.to_dict()

    salt_b64 = base64.b64encode(salt).decode()
    seed_b64 = base64.b64encode(seed_field).decode()
    config_digest = sha256(config_bytes).hexdigest() if config_bytes is not None else ""
    aad = _aad(policy, salt_b64, seed_b64, key_field, config_digest, backend)
    ct = crypto.encrypt(key, payload_plain, aad=aad)

    pkg = {
        "magic": MAGIC,
        "version": 1,
        "backend": backend,
        "policy": policy.to_dict(),
        "key": key_field,
        "config": {"bound": config_bytes is not None, "sha256": config_digest},
        "salt": salt_b64,
        "seed": seed_b64,
        "payload": base64.b64encode(ct).decode(),
    }
    return json.dumps(pkg, separators=(",", ":")).encode()


def _unseal(blob: bytes, *, external_key: Optional[bytes],
            config_bytes: Optional[bytes]) -> Tuple[bytes, Policy, str]:
    """Decrypt a ``.cby`` to its raw payload. Returns (payload, policy, backend)."""
    try:
        pkg = json.loads(blob)
        if pkg.get("magic") != MAGIC:
            raise TamperBreak("not a Ashlock package or header corrupted")
        backend = str(pkg.get("backend", "stack"))
        policy = Policy.from_dict(pkg["policy"])
        key_field = pkg.get("key", {"provider": "embedded"})
        ref = KeyRef.from_dict(key_field)
        cfg_meta = pkg.get("config", {"bound": False})
        salt_b64 = pkg["salt"]
        seed_b64 = pkg["seed"]
        salt = base64.b64decode(salt_b64)
        seed_field = base64.b64decode(seed_b64)
        ct = base64.b64decode(pkg["payload"])
    except TamperBreak:
        raise
    except Exception as exc:
        raise TamperBreak(f"package header unreadable: {exc}") from exc

    if cfg_meta.get("bound"):
        if config_bytes is None:
            raise TamperBreak("artifact is config-bound; its config file must be supplied to run")
        config_digest = sha256(config_bytes).hexdigest()
    else:
        config_digest = ""

    if external_key is not None:
        key = external_key
    elif ref.provider == "embedded":
        if not seed_field:
            raise TamperBreak("embedded artifact missing seed")
        key = _derive(_deobfuscate(seed_field), salt, policy)
    elif ref.provider == "external":
        raise TamperBreak("artifact uses a caller-supplied key; none was provided")
    else:
        try:
            key = _keys.resolve_key(ref)
        except _keys.KeyError_ as exc:
            raise TamperBreak(f"key provider failed - refusing to run: {exc}") from exc

    aad = _aad(policy, salt_b64, seed_b64, key_field, config_digest, backend)
    try:
        payload_plain = crypto.decrypt(key, ct, aad=aad)
    except Exception as exc:
        raise TamperBreak(
            "integrity/key verification failed - refusing to run (guard tampered, "
            "wrong machine, or corrupted artifact)"
        ) from exc
    return payload_plain, policy, backend


def build_package(program: "_c.Program", policy: Policy, *,
                  key_ref: Optional[KeyRef] = None,
                  external_key: Optional[bytes] = None,
                  config_bytes: Optional[bytes] = None) -> bytes:
    """Seal a stack-VM program into a ``.cby`` (executed by the Python VM)."""
    prog_dict = _program_to_dict(program)
    perm, inv = _make_perm()
    _apply_perm(prog_dict, perm)
    payload_plain = json.dumps(
        {"program": prog_dict, "perm_inv": {str(k): v for k, v in inv.items()}},
        separators=(",", ":"),
    ).encode()
    return _seal(payload_plain, policy, "stack",
                 key_ref=key_ref, external_key=external_key, config_bytes=config_bytes)


def build_ir_package(ir_text: str, policy: Policy, *,
                     key_ref: Optional[KeyRef] = None,
                     external_key: Optional[bytes] = None,
                     config_bytes: Optional[bytes] = None) -> bytes:
    """Seal an IR (.cir) payload into a ``.cby`` (executed by the native runtime)."""
    return _seal(ir_text.encode("utf-8"), policy, "ir",
                 key_ref=key_ref, external_key=external_key, config_bytes=config_bytes)


def load_package(blob: bytes, *, external_key: Optional[bytes] = None,
                 config_bytes: Optional[bytes] = None) -> Tuple[dict, Policy]:
    """Decrypt a stack-backend ``.cby`` and return (program dict, policy)."""
    payload, policy, backend = _unseal(blob, external_key=external_key, config_bytes=config_bytes)
    if backend != "stack":
        raise TamperBreak(f"not a stack-backend artifact (backend={backend!r}); "
                          f"use the native runtime for IR artifacts")
    data = json.loads(payload)
    prog_dict = data["program"]
    inv = {int(k): v for k, v in data["perm_inv"].items()}
    _unapply_perm(prog_dict, inv)
    return prog_dict, policy


def load_ir_text(blob: bytes, *, external_key: Optional[bytes] = None,
                 config_bytes: Optional[bytes] = None) -> Tuple[str, Policy]:
    """Decrypt an IR-backend ``.cby`` and return (IR text, policy)."""
    payload, policy, backend = _unseal(blob, external_key=external_key, config_bytes=config_bytes)
    if backend != "ir":
        raise TamperBreak(f"not an IR-backend artifact (backend={backend!r})")
    return payload.decode("utf-8"), policy


def scorch_file(path: Optional[str]) -> bool:
    """Replace a file's entire contents with unrecoverable random gibberish.

    Used by the ``scorch`` break action. The original bytes are overwritten in
    place with cryptographically random data of the same length (so an attacker
    opening the file sees only meaningless bytes), then the data is flushed to
    disk. The file is intentionally left non-empty - it is gibberish, not gone.
    Best-effort: returns True if it wrote over something.
    """
    if not path or not os.path.isfile(path):
        return False
    try:
        size = max(os.path.getsize(path), 64)
        with open(path, "r+b", buffering=0) as fh:
            fh.seek(0)
            fh.write(os.urandom(size))
            fh.truncate(size)
            fh.flush()
            os.fsync(fh.fileno())
        return True
    except OSError:
        return False


def consume_artifact(path: str) -> None:
    """Overwrite a one-time artifact's payload so it cannot run again."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            pkg = json.load(fh)
        size = len(base64.b64decode(pkg.get("payload", "")))
        pkg["payload"] = base64.b64encode(os.urandom(max(size, 16))).decode()
        pkg["consumed"] = True
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(pkg, fh, separators=(",", ":"))
    except OSError:
        pass
