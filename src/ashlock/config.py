"""Build policy and the developer-facing ``shield.json`` config.

The config is intentionally tiny and JSON (no extra dependency, parses fast,
negligible memory). It tells the compiler three things you asked for:

  * **what the triggers are**  -> ``triggers``
  * **when to break**          -> which triggers are armed (above) + lifecycle
                                  flags (``ephemeral`` / ``one_time``)
  * **how to break**           -> ``on_break`` (the response actions)

Example ``shield.json``::

    {
      "entry": "program.cdr",
      "output": "program.cby",
      "triggers": ["debugger", "retool", "integrity"],
      "on_break": ["corrupt", "halt"],
      "ephemeral": true,
      "one_time": false,
      "integrity_bound": true,
      "node_lock": false
    }
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List, Optional

from .errors import AshlockError
from .keys import KeyRef

VALID_TRIGGERS = {"debugger", "retool", "timing", "integrity"}
VALID_ACTIONS = {"corrupt", "halt", "wipe", "raise", "log", "scorch"}

# Policy field names, and the additional top-level keys a shield.json may carry.
_POLICY_BOOL_FIELDS = ("ephemeral", "one_time", "integrity_bound", "node_lock")
_POLICY_KEYS = {"triggers", "on_break", *_POLICY_BOOL_FIELDS}
_CONFIG_KEYS = _POLICY_KEYS | {"entry", "output", "key", "bind_config"}


class ConfigError(AshlockError):
    pass


def _require_bool(d: dict, key: str, default: bool) -> bool:
    """A policy flag must be a real JSON boolean. Accepting the string "false"
    (which is truthy) would silently flip a setting - exactly the kind of quiet
    misconfiguration a security policy must not allow."""
    if key not in d:
        return default
    val = d[key]
    if not isinstance(val, bool):
        raise ConfigError(
            f"policy field {key!r} must be a JSON boolean (true/false), "
            f"not {type(val).__name__} {val!r}"
        )
    return val


def _require_list(d: dict, key: str, default: list) -> list:
    if key not in d:
        return list(default)
    val = d[key]
    if not isinstance(val, list):
        raise ConfigError(f"policy field {key!r} must be a list, not {type(val).__name__}")
    return list(val)


@dataclass
class Policy:
    """The compiled, enforced protection policy (stored in the package)."""

    triggers: List[str] = field(default_factory=lambda: ["debugger", "integrity"])
    on_break: List[str] = field(default_factory=lambda: ["corrupt", "halt"])
    ephemeral: bool = True           # zeroize keys/secrets when the task finishes
    one_time: bool = False           # consume (overwrite) the artifact after one run
    integrity_bound: bool = True     # derive the key from guard-code hash
    node_lock: bool = False          # bind the key to this machine

    def to_dict(self) -> dict:
        return {
            "triggers": list(self.triggers),
            "on_break": list(self.on_break),
            "ephemeral": self.ephemeral,
            "one_time": self.one_time,
            "integrity_bound": self.integrity_bound,
            "node_lock": self.node_lock,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        return cls(
            triggers=_require_list(d, "triggers", ["debugger", "integrity"]),
            on_break=_require_list(d, "on_break", ["corrupt", "halt"]),
            ephemeral=_require_bool(d, "ephemeral", True),
            one_time=_require_bool(d, "one_time", False),
            integrity_bound=_require_bool(d, "integrity_bound", True),
            node_lock=_require_bool(d, "node_lock", False),
        )

    def validate(self) -> None:
        bad_t = set(self.triggers) - VALID_TRIGGERS
        if bad_t:
            raise ConfigError(f"unknown trigger(s): {sorted(bad_t)}; valid: {sorted(VALID_TRIGGERS)}")
        bad_a = set(self.on_break) - VALID_ACTIONS
        if bad_a:
            raise ConfigError(f"unknown action(s): {sorted(bad_a)}; valid: {sorted(VALID_ACTIONS)}")
        if not self.on_break:
            raise ConfigError("on_break must list at least one action")

    @property
    def anti_debug(self) -> bool:
        return bool({"debugger", "retool", "timing"} & set(self.triggers))

    @property
    def check_integrity(self) -> bool:
        return "integrity" in self.triggers


@dataclass
class BuildConfig:
    entry: str
    output: str
    policy: Policy
    key_ref: Optional[KeyRef] = None
    bind_config: bool = False

    @classmethod
    def load(cls, path: str) -> "BuildConfig":
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError as exc:
            raise ConfigError(f"config not found: {path}") from exc
        except json.JSONDecodeError as exc:
            raise ConfigError(f"invalid JSON in {path}: {exc}") from exc
        if "entry" not in data:
            raise ConfigError("config must set 'entry' (the .cdr source file)")
        unknown = set(data) - _CONFIG_KEYS
        if unknown:
            raise ConfigError(
                f"unknown config key(s) {sorted(unknown)} (a typo is silently "
                f"ignored otherwise); allowed: {sorted(_CONFIG_KEYS)}"
            )
        policy = Policy.from_dict(data)
        policy.validate()
        entry = str(data["entry"])
        output = str(data.get("output") or (entry.rsplit(".", 1)[0] + ".cby"))
        key_ref = KeyRef.from_dict(data["key"]) if data.get("key") else None
        bind_config = bool(data.get("bind_config", False))
        return cls(entry=entry, output=output, policy=policy, key_ref=key_ref, bind_config=bind_config)
