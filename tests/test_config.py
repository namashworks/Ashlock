"""Config policy parsing: a security policy must not be set by a typo or a
string that happens to be truthy."""

import json

import pytest

from ashlock.config import BuildConfig, ConfigError, Policy


def test_boolean_fields_require_json_booleans():
    assert Policy.from_dict({"one_time": False}).one_time is False
    assert Policy.from_dict({"one_time": True}).one_time is True


@pytest.mark.parametrize("field", ["one_time", "ephemeral", "integrity_bound", "node_lock"])
@pytest.mark.parametrize("bad", ["false", "true", "no", 0, 1])
def test_string_or_int_boolean_is_rejected(field, bad):
    # Previously "false" parsed as True (string truthiness) - a silent flip.
    with pytest.raises(ConfigError):
        Policy.from_dict({field: bad})


def test_list_fields_must_be_lists():
    with pytest.raises(ConfigError):
        Policy.from_dict({"triggers": "debugger"})


def test_unknown_config_key_is_rejected(tmp_path):
    cfg = tmp_path / "shield.json"
    cfg.write_text(json.dumps({"entry": "p.cdr", "one_tiem": True}), encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown config key"):
        BuildConfig.load(str(cfg))


def test_valid_config_still_loads(tmp_path):
    cfg = tmp_path / "shield.json"
    cfg.write_text(json.dumps({
        "entry": "p.cdr", "one_time": True, "ephemeral": False,
        "triggers": ["debugger"], "on_break": ["halt"],
    }), encoding="utf-8")
    bc = BuildConfig.load(str(cfg))
    assert bc.policy.one_time is True and bc.policy.ephemeral is False
