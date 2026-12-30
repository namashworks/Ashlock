"""Test suite for the Ashlock toolchain."""

import json
import sys

import pytest

from ashlock import build_package, compile_source, load_package, run_program
from ashlock import package as pkg
from ashlock.config import BuildConfig, ConfigError, Policy
from ashlock.errors import AshlockSyntaxError, CompileError, TamperBreak


def run_src(source, policy=None, capsys=None):
    program = compile_source(source)
    policy = policy or Policy(triggers=[], on_break=["log"], integrity_bound=False)
    prog_dict = pkg._program_to_dict(program)
    run_program(prog_dict, policy)


# -- language basics -------------------------------------------------------
def test_arithmetic_and_print(capsys):
    run_src("print(2 + 3 * 4)\nprint(10 / 4)\nprint(10 % 3)\n")
    out = capsys.readouterr().out.splitlines()
    assert out == ["14", "2.5", "1"]


def test_strings_and_concat(capsys):
    run_src('print("a" + "b" + "c")\nprint("n=" + 5)\n')
    assert capsys.readouterr().out.splitlines() == ["abc", "n=5"]


def test_if_elif_else(capsys):
    src = (
        "def g(x):\n"
        "    if x > 5:\n"
        "        return \"big\"\n"
        "    elif x > 2:\n"
        "        return \"mid\"\n"
        "    else:\n"
        "        return \"small\"\n"
        "print(g(9))\nprint(g(3))\nprint(g(1))\n"
    )
    run_src(src)
    assert capsys.readouterr().out.splitlines() == ["big", "mid", "small"]


def test_while_loop(capsys):
    run_src("i = 0\nwhile i < 3:\n    print(i)\n    i = i + 1\n")
    assert capsys.readouterr().out.splitlines() == ["0", "1", "2"]


def test_recursion(capsys):
    src = (
        "def fact(n):\n"
        "    if n <= 1:\n"
        "        return 1\n"
        "    return n * fact(n - 1)\n"
        "print(fact(5))\n"
    )
    run_src(src)
    assert capsys.readouterr().out.strip() == "120"


def test_boolean_short_circuit(capsys):
    run_src("print(true and false)\nprint(true or false)\nprint(not true)\n")
    assert capsys.readouterr().out.splitlines() == ["false", "true", "false"]


def test_power_and_floordiv(capsys):
    run_src("print(2 ** 10)\nprint(7 // 2)\n")
    assert capsys.readouterr().out.splitlines() == ["1024", "3"]


def test_print_multiple_args(capsys):
    run_src('print("a", 1, true)\n')
    assert capsys.readouterr().out.strip() == "a 1 true"


def test_lists_index_and_assign(capsys):
    run_src("xs = [1, 2, 3]\nxs[0] = 9\nprint(xs)\nprint(xs[-1])\nprint(len(xs))\n")
    assert capsys.readouterr().out.splitlines() == ["[9, 2, 3]", "3", "3"]


def test_list_concatenation(capsys):
    run_src("a = [1, 2]\nb = [3]\nprint(a + b)\n")
    assert capsys.readouterr().out.strip() == "[1, 2, 3]"


def test_maps(capsys):
    run_src('m = {"a": 1}\nm["b"] = 2\nprint(m["a"] + m["b"])\nprint("b" in m)\nprint(len(m))\n')
    assert capsys.readouterr().out.splitlines() == ["3", "true", "2"]


def test_for_over_range(capsys):
    run_src("s = 0\nfor i in range(1, 5):\n    s = s + i\nprint(s)\n")
    assert capsys.readouterr().out.strip() == "10"


def test_for_break_continue(capsys):
    src = (
        "for i in range(10):\n"
        "    if i == 2:\n"
        "        continue\n"
        "    if i == 5:\n"
        "        break\n"
        "    print(i)\n"
    )
    run_src(src)
    assert capsys.readouterr().out.splitlines() == ["0", "1", "3", "4"]


def test_for_over_list_and_string(capsys):
    run_src('for c in "ab":\n    print(c)\nfor x in [7, 8]:\n    print(x)\n')
    assert capsys.readouterr().out.splitlines() == ["a", "b", "7", "8"]


def test_in_operators(capsys):
    run_src('print(2 in [1, 2])\nprint(9 not in [1, 2])\nprint("x" in "xyz")\n')
    assert capsys.readouterr().out.splitlines() == ["true", "true", "true"]


def test_builtins(capsys):
    run_src('print(abs(-3))\nprint(str(5) + "!")\nprint(int("12") + 1)\nprint(min([4, 2, 8]), max([4, 2, 8]))\n')
    assert capsys.readouterr().out.splitlines() == ["3", "5!", "13", "2 8"]


def test_break_outside_loop_is_error():
    with pytest.raises(CompileError):
        compile_source("break\n")


def test_index_out_of_range():
    from ashlock.errors import AshlockRuntimeError

    with pytest.raises(AshlockRuntimeError):
        run_src("xs = [1]\nprint(xs[5])\n")


def test_syntax_error():
    with pytest.raises(AshlockSyntaxError):
        compile_source("def f(:\n    return 1\n")


def test_duplicate_function():
    with pytest.raises(CompileError):
        compile_source("def f():\n    return 1\ndef f():\n    return 2\n")


# -- packaging: metamorphic + round trip -----------------------------------
def test_metamorphic_builds_differ_but_decrypt_equal():
    program = compile_source('print("hi")\n')
    policy = Policy(triggers=["integrity"], on_break=["halt"])
    a, b = build_package(program, policy), build_package(program, policy)
    assert json.loads(a)["payload"] != json.loads(b)["payload"]
    assert load_package(a)[0] == load_package(b)[0]


def test_run_from_package(capsys):
    program = compile_source('print("secret mission")\n')
    policy = Policy(triggers=["integrity"], on_break=["halt"])
    prog, pol = load_package(build_package(program, policy))
    run_program(prog, pol)
    assert capsys.readouterr().out.strip() == "secret mission"


# -- tamper reactions ------------------------------------------------------
def test_guard_tamper_breaks_decryption(monkeypatch):
    program = compile_source('print("x")\n')
    blob = build_package(program, Policy(triggers=["integrity"], on_break=["halt"]))
    monkeypatch.setattr(pkg, "guard_hash", lambda: b"\x00" * 32)
    with pytest.raises(TamperBreak):
        load_package(blob)


def test_node_lock_wrong_machine_breaks(monkeypatch):
    program = compile_source('print("x")\n')
    policy = Policy(triggers=["integrity"], on_break=["halt"], node_lock=True)
    blob = build_package(program, policy)
    monkeypatch.setattr(pkg, "_node_id", lambda: b"\xff" * 8)
    with pytest.raises(TamperBreak):
        load_package(blob)


def test_debugger_present_triggers_break():
    program = compile_source('print("x")\n')
    prog, pol = load_package(build_package(program, Policy(triggers=["debugger"], on_break=["corrupt", "halt"])))
    old = sys.gettrace()
    sys.settrace(lambda *a: None)
    try:
        with pytest.raises(TamperBreak):
            run_program(prog, pol)
    finally:
        sys.settrace(old)


def test_bitflip_payload_breaks():
    program = compile_source('print("x")\n')
    blob = bytearray(build_package(program, Policy(triggers=["integrity"], on_break=["halt"])))
    pkgd = json.loads(bytes(blob))
    pkgd["payload"] = pkgd["payload"][:-4] + ("AAAA" if not pkgd["payload"].endswith("AAAA") else "BBBB")
    with pytest.raises(TamperBreak):
        load_package(json.dumps(pkgd).encode())


# -- lifecycle: one-time / ephemeral ---------------------------------------
def test_one_time_consumes_artifact(tmp_path):
    program = compile_source('print("once")\n')
    policy = Policy(triggers=["integrity"], on_break=["halt"], one_time=True)
    path = tmp_path / "once.cby"
    path.write_bytes(build_package(program, policy))
    prog, pol = load_package(path.read_bytes())
    run_program(prog, pol, artifact_path=str(path))
    with pytest.raises(TamperBreak):
        load_package(path.read_bytes())


# -- external keys ---------------------------------------------------------
import base64
import os as _os

from ashlock.keys import KeyRef, coerce_key
from ashlock.keys import KeyError_ as KeyErr


def _mk(src='print("ok")\n'):
    return compile_source(src)


def test_coerce_key_formats():
    raw = _os.urandom(32)
    assert coerce_key(raw) == raw
    assert coerce_key(raw.hex()) == raw
    assert coerce_key(base64.b64encode(raw).decode()) == raw
    with pytest.raises(KeyErr):
        coerce_key("tooshort")


def test_env_key_roundtrip(monkeypatch, capsys):
    key = base64.b64encode(_os.urandom(32)).decode()
    monkeypatch.setenv("ASHLOCK_TEST_KEY", key)
    ref = KeyRef(provider="env", locator="ASHLOCK_TEST_KEY")
    blob = build_package(_mk(), Policy(triggers=["integrity"], on_break=["halt"]), key_ref=ref)
    # artifact stores only the locator, never the key
    assert json.loads(blob)["key"] == {"provider": "env", "locator": "ASHLOCK_TEST_KEY"}
    assert json.loads(blob)["seed"] == ""
    prog, pol = load_package(blob)
    run_program(prog, pol)
    assert capsys.readouterr().out.strip() == "ok"


def test_env_key_missing_refuses(monkeypatch):
    key = base64.b64encode(_os.urandom(32)).decode()
    monkeypatch.setenv("ASHLOCK_TEST_KEY", key)
    ref = KeyRef(provider="env", locator="ASHLOCK_TEST_KEY")
    blob = build_package(_mk(), Policy(triggers=["integrity"], on_break=["halt"]), key_ref=ref)
    monkeypatch.delenv("ASHLOCK_TEST_KEY", raising=False)
    with pytest.raises(TamperBreak):
        load_package(blob)


def test_env_key_wrong_refuses(monkeypatch):
    monkeypatch.setenv("ASHLOCK_TEST_KEY", base64.b64encode(_os.urandom(32)).decode())
    ref = KeyRef(provider="env", locator="ASHLOCK_TEST_KEY")
    blob = build_package(_mk(), Policy(triggers=["integrity"], on_break=["halt"]), key_ref=ref)
    monkeypatch.setenv("ASHLOCK_TEST_KEY", base64.b64encode(_os.urandom(32)).decode())
    with pytest.raises(TamperBreak):
        load_package(blob)


def test_file_key_roundtrip(tmp_path, capsys):
    raw = _os.urandom(32)
    kf = tmp_path / "app.key"
    kf.write_bytes(raw)
    ref = KeyRef(provider="file", locator=str(kf))
    blob = build_package(_mk(), Policy(triggers=["integrity"], on_break=["halt"]), key_ref=ref)
    prog, pol = load_package(blob)
    run_program(prog, pol)
    assert capsys.readouterr().out.strip() == "ok"


def test_external_raw_key(capsys):
    raw = _os.urandom(32)
    blob = build_package(_mk(), Policy(triggers=["integrity"], on_break=["halt"]), external_key=raw)
    assert json.loads(blob)["key"] == {"provider": "external"}
    with pytest.raises(TamperBreak):      # no key supplied
        load_package(blob)
    prog, pol = load_package(blob, external_key=raw)
    run_program(prog, pol)
    assert capsys.readouterr().out.strip() == "ok"


def test_remote_https_enforced():
    from ashlock import keys as kmod

    with pytest.raises(KeyErr):
        kmod.resolve_key(KeyRef(provider="remote", locator="http://insecure.example/key"))


def test_keyref_unknown_provider():
    with pytest.raises(KeyErr):
        KeyRef.from_dict({"provider": "bogus"})


def test_config_key_section(tmp_path):
    f = tmp_path / "shield.json"
    f.write_text(json.dumps({
        "entry": "p.cdr",
        "key": {"provider": "env", "locator": "APP_KEY"},
    }))
    bc = BuildConfig.load(str(f))
    assert bc.key_ref is not None
    assert bc.key_ref.provider == "env"
    assert bc.key_ref.locator == "APP_KEY"


# -- two-file binding + scorch --------------------------------------------
def test_config_binding_roundtrip(capsys):
    cfg = b'{"triggers":["integrity"]}'
    blob = build_package(_mk(), Policy(triggers=["integrity"], on_break=["halt"]), config_bytes=cfg)
    assert json.loads(blob)["config"]["bound"] is True
    # missing config -> refuse
    with pytest.raises(TamperBreak):
        load_package(blob)
    # altered config -> refuse
    with pytest.raises(TamperBreak):
        load_package(blob, config_bytes=cfg + b" ")
    # correct config -> ok
    prog, pol = load_package(blob, config_bytes=cfg)
    run_program(prog, pol)
    assert capsys.readouterr().out.strip() == "ok"


def test_scorch_destroys_artifact_and_config(tmp_path):
    art = tmp_path / "mission.cby"
    conf = tmp_path / "mission.json"
    orig_art = build_package(_mk(), Policy(triggers=["debugger"], on_break=["scorch"]))
    orig_conf = b'{"triggers":["debugger"],"on_break":["scorch"]}'
    art.write_bytes(orig_art)
    conf.write_bytes(orig_conf)
    prog, pol = load_package(art.read_bytes())

    old = sys.gettrace()
    sys.settrace(lambda *a: None)  # trip the debugger trigger
    try:
        with pytest.raises(TamperBreak):
            run_program(prog, pol, artifact_path=str(art), config_path=str(conf))
    finally:
        sys.settrace(old)

    # Both files are now unrecoverable gibberish (non-empty, changed, unusable).
    scorched_art = art.read_bytes()
    assert scorched_art != orig_art and len(scorched_art) > 0
    assert conf.read_bytes() != orig_conf and len(conf.read_bytes()) > 0
    # The scorched artifact no longer loads - attacker gets nothing usable.
    with pytest.raises(TamperBreak):
        load_package(scorched_art)


# -- config ----------------------------------------------------------------
def test_config_roundtrip(tmp_path):
    cfg = {
        "entry": "p.cdr",
        "output": "p.cby",
        "triggers": ["debugger", "integrity"],
        "on_break": ["wipe", "halt"],
        "ephemeral": True,
        "one_time": True,
    }
    f = tmp_path / "shield.json"
    f.write_text(json.dumps(cfg))
    bc = BuildConfig.load(str(f))
    assert bc.entry == "p.cdr"
    assert bc.policy.one_time is True
    assert bc.policy.on_break == ["wipe", "halt"]


def test_config_rejects_unknown_trigger(tmp_path):
    f = tmp_path / "shield.json"
    f.write_text(json.dumps({"entry": "p.cdr", "triggers": ["nope"]}))
    with pytest.raises(ConfigError):
        BuildConfig.load(str(f))
