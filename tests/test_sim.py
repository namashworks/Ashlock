"""Tests for the scenario simulator (``ashlock sim``)."""

import io
import json
import os

import pytest

from ashlock import package as pkg
from ashlock.compiler import compile_source
from ashlock.config import Policy
from ashlock.errors import AshlockError
from ashlock.simulate import Scenario, load_target, run_scenario, run_suite

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _prog(src):
    return pkg._program_to_dict(compile_source(src))


# -- outcomes --------------------------------------------------------------
def test_normal_run_is_ok():
    prog = _prog('print("hello")\n')
    pol = Policy(triggers=["debugger"], on_break=["corrupt", "halt"], integrity_bound=False)
    r = run_scenario(prog, pol, Scenario(name="n", expect={"outcome": "ok", "stdout_contains": "hello"}))
    assert r.passed and r.outcome == "ok"
    assert "hello" in r.stdout


def test_simulated_debugger_breaks():
    prog = _prog('print("hi")\n')
    pol = Policy(triggers=["debugger"], on_break=["corrupt", "halt"], integrity_bound=False)
    r = run_scenario(prog, pol, Scenario(name="d", simulate={"debugger": True},
                                         expect={"outcome": "broke", "action": "corrupt"}))
    assert r.passed and r.outcome == "broke"
    # Present from the start: it breaks before producing output.
    assert "hi" not in r.stdout


def test_unarmed_trigger_cannot_fire():
    # 'timing' is not in the policy, so simulating it must NOT break: a useful
    # finding that the config does not defend against that threat.
    prog = _prog('print("hi")\n')
    pol = Policy(triggers=["debugger"], on_break=["corrupt", "halt"], integrity_bound=False)
    r = run_scenario(prog, pol, Scenario(name="t", simulate={"timing": True},
                                         expect={"outcome": "ok"}))
    assert r.passed and r.outcome == "ok"


def test_integrity_tamper_is_refused():
    prog = _prog('print("hi")\n')
    pol = Policy(triggers=["integrity"], on_break=["corrupt", "halt"], integrity_bound=True)
    r = run_scenario(prog, pol, Scenario(name="i", simulate={"integrity": "tampered"},
                                         expect={"outcome": "refused", "error_contains": "integrity"}))
    assert r.passed and r.outcome == "refused"


def test_node_lock_mismatch_is_refused():
    prog = _prog('print("hi")\n')
    pol = Policy(triggers=[], on_break=["halt"], integrity_bound=False, node_lock=True)
    r = run_scenario(prog, pol, Scenario(name="node", simulate={"node": "mismatch"},
                                         expect={"outcome": "refused"}))
    assert r.passed and r.outcome == "refused"


# -- lifecycle effects -----------------------------------------------------
def test_ephemeral_wipes_secrets_on_clean_run():
    prog = _prog('secret k = "s"\nif k == "s":\n    print("ok")\n')
    pol = Policy(triggers=[], on_break=["halt"], ephemeral=True, integrity_bound=False)
    r = run_scenario(prog, pol, Scenario(name="e", expect={"outcome": "ok", "secrets_wiped": True}))
    assert r.passed and r.secrets_wiped


def test_one_time_records_consume():
    prog = _prog('print("done")\n')
    pol = Policy(triggers=[], on_break=["halt"], one_time=True, integrity_bound=False)
    r = run_scenario(prog, pol, Scenario(name="o", expect={"outcome": "ok", "consumed": True}))
    assert r.passed and r.consumed


def test_scorch_is_recorded_not_executed():
    # The destructive action must be recorded, and the real scorch_file must be
    # restored afterward (never left monkeypatched).
    before = pkg.scorch_file
    prog = _prog('print("x")\n')
    pol = Policy(triggers=["debugger"], on_break=["scorch"], integrity_bound=False)
    r = run_scenario(prog, pol, Scenario(name="s", simulate={"debugger": True},
                                         expect={"outcome": "broke", "action": "scorch"}))
    assert r.passed and r.scorched
    assert pkg.scorch_file is before  # restored


# -- inputs ----------------------------------------------------------------
def test_inputs_are_seeded_as_globals():
    prog = _prog('print("level=" + level)\n')
    pol = Policy(triggers=[], on_break=["halt"], integrity_bound=False)
    r = run_scenario(prog, pol, Scenario(name="in", inputs={"level": 7},
                                         expect={"outcome": "ok", "stdout_contains": "level=7"}))
    assert r.passed


# -- the suite runner ------------------------------------------------------
def test_run_suite_exit_codes(tmp_path):
    src = tmp_path / "p.cdr"
    src.write_text('print("hello")\n', encoding="utf-8")

    ok = tmp_path / "ok.json"
    ok.write_text(json.dumps({"scenarios": [
        {"name": "ok", "expect": {"outcome": "ok", "stdout_contains": "hello"}}
    ]}), encoding="utf-8")
    assert run_suite(str(ok), str(src)) == 0

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"scenarios": [
        {"name": "bad", "expect": {"outcome": "broke"}}
    ]}), encoding="utf-8")
    assert run_suite(str(bad), str(src)) == 1


def test_shipped_example_suite_passes(monkeypatch):
    monkeypatch.chdir(ROOT)
    assert run_suite("examples/scenarios.json", "examples/shield.json") == 0


# -- honesty: scenario validation -----------------------------------------
def test_empty_expect_is_rejected():
    with pytest.raises(AshlockError, match="non-empty"):
        Scenario(name="e", expect={}).validate()


def test_unknown_expect_key_is_rejected():
    with pytest.raises(AshlockError, match="unknown expect key"):
        Scenario(name="u", expect={"outcom": "ok"}).validate()


def test_unknown_simulate_key_is_rejected():
    with pytest.raises(AshlockError, match="unknown simulate key"):
        Scenario(name="s", simulate={"debuger": True}, expect={"outcome": "ok"}).validate()


def test_bad_outcome_value_is_rejected():
    with pytest.raises(AshlockError, match="outcome"):
        Scenario(name="o", expect={"outcome": "okk"}).validate()


def test_run_scenario_validates_too():
    prog = _prog('print("x")\n')
    pol = Policy(triggers=[], on_break=["halt"], integrity_bound=False)
    with pytest.raises(AshlockError):
        run_scenario(prog, pol, Scenario(name="bad", expect={}))


def test_suite_rejects_invalid_scenario_file(tmp_path):
    src = tmp_path / "p.cdr"
    src.write_text('print("hi")\n', encoding="utf-8")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"scenarios": [
        {"name": "typo", "simulate": {"debuger": True}, "expect": {"outcome": "broke"}}
    ]}), encoding="utf-8")
    with pytest.raises(AshlockError, match="unknown simulate key"):
        run_suite(str(bad), str(src))


# -- honesty: native IR-path compatibility ---------------------------------
def test_ir_compatible_program_reports_none(tmp_path):
    src = tmp_path / "num.cdr"
    src.write_text("x = 1.0\nprint(x + 2.0)\n", encoding="utf-8")
    _prog_dict, _pol, ir_report = load_target(str(src))
    assert ir_report is None


def test_ir_incompatible_program_is_surfaced(tmp_path):
    # `secret` has no native IR lowering yet: sim must say so, not hide it.
    src = tmp_path / "sec.cdr"
    src.write_text('secret k = "s"\nprint("x")\n', encoding="utf-8")
    _prog_dict, _pol, ir_report = load_target(str(src))
    assert ir_report is not None and "IR backend" in ir_report

    scn = tmp_path / "s.json"
    scn.write_text(json.dumps({"scenarios": [
        {"name": "runs", "expect": {"outcome": "ok", "stdout_contains": "x"}}
    ]}), encoding="utf-8")
    out = io.StringIO()
    # Scenario still passes on the stack backend (exit 0), but the report warns.
    assert run_suite(str(scn), str(src), stream=out) == 0
    text = out.getvalue()
    assert "NOT COMPATIBLE" in text and "build-ir" in text


# -- honesty: empty / malformed suites -------------------------------------
def test_empty_suite_is_rejected(tmp_path):
    src = tmp_path / "p.cdr"
    src.write_text('print("hi")\n', encoding="utf-8")
    for body in ([], {"scenarios": []}):
        f = tmp_path / "s.json"
        f.write_text(json.dumps(body), encoding="utf-8")
        with pytest.raises(AshlockError, match="no scenarios"):
            run_suite(str(f), str(src))


def test_malformed_scenario_is_a_clean_error(tmp_path):
    src = tmp_path / "p.cdr"
    src.write_text('print("hi")\n', encoding="utf-8")
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"scenarios": ["not an object"]}), encoding="utf-8")
    with pytest.raises(AshlockError, match="must be an object"):
        run_suite(str(f), str(src))


def test_empty_stdout_contains_is_rejected():
    with pytest.raises(AshlockError, match="empty string"):
        Scenario(name="v", expect={"stdout_contains": ""}).validate()


def test_unknown_policy_override_key_is_rejected():
    prog = _prog('print("x")\n')
    pol = Policy(triggers=[], on_break=["halt"], integrity_bound=False)
    with pytest.raises(AshlockError, match="policy override"):
        run_scenario(prog, pol, Scenario(name="p", policy={"one_tiem": True},
                                         expect={"outcome": "ok"}))


# -- honesty: sim applies the build typechecker ----------------------------
def test_sim_rejects_type_error_like_build(tmp_path):
    # Declaring a num variable with a string fails `ashlock build`; sim must
    # agree, not pass the program and imply it is buildable.
    src = tmp_path / "bad.cdr"
    src.write_text('y: num = "hello"\nprint(y)\n', encoding="utf-8")
    f = tmp_path / "s.json"
    f.write_text(json.dumps({"scenarios": [
        {"name": "t", "expect": {"outcome": "ok"}}
    ]}), encoding="utf-8")
    with pytest.raises(AshlockError):
        run_suite(str(f), str(src))


# -- honesty: no process-wide monkeypatching -------------------------------
def test_destructive_actions_never_patch_the_package():
    before_scorch = pkg.scorch_file
    before_consume = pkg.consume_artifact
    prog = _prog('print("x")\n')
    pol = Policy(triggers=["debugger"], on_break=["scorch"],
                 one_time=True, integrity_bound=False)
    r = run_scenario(prog, pol, Scenario(name="s", simulate={"debugger": True},
                                         expect={"outcome": "broke", "action": "scorch"}))
    assert r.passed and r.scorched
    # The real module functions are the same objects throughout: the simulator
    # injects recorders into the VM instead of patching the package.
    assert pkg.scorch_file is before_scorch
    assert pkg.consume_artifact is before_consume
