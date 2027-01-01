"""Tests for the scenario simulator (``ashlock sim``)."""

import json
import os

from ashlock import package as pkg
from ashlock.compiler import compile_source
from ashlock.config import Policy
from ashlock.simulate import Scenario, run_scenario, run_suite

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
