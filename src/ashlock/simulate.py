"""Scenario simulation: rehearse a program before you ship it.

``ashlock sim`` runs your program against a list of scenarios, each one a
real-life situation you want to prove out first: a set of input variables, a
set of conditions to simulate (a debugger attached, a tampered guard, a
different machine), and the outcome you expect.

It drives the *real* VM and the *real* policy machinery (triggers, on_break
responses, ephemeral/one_time lifecycle), so what you observe is what the
shield would actually do. Two differences from a live run make it safe and
repeatable:

  * **Dry run.** The destructive actions (``scorch`` the artifact, ``consume``
    a one_time artifact) are intercepted and *recorded*, never executed. No
    real file is ever overwritten by a simulation.
  * **Simulated conditions.** Instead of needing a debugger actually attached
    or a real clock delay, you declare which armed trigger fires. The response
    logic that runs is the real one.

Honest limits (the simulator states these, it does not paper over them):

  * It proves your *reaction* logic: "when this trigger fires, this is the
    response." It cannot predict *whether* an environment-sensitive detector
    (timing, anti-debug) will fire on some specific real machine.
  * A trigger can only fire if the policy actually arms it. Asking a scenario
    to fire a trigger the policy does not list is itself a useful finding: the
    run comes back ``ok``, showing the config does not defend against it.
  * Integrity and node-lock are enforced at load time, so a simulated tamper or
    wrong-machine produces ``refused`` (the program never runs), matching the
    real artifact refusing to decrypt.
"""

from __future__ import annotations

import io
import json
import sys
from contextlib import redirect_stdout
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from . import package as _package
from .compiler import compile_source
from .config import BuildConfig, Policy
from .errors import AshlockError, TamperBreak
from .vm import VM

# Triggers that are checked while the program runs (as opposed to integrity /
# node-lock, which are load-time key bindings).
_RUNTIME_TRIGGERS = ("debugger", "retool", "timing")


# --------------------------------------------------------------------------
# simulated triggers
# --------------------------------------------------------------------------
class _SimThreat:
    __slots__ = ("source",)

    def __init__(self, source: str):
        self.source = source

    def __str__(self) -> str:
        return f"simulated {self.source} condition"


class _SimTrigger:
    """Stands in for a real detector; fires deterministically per scenario."""

    __slots__ = ("_source", "_fires")

    def __init__(self, source: str, fires: bool):
        self._source = source
        self._fires = fires

    def check(self):
        return _SimThreat(self._source) if self._fires else None


# --------------------------------------------------------------------------
# scenario + result model
# --------------------------------------------------------------------------
@dataclass
class Scenario:
    name: str
    inputs: Dict[str, Any] = field(default_factory=dict)
    simulate: Dict[str, Any] = field(default_factory=dict)
    expect: Dict[str, Any] = field(default_factory=dict)
    policy: Optional[Dict[str, Any]] = None  # optional per-scenario overrides


@dataclass
class Result:
    name: str
    passed: bool
    outcome: str            # ok | broke | refused | error
    stdout: str
    secrets_wiped: bool
    scorched: bool
    consumed: bool
    error: str
    failures: List[str]


# --------------------------------------------------------------------------
# loading
# --------------------------------------------------------------------------
def _coerce(value: Any) -> Any:
    """JSON ints become floats so inputs match the language's number model."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return float(value)
    if isinstance(value, list):
        return [_coerce(v) for v in value]
    if isinstance(value, dict):
        return {k: _coerce(v) for k, v in value.items()}
    return value


def _policy_from_source(program) -> Policy:
    """Default policy for a bare .cdr: honor an in-source ``protect:`` block,
    else fall back to the same defaults ``build`` would apply."""
    policy = Policy()
    if getattr(program, "protect", None):
        trigs: List[str] = []
        acts: List[str] = []
        for trig, actions in program.protect:
            if trig not in trigs:
                trigs.append(trig)
            for a in actions:
                if a not in acts:
                    acts.append(a)
        if trigs:
            policy.triggers = trigs
        if acts:
            policy.on_break = acts
    policy.validate()
    return policy


def load_target(target: str):
    """Return (program_dict, base_policy) for a .cdr source or a shield.json."""
    if target.endswith(".json"):
        cfg = BuildConfig.load(target)
        with open(cfg.entry, "r", encoding="utf-8") as fh:
            source = fh.read()
        program = compile_source(source)
        policy = cfg.policy
    else:
        with open(target, "r", encoding="utf-8") as fh:
            source = fh.read()
        program = compile_source(source)
        policy = _policy_from_source(program)
    policy.validate()
    return _package._program_to_dict(program), policy


def load_scenarios(path: str) -> List[Scenario]:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    raw = data["scenarios"] if isinstance(data, dict) and "scenarios" in data else data
    if not isinstance(raw, list):
        raise AshlockError("scenarios file must be a list, or an object with a 'scenarios' list")
    out: List[Scenario] = []
    for i, item in enumerate(raw):
        out.append(
            Scenario(
                name=str(item.get("name", f"scenario {i + 1}")),
                inputs=dict(item.get("inputs", {})),
                simulate=dict(item.get("simulate", {})),
                expect=dict(item.get("expect", {})),
                policy=item.get("policy"),
            )
        )
    return out


# --------------------------------------------------------------------------
# running one scenario
# --------------------------------------------------------------------------
def _merge_policy(base: Policy, override: Optional[Dict[str, Any]]) -> Policy:
    if not override:
        return base
    merged = base.to_dict()
    merged.update(override)
    policy = Policy.from_dict(merged)
    policy.validate()
    return policy


def _refusal(policy: Policy, simulate: Dict[str, Any]) -> Optional[str]:
    if policy.integrity_bound and str(simulate.get("integrity", "intact")) == "tampered":
        return "guard integrity check failed (simulated tamper): artifact refuses to decrypt"
    if policy.node_lock and str(simulate.get("node", "match")) == "mismatch":
        return "node-lock mismatch (simulated different machine): artifact refuses to decrypt"
    return None


def _sim_triggers(policy: Policy, simulate: Dict[str, Any]) -> List[_SimTrigger]:
    trigs: List[_SimTrigger] = []
    armed = set(policy.triggers)
    for name in _RUNTIME_TRIGGERS:
        if name in armed and bool(simulate.get(name, False)):
            trigs.append(_SimTrigger(name, True))
    return trigs


def run_scenario(program_dict: dict, base_policy: Policy, sc: Scenario) -> Result:
    policy = _merge_policy(base_policy, sc.policy)
    events = {"scorched": False, "consumed": False}

    # Load-time refusal path (integrity / node-lock): the program never runs.
    refusal = _refusal(policy, sc.simulate)
    if refusal:
        return _judge(sc, policy, outcome="refused", stdout="",
                      secrets_wiped=True, events=events, error=refusal)

    vm = VM(program_dict, policy, artifact_path="<sim-artifact>",
            config_path=None, check_every_jump=True)
    vm.globals.update(_coerce(sc.inputs))
    # Replace the armed detectors with deterministic simulated ones so the run
    # never depends on the real host (no false debugger/timing detections).
    vm._triggers = _sim_triggers(policy, sc.simulate)

    buf = io.StringIO()
    outcome = "ok"
    error = ""

    orig_scorch = _package.scorch_file
    orig_consume = _package.consume_artifact

    def _rec_scorch(_path):
        events["scorched"] = True
        return True

    def _rec_consume(_path):
        events["consumed"] = True

    _package.scorch_file = _rec_scorch
    _package.consume_artifact = _rec_consume
    try:
        with redirect_stdout(buf):
            vm.run()
    except TamperBreak as exc:
        outcome = "broke"
        error = str(exc)
    except AshlockError as exc:
        outcome = "error"
        error = str(exc)
    except Exception as exc:  # a crash in user logic is a real result to report
        outcome = "error"
        error = f"{type(exc).__name__}: {exc}"
    finally:
        _package.scorch_file = orig_scorch
        _package.consume_artifact = orig_consume

    secrets_wiped = all(s._buf.wiped for s in vm._secrets) if vm._secrets else True
    return _judge(sc, policy, outcome, buf.getvalue(), secrets_wiped, events, error)


def _judge(sc: Scenario, policy: Policy, outcome: str, stdout: str,
           secrets_wiped: bool, events: Dict[str, bool], error: str) -> Result:
    e = sc.expect
    fails: List[str] = []

    if "outcome" in e and str(e["outcome"]) != outcome:
        fails.append(f"outcome: expected {e['outcome']!r}, got {outcome!r}")

    if "stdout_contains" in e and str(e["stdout_contains"]) not in stdout:
        fails.append(f"stdout does not contain {e['stdout_contains']!r}")

    if "stdout_equals" in e and str(e["stdout_equals"]) != stdout.rstrip("\n"):
        fails.append(f"stdout: expected {e['stdout_equals']!r}, got {stdout.rstrip(chr(10))!r}")

    if "secrets_wiped" in e and bool(e["secrets_wiped"]) != secrets_wiped:
        fails.append(f"secrets_wiped: expected {bool(e['secrets_wiped'])}, got {secrets_wiped}")

    if "scorched" in e and bool(e["scorched"]) != events["scorched"]:
        fails.append(f"scorched: expected {bool(e['scorched'])}, got {events['scorched']}")

    if "consumed" in e and bool(e["consumed"]) != events["consumed"]:
        fails.append(f"consumed: expected {bool(e['consumed'])}, got {events['consumed']}")

    if "error_contains" in e and str(e["error_contains"]) not in error:
        fails.append(f"error does not contain {e['error_contains']!r}")

    if "action" in e:
        act = str(e["action"])
        ok = outcome == "broke" and act in policy.on_break
        if ok and act == "scorch":
            ok = events["scorched"]
        if not ok:
            fails.append(
                f"action {act!r} did not take effect "
                f"(outcome={outcome!r}, on_break={policy.on_break})"
            )

    return Result(
        name=sc.name, passed=not fails, outcome=outcome, stdout=stdout,
        secrets_wiped=secrets_wiped, scorched=events["scorched"],
        consumed=events["consumed"], error=error, failures=fails,
    )


# --------------------------------------------------------------------------
# the suite
# --------------------------------------------------------------------------
def run_suite(scenarios_path: str, target: str, *, stream=None) -> int:
    stream = stream or sys.stdout
    program_dict, base_policy = load_target(target)
    scenarios = load_scenarios(scenarios_path)

    p = base_policy
    print("Ashlock scenario simulation  (dry run: no real files are touched)", file=stream)
    print(f"  target: {target}", file=stream)
    print(f"  policy: triggers={p.triggers} on_break={p.on_break} "
          f"ephemeral={p.ephemeral} one_time={p.one_time} "
          f"integrity_bound={p.integrity_bound} node_lock={p.node_lock}", file=stream)
    print("", file=stream)

    results = [run_scenario(program_dict, base_policy, sc) for sc in scenarios]

    width = max((len(r.name) for r in results), default=0)
    for r in results:
        tag = "PASS" if r.passed else "FAIL"
        detail = f"outcome={r.outcome}"
        if r.scorched:
            detail += " scorched"
        if r.consumed:
            detail += " consumed"
        print(f"  {tag}  {r.name.ljust(width)}  {detail}", file=stream)
        for f in r.failures:
            print(f"          - {f}", file=stream)

    passed = sum(1 for r in results if r.passed)
    failed = len(results) - passed
    print("", file=stream)
    print(f"  {len(results)} scenario(s): {passed} passed, {failed} failed", file=stream)
    return 0 if failed == 0 else 1
