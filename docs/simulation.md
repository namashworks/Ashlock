# Rehearse before launch: `ashlock sim`

`ashlock sim` runs your program against a list of **scenarios** before you ship
it. Each scenario is a real-life situation you want to prove out first: a set of
input variables, a set of conditions to simulate (a debugger attached, a
tampered build, a different machine), and the outcome you expect.

It drives the **real** VM and the **real** policy machinery (triggers, on_break
responses, and the ephemeral / one_time lifecycle), so what you see is what the
shield would actually do. Two things make it safe and repeatable:

- **Dry run.** Destructive actions (scorching the artifact, consuming a
  one_time artifact) are *recorded* by a recorder injected into the VM, never
  executed, and the real package is never patched. No real file is ever
  overwritten by a simulation.
- **Simulated conditions.** Instead of needing a debugger actually attached or a
  real clock delay, you declare which armed trigger fires. The response logic
  that runs is the real one.

## Quick start

```bash
ashlock sim examples/scenarios.json examples/shield.json
```

Output:

```
Ashlock scenario simulation  (dry run: no real files are touched)
  target: examples/shield.json
  policy: triggers=['debugger', 'retool', 'integrity'] on_break=['corrupt', 'halt'] ephemeral=True one_time=False integrity_bound=True node_lock=False
  native IR backend: NOT COMPATIBLE

  WARNING: this program does not lower to the native IR runtime, so
           `ashlock build-ir` / `ashlock-rt` would fail: CompileError: 'secret' is not supported by the IR backend yet
           The scenarios below ran on the stack backend (the `build`
           path); they say nothing about the native binary.

  PASS  normal operation                                 outcome=ok
  PASS  debugger attached                                outcome=broke
  PASS  reverse-engineering tool present                 outcome=broke
  PASS  tampered build (guard patched)                   outcome=refused
  PASS  timing attack NOT armed (gap check)              outcome=ok
  PASS  one-time artifact is consumed after a clean run  outcome=ok consumed

  6 scenario(s): 6 passed, 0 failed
```

The command exits `0` when every scenario passes and `1` when any fails, so it
drops straight into CI as a release gate.

The example deliberately uses a `secret`, which the native IR backend does not
lower yet, so the simulator says so up front: these scenarios prove out the
**stack backend** (what `ashlock build` produces), and the report refuses to let
a green run imply the native binary would build. See
[Native IR backend](#native-ir-backend) below.

## The target

The second argument is what you are rehearsing:

- a `.cdr` **source file**: the policy comes from an in-source `protect:` block
  if present, otherwise the same defaults `ashlock build` would apply.
- a `shield.json` **config**: the policy and the entry source come from the
  config, so you rehearse exactly what you will build and ship.

## The scenario file

A JSON file: either a list of scenarios, or an object with a `scenarios` list.

```json
{
  "scenarios": [
    {
      "name": "normal operation",
      "inputs": { "level": 5, "user": "alice" },
      "simulate": {},
      "expect": { "outcome": "ok", "stdout_contains": "auth: ok", "secrets_wiped": true }
    },
    {
      "name": "debugger attached",
      "simulate": { "debugger": true },
      "expect": { "outcome": "broke", "action": "corrupt" }
    },
    {
      "name": "one-time run is consumed",
      "policy": { "one_time": true },
      "expect": { "outcome": "ok", "consumed": true }
    }
  ]
}
```

### `inputs`

A map of variable names to values, seeded as top-level variables before the
program runs. Your program reads them like any global. Numbers become the
language's number type automatically.

### `simulate`

The conditions for this scenario. Any you omit default to "nothing wrong".

| Key | Values | Meaning |
|---|---|---|
| `debugger` | `true` / `false` | A debugger is attached. |
| `retool` | `true` / `false` | A reverse-engineering tool is present. |
| `timing` | `true` / `false` | A timing / trace probe is active. |
| `integrity` | `"intact"` / `"tampered"` | The guard code has been patched. |
| `node` | `"match"` / `"mismatch"` | Running on the bound machine, or a different one. |

Two rules keep the simulation honest:

- **A trigger only fires if the policy arms it.** If you simulate `timing: true`
  but the policy does not list `timing`, the run comes back `ok`. That is a
  useful finding: it shows your config does not defend against that threat.
- **Integrity and node-lock are load-time checks.** A simulated `tampered`
  build or `mismatch` machine produces `refused` (the program never runs),
  exactly as the real artifact refuses to decrypt.

### `policy` (optional)

Per-scenario overrides merged onto the target's policy, so you can ask
"what if I configured it this way" without editing `shield.json`. Any field of
the policy is accepted (`triggers`, `on_break`, `ephemeral`, `one_time`,
`integrity_bound`, `node_lock`).

### `expect`

Only the keys you list are checked, so you assert just what you care about.

| Key | Meaning |
|---|---|
| `outcome` | `"ok"`, `"broke"`, `"refused"`, or `"error"` (see below). |
| `action` | A break response you expect to have taken effect (e.g. `"corrupt"`, `"scorch"`). |
| `stdout_contains` | A substring the printed output must contain. |
| `stdout_equals` | The exact printed output (trailing newline ignored). |
| `secrets_wiped` | Whether all secrets ended wiped. |
| `scorched` | Whether a scorch of the artifact was requested. |
| `consumed` | Whether a one_time consume was requested. |
| `error_contains` | A substring the error / refusal message must contain. |

`expect` must not be empty, and every `expect` and `simulate` key must be one of
those above. A scenario that asserts nothing would "pass" no matter what the
program did, and a mis-spelled `simulate` key (say `debuger`) would silently
never fire, so the simulator rejects both rather than report a hollow green.

## Outcomes

- **`ok`**: the program ran to completion normally. With `ephemeral` on,
  secrets are wiped at the end; with `one_time` on, the artifact is recorded as
  consumed.
- **`broke`**: an armed trigger fired and the `on_break` response aborted the
  run. All configured `on_break` actions execute (for example `corrupt` then
  `halt`).
- **`refused`**: a load-time check (integrity or node-lock) failed, so the
  program never ran, matching a real artifact refusing to decrypt.
- **`error`**: the program hit a runtime error in its own logic (for example a
  division by zero). A real result worth surfacing.

## Native IR backend

Ashlock ships two execution backends. `ashlock build` produces a **stack**
artifact that the Python VM runs; `ashlock build-ir` produces an **IR** artifact
that the native `ashlock-rt` binary runs. The simulator drives the stack VM,
because that is where the trigger / on_break / lifecycle machinery lives, and
the two backends are parity-tested against each other.

But the IR backend does not lower every language feature yet (maps, `secret`,
and `in` are stack-only today). So a program could simulate cleanly and still
fail `ashlock build-ir`. To stop a green simulation from implying more than it
proves, sim lowers your program to IR as part of loading it and reports the
result:

- `native IR backend: compatible` - the same program also builds for
  `ashlock-rt`, so the simulation reflects both backends.
- `native IR backend: NOT COMPATIBLE` - followed by the exact reason. The
  scenarios still run (on the stack backend), but the report makes clear they
  say nothing about the native binary.

## In CI

```yaml
- run: ashlock sim scenarios.json shield.json
```

A failing scenario fails the step. Treat the scenario file as the contract your
shield must satisfy, and grow it every time you add a trigger or change a
response.

## Honest limits

The simulator is a **behavior rehearsal**, not a security proof.

- It proves your *reaction* logic: when a trigger fires, this is the response,
  and this is what does or does not leak. It cannot predict *whether* an
  environment-sensitive detector (timing, anti-debug) will fire on some specific
  real machine, only what happens when it does.
- It does not validate cryptographic strength, and it does not defend against a
  live memory dump while the program runs. Those limits are the same ones in
  [the security model](hardening.md).

What it does give you is deterministic, repeatable proof that your logic and
your shield behave the way you intended, and a gate that catches the day a
config change quietly breaks either one.
