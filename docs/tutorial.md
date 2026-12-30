# Ashlock tutorial - from first app to complex software

A hands-on path for someone who has never used Ashlock. By the end you can write
programs, protect them with a config file, build and run them, test them, make
them run fast natively, and monitor/debug them.

New here? Do [getting-started.md](getting-started.md) first (install + run).

Contents:
1. [The mental model](#1-the-mental-model)
2. [The language by example](#2-the-language-by-example)
3. [Build your first real app](#3-build-your-first-real-app)
4. [Protecting it: the config file](#4-protecting-it-the-config-file)
5. [Keys: self-contained vs external / HSM](#5-keys-self-contained-vs-external--hsm)
6. [Build, run, and the commands](#6-build-run-and-the-commands)
7. [Going native and fast](#7-going-native-and-fast)
8. [Testing your app](#8-testing-your-app)
9. [Monitoring and debugging](#9-monitoring-and-debugging)
10. [Developing complex software](#10-developing-complex-software)
11. [Shipping: one-time apps, scorch, ARM, CI](#11-shipping)
12. [Command cheat sheet](#12-command-cheat-sheet)

---

## 1. The mental model

Ashlock has **two files you author**:

- a **program** - `app.cdr` (Python-like source), and
- a **config** - `shield.json` (the protection policy: triggers, what to do when
  tampered, lifecycle).

The **compiler** turns the program into an **encrypted artifact** - `app.cby`.
A **runtime** decrypts it in memory and runs it, enforcing the config's policy.
Tampering (a debugger, a modified guard, a swapped config) makes it refuse to
decrypt or triggers a response - up to `scorch`, which overwrites the artifact
and config with gibberish.

```
app.cdr  +  shield.json
        │
     compiler (build)        <- runs on your machine
        │
     app.cby  (encrypted, tamper-reactive)
        │
     runtime (run)           <- decrypts in RAM, enforces policy
```

There are two runtimes with the same behaviour: the **Python runtime** (full
language, used by `ashlock run`) and the **native Rust runtime** (`ashlock-rt`,
faster, for deployment - numeric subset; see §7).

---

## 2. The language by example

Ashlock reads like Python. Indentation defines blocks; `#` starts a comment.

### Values and variables
```
x = 10                 # all numbers are 64-bit floats
name = "Ada"           # strings
ok = true              # booleans: true / false
nothing = null         # the null value
xs = [1, 2, 3]         # lists
caps = {"a": 1, "b": 2}  # maps
```

### Operators
```
a + b   a - b   a * b   a / b   a % b   a ** b   a // b
a == b  a != b  a < b   a <= b  a > b   a >= b
a and b   a or b   not a
"x" in "xyz"     2 in [1, 2]     "a" in caps
"hello " + name              # + concatenates strings and lists
```

### Control flow
```
if score >= 90:
    grade = "A"
elif score >= 60:
    grade = "pass"
else:
    grade = "fail"

while i < n:
    i = i + 1

for item in xs:          # over lists, map keys, strings, or range(...)
    if item == 2:
        continue
    if item == 99:
        break
    print(item)
```

### Functions
```
def add(a, b):
    return a + b

def fib(n):              # recursion is fine
    if n < 2:
        return n
    return fib(n - 1) + fib(n - 2)
```

### Built-ins
`print` (any number of args), `len`, `str`, `int`, `abs`, `min`, `max`,
`range` (`range(n)`, `range(a, b)`, `range(a, b, step)`).

### Secrets
`secret` wraps a sensitive value in a wiped buffer that the runtime destroys on
a tamper event or when the task ends:
```
secret token = "SK-LIVE-abc123"
if token == "SK-LIVE-abc123":   # compare: fine, revealed only transiently
    print("authorized")
# Do NOT print a secret: `print("t=" + token)` reveals it. Compare, don't show.
```

### Optional types
Annotations are optional (`any` by default) and are checked statically - they
catch mistakes and mark numeric arrays for the fast native path (§7):
```
def dot(a: [num], b: [num]) -> num:
    ...
count: num = 0
```
Type-check without building: `ashlock check app.cdr`.

---

## 3. Build your first real app

Let's build a small **telemetry gatekeeper**: it holds a secret device token,
validates sensor readings against thresholds, and reports decisions.

`gatekeeper.cdr`:
```
secret device_token = "DEV-7f3a-9c21"

def classify(reading):
    if reading > 90:
        return "CRITICAL"
    elif reading > 70:
        return "WARN"
    return "OK"

def process(readings):
    alerts = 0
    for r in readings:
        label = classify(r)
        print("reading", r, "->", label)
        if label == "CRITICAL":
            alerts = alerts + 1
    return alerts

# Authenticate the device (compare the secret; never print it).
if device_token == "DEV-7f3a-9c21":
    print("device authenticated")
    readings = [42, 75, 93, 88, 20]
    count = process(readings)
    print("critical alerts:", count)
else:
    print("auth failed")
```

Run it while developing:
```powershell
ashlock dev gatekeeper.cdr
```
```
device authenticated
reading 42 -> OK
reading 75 -> WARN
reading 93 -> CRITICAL
reading 88 -> WARN
reading 20 -> OK
critical alerts: 1
```

---

## 4. Protecting it: the config file

`dev` just runs source. To ship a protected build you add a `shield.json` that
tells the compiler the protection policy.

`shield.json`:
```json
{
  "entry": "gatekeeper.cdr",
  "output": "gatekeeper.cby",
  "triggers": ["debugger", "integrity"],
  "on_break": ["wipe", "halt"],
  "ephemeral": true,
  "one_time": false,
  "integrity_bound": true,
  "node_lock": false,
  "bind_config": false
}
```

Every field:

| Field | What it does |
|-------|--------------|
| `entry` | the `.cdr` source to compile |
| `output` | the `.cby` to produce |
| `triggers` | what to watch for: `debugger`, `retool` (instrumentation like Frida), `timing`, `integrity` |
| `on_break` | what to do when a trigger fires, in order: `log`, `wipe` (zeroize secrets), `corrupt` (wipe + clear state), `halt`, `raise`, `scorch` (overwrite artifact **and** config on disk with gibberish) |
| `ephemeral` | wipe secrets/keys when the task finishes |
| `one_time` | consume the artifact after one successful run (it can't run again) |
| `integrity_bound` | derive the decryption key from a hash of the runtime guard; patching the guard ⇒ it won't decrypt |
| `node_lock` | bind the key to this one machine |
| `bind_config` | tie this config file to the artifact so editing *either* breaks it (two-file model - see §5) |
| `key` | where the key comes from (see §5); omit for a self-contained key |

Build from the config:
```powershell
ashlock build shield.json       # -> gatekeeper.cby
ashlock run gatekeeper.cby
```

You can also declare the policy inline in the source with a `protect:` block,
but `shield.json` is the recommended, reviewable way and it overrides the block.

---

## 5. Keys: self-contained vs external / HSM

**Self-contained (default).** `ashlock build app.cdr` embeds the key material in
the artifact (obfuscated, integrity-bound). Convenient; the key travels with the
file, so it's crackable by a determined attacker who has the file.

**External keys (stronger).** Store the key outside the artifact; the file then
holds only a *locator*. The artifact alone cannot be decrypted, and your key
server / HSM can rotate, revoke, rate-limit, and audit access.

Generate a key and keep it in your secret manager:
```powershell
ashlock keygen                  # prints a base64 256-bit key
```

Add a `key` block to `shield.json`:
```json
{ "entry": "app.cdr", "key": { "provider": "env", "locator": "APP_KEY" } }
```

| Provider | `locator` | Key comes from |
|----------|-----------|----------------|
| `env` | env-var name | an environment variable |
| `file` | path | a file outside the artifact |
| `command` | a shell command | **the HSM/KMS hook** - stdout is the key (e.g. `aws kms decrypt …`) |
| `remote` | https URL (+ `auth_env` token) | a key server over HTTPS |

The same key must be reachable at build time (to encrypt) and run time (to
decrypt). If it isn't, the program refuses to run.

**Two bound files.** Set `"bind_config": true` to fold the config's hash into
the artifact. Now editing *either* `app.cby` or `shield.json` makes it refuse to
decrypt. Run such an artifact with its config:
```powershell
ashlock build app.shield.json
ashlock run app.cby --config app.shield.json
```

---

## 6. Build, run, and the commands

| Command | Purpose |
|---------|---------|
| `ashlock dev app.cdr` | compile + run source directly (no encryption) - fastest loop |
| `ashlock check app.cdr` | static type-check only |
| `ashlock build app.cdr -o app.cby` *or* `ashlock build shield.json` | produce the encrypted artifact (Python runtime) |
| `ashlock run app.cby [--config f]` | decrypt and run an artifact |
| `ashlock inspect app.cby` | show policy/metadata (never the code) |
| `ashlock keygen` | mint a 256-bit key |
| `ashlock build-ir app.cdr -o app.cby` | produce an artifact for the **native** runtime (§7) |
| `ashlock emit-ir app.cdr -o app.cir` | emit the plaintext native IR (debugging) |
| `ashlock run-ir app.cdr` | run through the reference IR interpreter |

Exit codes: `0` success; `2` usage/compile/type error; `3` refused or terminated
(bad key, tamper, wrong/missing config).

---

## 7. Going native and fast

The native Rust runtime (`ashlock-rt`) runs an **IR** form of your program. Use
it for speed and on-device deployment.

```powershell
cd runtime-rs
cargo build --release                 # lean runtime (interpreter + decrypt + policy)
cargo build --release --features jit  # + Cranelift JIT (compiles numeric code to machine code)
```

```powershell
ashlock build-ir app.cdr -o app.cby
runtime-rs\target\release\ashlock-rt.exe run app.cby
```

**Important - the native path supports a subset of the language.** It covers
numbers, strings, lists, `for`/`while`, `break`/`continue`, functions,
recursion, and the built-ins. It does **not** yet support `secret` values, maps,
or the `in` operator - use the Python runtime (`ashlock run`) for those. Keep the
hot, numeric parts of your program native, and the rest on the Python runtime.

**What the JIT accelerates.** With `--features jit`, functions that are purely
numeric - and functions with **numeric array parameters** (`a: [num]`) using
`len(a)` / `a[i]` / `a[i] = x` - compile to native machine code. Measured
speedups over the interpreter: ~86× on tight loops, ~37× on recursion, ~38× on
array kernels. Anything the JIT doesn't support falls back to the interpreter
automatically, so results never change.

Fast-path example - a numeric kernel the JIT compiles:
```
def moving_sum(a: [num], w: num) -> num:
    best = 0.0
    i = 0.0
    n = len(a)
    while i + w <= n:
        s = 0.0
        j = 0.0
        while j < w:
            s = s + a[int(i + j)]
            j = j + 1.0
        if s > best:
            best = s
        i = i + 1.0
    return best
```

---

## 8. Testing your app

- **Iterate with `dev`** - the fastest loop while writing logic.
- **Check types**: `ashlock check app.cdr` before building.
- **Verify the protected build runs**: `ashlock build … && ashlock run …`.
- **Cross-check native vs reference** (if you use the native runtime): the
  native output should match `ashlock run-ir app.cdr` exactly. A quick gate:
  ```bash
  ashlock build-ir app.cdr -o app.cby
  ashlock-rt run app.cby > native.out
  ashlock run-ir app.cdr > ref.out
  diff native.out ref.out      # expect no differences
  ```
- **The toolchain's own tests** live in `tests/`; run `pytest -q`. Model your
  app's acceptance checks the same way: run the program on known inputs and
  assert on the printed output.

---

## 9. Monitoring and debugging

- **`ashlock inspect app.cby`** - prints the policy, key provider, config-bound
  flag, and whether it's been consumed. Never prints your code.
- **Exit codes** tell you what happened: `3` means it refused to run or was
  terminated (wrong/missing key, tampered config, or a trigger fired). The
  runtime prints a one-line reason to stderr (`REFUSING TO RUN: …` /
  `TERMINATED: …`).
- **Native JIT visibility**: build with `--features jit` and set
  `ASHLOCK_JIT_DEBUG=1` to see which functions were JIT-compiled, skipped, or
  failed (falling back to the interpreter):
  ```bash
  ASHLOCK_JIT_DEBUG=1 ashlock-rt run app.cby
  # [jit] compiled dot
  # [jit] skip process (ineligible)
  ```
- **Triggers in testing**: to exercise your `on_break` response without a real
  debugger, build the runtime with `--features test-hooks` and set
  `ASHLOCK_TEST_FORCE_BREAK=1`. This hook is **compiled out of release builds** -
  production binaries ignore it.

---

## 10. Developing complex software

- **Structure**: put reusable logic in functions. There is no module system yet,
  so keep a program in one `.cdr`; share code by copying helpers or generating
  `.cdr` from your own tooling.
- **Keep secrets out of output**: a secret used in `+` (concatenation) is
  revealed. Compare secrets; never print or build strings from them.
- **Design for the fast path**: if a part is performance-critical, write it as a
  numeric function (optionally with `[num]` array params) so the JIT can compile
  it. Avoid strings/maps/`secret` in those hot functions; do that work in the
  surrounding Python-runtime code.
- **Decide your protection policy deliberately** (per app): which triggers,
  which `on_break` actions, whether it's `one_time`, whether the key is external.
  Review `shield.json` like you review code.
- **Validate inputs**: the language has no exceptions you can catch yet; a
  runtime fault (e.g. index out of range, division by zero) aborts the program.
  Guard array indexing and divisors in your own code.

---

## 11. Shipping

- **One-time apps / missions**: set `"one_time": true` so the artifact is
  consumed after a single successful run, and `"ephemeral": true` so secrets and
  keys are wiped at the end. Great for a task that must leave nothing behind.
- **Die-to-gibberish on tamper**: put `"scorch"` in `on_break`. On a trigger the
  runtime overwrites the artifact (and its `--config`) with random bytes.
- **ARM / drones / SBCs**: build the native runtime for your target. On a Linux
  build host: `apt-get install gcc-aarch64-linux-gnu`, then
  `cargo build --release --target aarch64-unknown-linux-gnu` (see
  [hardening.md](hardening.md) for the `cross`/QEMU route). Ship the lean build
  (without `--features jit`) for the smallest footprint.
- **CI**: `.github/workflows/ci.yml` builds and tests everything, cross-builds an
  aarch64 binary, and runs it under QEMU on every push.

Honest reminder: these are cost-raisers and tamper responses. For
classified/military use you need a hardware root of trust and accreditation
*outside* this language - see [hardening.md](hardening.md) and the limits in
[getting-started.md](getting-started.md#honest-expectations).

---

## 12. Command cheat sheet

```bash
# develop
ashlock dev app.cdr                      # run source, no crypto
ashlock check app.cdr                    # type-check

# protect (Python runtime, full language)
ashlock build shield.json                # or: ashlock build app.cdr -o app.cby
ashlock run app.cby [--config shield.json]
ashlock inspect app.cby
ashlock keygen                           # mint a key for external-key mode

# native (fast; numeric subset)
cd runtime-rs && cargo build --release --features jit
ashlock build-ir app.cdr -o app.cby
runtime-rs/target/release/ashlock-rt run app.cby
ASHLOCK_JIT_DEBUG=1 runtime-rs/target/release/ashlock-rt run app.cby   # see JIT

# test
pytest -q                               # toolchain tests
```
