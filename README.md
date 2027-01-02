# Ashlock

A small, security-oriented programming language built around a policy file. You
write Python-like source (`.cdr`) and a `shield.json` config, and they compile
together into an encrypted, per-build-unique artifact (`.cby`) run by a fast Rust
runtime with a Cranelift JIT. If the artifact is modified it refuses to run, and
on a trigger you arm (debugger, reverse-engineering tool, timing probe, integrity
tamper) or when a task completes, it can wipe its secrets and scorch the stored
artifact to unrecoverable gibberish. Rehearse every scenario in a dry-run sandbox
(`ashlock sim`) before you ship. Python-like syntax, compiled-native speed on hot
numeric paths, open source, runs on Windows, macOS, and Linux. It raises the cost
of theft and tampering substantially; it is defense-in-depth, not a guarantee of
unbreakability.

> **Status: early (v0.1.5).** It works end-to-end (see tests) and installs on all
> three platforms, but it has not had an independent security audit. Treat it as
> tamper-reactive, defense-in-depth hardening, not a certified or hardened
> product.

## Install

The `ashlock` toolchain is a Python package; the fast native runtime is a Rust
binary. Works today (needs Python 3.9+):

```bash
pipx install git+https://github.com/namashworks/Ashlock
# or: pip install git+https://github.com/namashworks/Ashlock
ashlock dev examples/native_demo.cdr
```

Optional native runtime (needs Rust), for speed:

```bash
cargo install --git https://github.com/namashworks/Ashlock ashlock-runtime
# installs the `ashlock-rt` binary
```

One-line installers for Windows, macOS, and Linux (download and run, no Python or
Rust required) are built for every release. Once the custom domain points at
GitHub Pages they will be:

```bash
curl -fsSL https://ashlock.chromoworks.com/install.sh | sh      # macOS / Linux
irm https://ashlock.chromoworks.com/install.ps1 | iex           # Windows
```

Until then, and anytime, grab a build straight from the
[Releases page](https://github.com/namashworks/Ashlock/releases).

## Documentation

New to Ashlock? Start here:

- **[docs/getting-started.md](docs/getting-started.md)** - install, run your
  first program, build an encrypted artifact, test. (~5 minutes.)
- **[docs/tutorial.md](docs/tutorial.md)** - the full learning path: the
  language, building a real app, config files, keys/HSM, the native runtime and
  JIT, testing, monitoring, and developing complex software.

Reference & deeper topics:

- [docs/simulation.md](docs/simulation.md) - rehearse scenarios with `ashlock sim` before launch.
- [docs/ir-spec.md](docs/ir-spec.md) - the native IR.
- [docs/native-backend.md](docs/native-backend.md) - the Rust runtime + Cranelift JIT design.
- [docs/hardening.md](docs/hardening.md) - production hardening, cross-compilation, CI, and honest limits.
- [docs/HANDOVER.md](docs/HANDOVER.md) - project status, architecture map, and maintainer notes.

---

## Read this first - honest security model

Ashlock raises the **cost and visibility** of attacks. It does **not** make code
unbreakable, and no software can. These claims are deliberately conservative
because overclaiming is how security products lose credibility.

**What Ashlock genuinely does**

- **Metamorphic output.** Every build randomizes the VM opcode encoding and the
  encryption key, so two builds of the same source differ on disk and a crack
  for one build does not transfer to another.
- **Integrity-as-key.** The decryption key is derived from a hash of the
  runtime's own guard code. Patch the guard (e.g. to strip anti-debug) and the
  key is wrong - AES-GCM authentication fails and the program **refuses to
  decrypt**. This is stronger than a boolean check an attacker can flip.
- **Tamper triggers → your responses.** Debugger/tracer/instrumentation
  detection wired to actions you choose: `wipe`, `corrupt`, `halt`, `raise`,
  `log`.
- **Secret zeroization.** `secret` values live in wipeable buffers and are
  destroyed on a break or when the task completes.
- **Lifecycle control.** `ephemeral` wipes keys/secrets when the task finishes;
  `one_time` overwrites the artifact after a single run ("die after the task").
- **Node-lock.** Optionally bind an artifact's key to one machine.

**What Ashlock does _not_ do - do not market these**

- It cannot make source "self-destruct when someone looks at it." A file on an
  attacker's disk can always be read offline, where no trigger runs.
- While running, decrypted code and revealed secrets exist in RAM and **can be
  dumped** by a determined attacker. (Every product in this space has this
  limit; some vendors admit it in writing.) Integrity binding defeats
  *modification*, not *observation*. For observation resistance you need a
  key held off the device (remote/HSM/KMS) - the format supports this via
  `external_key` (no seed embedded).
- It is **not a hardware root of trust.** For classified, flight-critical, or
  weapons/intelligence systems, the security boundary must be hardware
  (TPM/secure enclave/HSM), secure boot, signed firmware, and FIPS 140-3
  validated crypto, under the relevant accreditation (and such work is usually
  export-controlled, e.g. ITAR/EAR). Ashlock is **application-layer
  defense-in-depth**, not a substitute for any of that.

**Prior art.** This is an engineering repackaging of known techniques, not new
security science. Comparable tools exist (PyArmor, VMProtect/Themida, Denuvo,
the "Mutant" language, Nyx, ByteHide). Ashlock's only honest differentiator is
the integrated, **config-driven trigger→action model** and its small footprint.

---

## Install

```bash
pip install -e .          # from this repo (editable)
# runtime dependency: cryptography>=41
```

This installs the `ashlock` CLI.

## Quick start

```bash
# run straight from source (no encryption) while developing
ashlock dev examples/demo.cdr

# compile to an encrypted, metamorphic artifact using a config file
ashlock build examples/shield.json         # -> examples/demo.cby

# run the protected artifact
ashlock run examples/demo.cby

# see an artifact's policy/metadata (never its code)
ashlock inspect examples/demo.cby

# rehearse real-life scenarios (inputs + simulated attacks) before you ship
ashlock sim examples/scenarios.json examples/shield.json
```

Build without a config file:

```bash
ashlock build examples/demo.cdr -o demo.cby \
    --triggers debugger,retool,integrity \
    --on-break corrupt,halt --one-time
```

---

## The `shield.json` config

The config is how the developer tells the compiler **what the triggers are,
when to break, and how to break** - exactly the control surface you want.

```json
{
  "entry": "examples/demo.cdr",
  "output": "examples/demo.cby",
  "triggers": ["debugger", "retool", "integrity"],
  "on_break": ["corrupt", "halt"],
  "ephemeral": true,
  "one_time": false,
  "integrity_bound": true,
  "node_lock": false
}
```

| Field             | Meaning                                                                 |
|-------------------|-------------------------------------------------------------------------|
| `triggers`        | `debugger`, `retool` (instrumentation e.g. Frida), `timing`, `integrity`|
| `on_break`        | `scorch`, `corrupt`, `halt`, `wipe`, `raise`, `log` (run in order)       |
| `bind_config`     | cryptographically tie this config file to the artifact (two-file model) |
| `ephemeral`       | wipe keys/secrets when the task finishes                                |
| `one_time`        | overwrite the artifact after one successful run                         |
| `integrity_bound` | derive the key from the guard-code hash (tamper ⇒ no decrypt)           |
| `node_lock`       | bind the key to this machine                                            |

---

## External keys (remote / HSM / KMS)

By default a `.cby` embeds a build seed: self-contained and convenient, but the
key material travels with the file. **External key mode** keeps the key *off*
the artifact - the file stores only a *locator*, and the key is fetched at build
and run time from a provider you control. This is the biggest real security
upgrade: the artifact alone cannot be decrypted, and your KMS/HSM can **rotate,
revoke, rate-limit, and audit** every access.

Generate a key and store it in your secret manager:

```bash
ashlock keygen                 # prints a base64 256-bit key (also --hex / --raw -o key.bin)
```

Add a `key` block to `shield.json` (or use `--key-*` flags on `build`):

```json
{
  "entry": "app.cdr",
  "key": { "provider": "env", "locator": "APP_KEY" }
}
```

| Provider  | `locator`                        | How the key is obtained                               |
|-----------|----------------------------------|-------------------------------------------------------|
| `env`     | env-var name                     | read from the environment (hex / base64 / raw-32)     |
| `file`    | path                             | read from a file outside the artifact                 |
| `command` | shell command                    | **HSM/KMS hook** - stdout is the key                  |
| `remote`  | https URL (+ `auth_env` token)   | HTTPS GET to a key server                             |

The `command` provider is the vendor-neutral HSM/KMS path via **envelope
encryption** - the HSM/KMS unwraps a small data key and prints it, e.g.:

```json
{ "provider": "command",
  "locator": "aws kms decrypt --ciphertext-blob fileb://dk.enc --query Plaintext --output text | base64 -d" }
```

The same key must be reachable at build time (to encrypt) and run time (to
decrypt). If the provider can't supply the key - env missing, server denies,
HSM offline - the program **refuses to run** (`TamperBreak`).

**Honest limit (unchanged):** whichever provider you use, the unwrapped key and
the decrypted code still enter the device's RAM while the program runs, so a
privileged attacker *on that host* can still dump them. External keys defeat
copy-and-run-elsewhere and give you revocation/rotation/audit; they do **not**
make a compromised host safe. Keeping the key truly unreachable requires the
decryption to happen *inside* tamper-resistant hardware.

---

## Two bound files + scorch (die to gibberish)

The intended deployment is **two files** that the compiler ties together:

* the compiled program - `app.cby`
* its policy - `app.shield.json`

With `"bind_config": true` (or `ashlock build --bind-config`), the config file's
hash is folded into the artifact's authentication. The result: **editing either
file breaks the other** - a swapped or modified config means the artifact can no
longer be decrypted, and it refuses to run. Run such an artifact with its
config:

```bash
ashlock build app.shield.json          # -> app.cby (config-bound)
ashlock run app.cby --config app.shield.json
```

The **`scorch`** break action is the "die to gibberish" response. When a trigger
fires, scorch:

1. wipes secrets and clears the decrypted program from memory, then
2. **overwrites the artifact and the config file on disk with random bytes**
   (same length, flushed to disk) - not deleted, *replaced with meaningless
   gibberish*.

So after a tamper event an attacker opening the files finds only unrecoverable
noise. Combine with `one_time` (consume after one successful run) and
`ephemeral` (wipe keys/secrets at task end) for one-time apps, web tasks, or a
drone/robot mission that must leave nothing behind.

**Two honest limits, stated plainly:**

- The **compiler is not on the device** - it builds `app.cby` on your machine
  and is never shipped, so it cannot "wipe itself" in the field. What runs on
  the device is the runtime; scorch is the runtime destroying the artifact,
  config, keys, and in-memory state.
- Scorch destroys what is **at rest**. Anything an attacker already copied
  *while the task was running* (e.g. a live RAM capture) cannot be un-captured.
  Preventing that requires the sensitive work to run in tamper-resistant
  hardware (TEE/HSM) or server-side.

---

## Language reference (v0)

```
# comments start with '#'
x = 10                      # numbers, strings, true/false/null
secret token = "SK-..."     # sensitive value in a wipeable buffer

xs = [1, 2, 3]              # lists
xs[0] = 9                   # index assignment (negative indices allowed)
m = {"a": 1, "b": 2}        # maps
m["c"] = 3

def name(a, b):             # functions (positional args, recursion ok)
    return a + b

if cond:                    # if / elif / else, indentation-based blocks
    ...
elif other:
    ...
else:
    ...

while cond:                 # while loops
    ...

for item in xs:            # for-in over lists, maps (keys), strings, range()
    if item == 2:
        continue
    if item == 99:
        break
    print(item)

print("x =", x, xs, m)      # print: any number of args, space-joined

protect:                    # inline policy (shield.json overrides at build)
    on debugger: corrupt, halt
    on retool: wipe, halt
```

**Operators:** `+ - * / % ** //`, comparisons `== != < <= > >=`, membership
`in` / `not in`, boolean `and or not`. `+` concatenates strings.

**Built-ins:** `print`, `len`, `str`, `int`, `abs`, `min`, `max`, `range`
(`range(n)`, `range(a, b)`, `range(a, b, step)`).

**Secrets:** `secret` values can be compared and used, live in a wiped buffer,
and are never printed in plaintext by the runtime's `repr`.

**Types (optional, gradual):** annotate params, returns, and variables; anything
unannotated is `any` and never errors, so untyped code still works.

```
def add(a: num, b: num) -> num:
    return a + b

count: num = 0
names: [str] = ["a", "b"]
```

Type names: `num` (also `int`/`float`), `bool`, `str`, `null`, `any`, `[T]`
(list), `{K: V}` (map). Check without building: `ashlock check prog.cdr`
(also runs automatically on `build` / `build-ir`; skip with `--no-typecheck`).
Types are checked statically; they do not yet change runtime behaviour - unboxing
and the speed payoff arrive with the Cranelift JIT.

---

## How protection works (pipeline)

```
 .cdr ──lex──► tokens ──parse──► AST ──compile──► stack-VM code
                                                      │
                               metamorphic opcode permutation (random/build)
                                                      │
                               AES-256-GCM, key = KDF(seed ‖ guard-hash ‖ node)
                                                      ▼
                                                   .cby  (encrypted, unique)
 .cby ──load──► verify+decrypt ──un-permute──► VM executes, enforcing policy
         │
         └─ wrong guard-hash / machine / bytes ⇒ TamperBreak (refuses to run)
```

## Tests

```bash
pip install -e ".[dev]"
pytest -q           # full suite: language, metamorphic build, tamper, lifecycle, cross-runtime parity
```

## Roadmap (honest)

- Diversify the **interpreter** per build (true per-build VM), not just the
  encoding.
- Decrypt-inside-HSM (PKCS#11) so the data key never enters process RAM.
- More builtins and string methods; user-defined types; closures.
- Optional AOT to a native stub to shrink the trusted computing base.

## License

Apache-2.0.
