# Getting started with Ashlock

This gets you from zero to a running, encrypted Ashlock program in a few minutes.
For a deeper, build-an-app walkthrough, read [tutorial.md](tutorial.md) next.

> **What Ashlock is, in one line:** a small Python-like language whose compiler
> turns your source into an **encrypted, tamper-reactive** artifact that only
> its runtime can execute. Read [the honest limits](#honest-expectations) before
> you rely on it for anything sensitive.

---

## 1. Prerequisites

- **Python 3.9+** (the toolchain - lexer, parser, compiler, packager - is
  written in Python).
- **`cryptography`** Python package (AES-256-GCM, scrypt).
- *(Optional)* **Rust** (1.74+ works; stable recommended) to build the native
  runtime for speed and on-device use.

```powershell
python --version
pip install cryptography
```

## 2. Get the toolchain on your path

From the project root, either install it:

```powershell
pip install -e .
```

…which gives you a `ashlock` command, **or** run it without installing by
pointing Python at `src`:

```powershell
# Windows PowerShell
$env:PYTHONPATH = "src"
python -m ashlock.cli --help
```

```bash
# macOS / Linux / Git Bash
export PYTHONPATH=src
python -m ashlock.cli --help
```

The examples below use the `ashlock ...` form; if you didn't `pip install`, read
it as `python -m ashlock.cli ...`.

## 3. Your first program

Create `hello.cdr`:

```
name = "world"
print("hello, " + name)

total = 0
for i in range(1, 5):
    total = total + i
print("sum 1..4 =", total)
```

Run it directly (no encryption - fastest while developing):

```powershell
ashlock dev hello.cdr
```

```
hello, world
sum 1..4 = 10
```

## 4. Build an encrypted artifact and run it

`dev` just runs source. To produce the real, encrypted deliverable (`.cby`):

```powershell
ashlock build hello.cdr -o hello.cby   # encrypts; self-contained key
ashlock run hello.cby                  # decrypts in memory and runs
```

Inspect what an artifact declares (never its code):

```powershell
ashlock inspect hello.cby
```

## 5. Rehearse every scenario before launch

Before you ship, dry-run your program against the situations it will face:
different inputs, and simulated attacks like a debugger attaching or a tampered
build. No real files are touched, and destructive actions are recorded, not
executed.

```powershell
ashlock sim examples/scenarios.json examples/shield.json
```

You get a pass/fail table and a nonzero exit code on any failure, so it drops
straight into CI as a release gate. See
[docs/simulation.md](simulation.md) for the full scenario format.

## 6. Test

The toolchain ships a test suite:

```powershell
pip install -e ".[dev]"
pytest -q
```

## 7. (Optional) Build the native runtime

For speed and on-device deployment, build the Rust runtime:

```powershell
cd runtime-rs
cargo build --release                 # lean interpreter + decrypt + policy
cargo build --release --features jit  # + JIT (much faster numeric code)
```

Compile your program to the native IR format and run it with the native binary:

```powershell
ashlock build-ir hello.cdr -o hello.cby
runtime-rs\target\release\ashlock-rt.exe run hello.cby
```

---

## Honest expectations

Ashlock **raises the cost** of theft and tampering and can make an artifact
destroy itself on a trigger. It is **not** unbreakable, and it is **not** a
security boundary for classified/military systems:

- Source cannot "self-destruct when viewed"; an encrypted artifact is gated by a
  *key*, not by a trigger that fires when someone looks at a file.
- While a program runs, its decrypted code and keys are in RAM and a privileged
  attacker on that host can dump them. `scorch` destroys data **at rest**, not a
  live capture.
- For real hardware-grade protection you need a hardware root of trust
  (TPM/enclave/HSM/TEE), secure boot, FIPS-validated crypto, and the relevant
  accreditation - all *outside* this language.

Pitch it honestly: tamper-reactive, defense-in-depth application hardening.

**Next:** [tutorial.md](tutorial.md) - build a real app, write config files,
use the security policy, test, and monitor.
