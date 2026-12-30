# Ashlock - Handover & maintenance guide

For human developers and for AI models picking this up in a new session. Read
this first, then [`README.md`](../README.md) and
[`docs/native-backend.md`](native-backend.md). This file is the single source of
truth for **intent vs. reality** and how to keep going safely.

Last updated: 2026-12-27.

---

## 0. One-paragraph orientation

**Ashlock** is a small, security-oriented programming language. You write
Python-like source (`.cdr`), a **metamorphic compiler** turns it into an
encrypted, per-build-unique artifact (`.cby`), and a **tamper-reactive runtime**
(the VM) executes it under a developer-defined policy. On a trigger (debugger,
instrumentation, integrity failure) the runtime runs configured responses -
up to **`scorch`**, which overwrites the artifact and config on disk with random
gibberish and wipes secrets/keys in memory. The toolchain is currently written
in Python; the product is the language, **not** a Python package (no PyPI).

---

## 1. What the user wanted (intent)

The vision, as stated across the project's conception:

- A security-first language + "new-generation" compiler for **sensitive data,
  drones/robots, one-time apps, webapps** - code that **dies after a task** or
  when tampered with, leaving an attacker "just a piece of hardware."
- **Two files**: a config (triggers, when/what to break, policies) and a source
  file, tied together by the compiler.
- On trigger: make the code (and config) **unrecoverable gibberish** - not
  reversible, not recoverable.
- Developer controls triggers, what breaks, what doesn't, via config.
- Lifecycle: **die after task completes successfully** (one-time).
- Desired qualities: **fast like Rust, easy like Python, low memory,
  lightweight, CPU or GPU.**

### Parts that are physically impossible (do NOT implement or market as real)

Future maintainers/AI: these were discussed and explicitly ruled out. Re-opening
them without this context wastes effort and misleads stakeholders.

1. **Source that "self-destructs when someone looks at it."** A file on an
   attacker's disk is read offline where no trigger runs. We ship *encrypted*
   artifacts instead; the key, not a trigger, is the gate.
2. **A compiler that wipes itself on the device.** The compiler is build-time
   and never shipped to the device. The *runtime* does the wiping.
3. **"Attacker gets nothing" on a normal CPU.** While a task runs, decrypted
   code + keys are in RAM and can be dumped by a privileged attacker. Only
   hardware (TEE/HSM) or server-side execution closes this. Everything here
   **raises cost**; nothing makes it unbreakable.
4. **"Fast like Rust + GPU" as a flag.** Rust-speed needs a native backend +
   types (planned, see native-backend.md). GPU does not run general control
   logic (out of scope).

This category is **not novel security science** - comparable tools exist
(PyArmor, VMProtect/Themida, Denuvo, the "Mutant" language, Nyx). The honest
differentiator is the **integrated, config-driven trigger→action model** and
ergonomics, not "unhackable code." Market it that way.

---

## 2. What is built (reality)

- **Language** (`.cdr`): variables; `secret` values; functions (`def`, recursion);
  `if/elif/else`; `while`; `for … in`; `break`/`continue`; lists `[...]`; maps
  `{...}`; subscript + index assignment; operators `+ - * / % ** //`,
  comparisons, `and/or/not`, `in`/`not in`; builtins `print, len, str, int, abs,
  min, max, range`.
- **Pipeline**: lexer → parser → AST → compiler → stack-VM code → encrypted
  `.cby` → VM.
- **Metamorphic packaging**: per-build random opcode permutation + fresh key, so
  two builds of identical source differ on disk but decrypt to the same program.
- **Integrity-as-key**: the AES-256-GCM key is derived from a hash of the runtime
  guard files (`vm.py` + `detectors/debugger.py`). Patch the guard ⇒ wrong key ⇒
  decryption fails ⇒ refuse to run (not a flippable boolean).
- **Config-driven policy** (`shield.json`): `triggers`, `on_break`, `ephemeral`,
  `one_time`, `integrity_bound`, `node_lock`, `bind_config`.
- **Two bound files**: `bind_config` folds the config hash into the artifact's
  AEAD; editing either file ⇒ refuse to decrypt. Run with `--config`.
- **Break actions**: `log`, `wipe`, `corrupt`, `halt`, `raise`, **`scorch`**
  (overwrite artifact + config on disk with random gibberish, wipe memory).
- **Lifecycle**: `ephemeral` (wipe secrets/keys at task end), `one_time`
  (consume artifact after one successful run).
- **External keys** (biggest real security lever): `env`, `file`, `command`
  (HSM/KMS envelope-unwrap), `remote` (HTTPS + bearer token). Artifact stores
  only a *locator*, never the key. `ashlock keygen` mints a key.
- **Detectors**: debugger (OS APIs + loaded modules), trace hook, Frida/instrument,
  timing; environment flags.
- **CLI**: `ashlock build | run | dev | inspect | keygen`.
- **Tests**: 40 passing (`tests/test_ashlock.py`). **Examples**: `examples/`.

---

## 3. Checklist

Done ✅ / Partial ◐ / Planned ☐ / Won't-do (impossible) ✖

| Item | Status |
|------|--------|
| Python-like language, core constructs | ✅ |
| Lists, maps, for/while, break/continue, builtins | ✅ |
| Metamorphic compiler (unique per build) | ✅ |
| Encrypted artifact (`.cby`), AES-256-GCM | ✅ |
| Integrity-as-key (tamper ⇒ no decrypt) | ✅ |
| Config-driven triggers/policies | ✅ |
| Two bound files (config ⇄ code) | ✅ |
| Scorch to unrecoverable gibberish (disk + memory) | ✅ |
| one-time / ephemeral ("die after task") | ✅ |
| External / HSM / KMS keys | ✅ |
| node-lock (bind to machine) | ✅ |
| Low memory / lightweight | ◐ (lightweight; native interpreter now exists) |
| Fast like Rust | ◐ (native Rust IR interpreter built; JIT = Phase 2) |
| Typed register IR (v1) frozen + Python emitter/interp | ✅ (docs/ir-spec.md, ir.py/irgen.py/irvm.py) |
| Native Rust runtime executes IR (output == Python) | ✅ (runtime-rs/, Phase 1) |
| Native runtime decrypts IR `.cby` (AES-GCM+scrypt+AAD) | ✅ (embedded + env/file/command keys + config-bind) |
| Native runtime: remote key / node-lock / guard-integrity | ☐ (not yet; use external keys to bind) |
| Native runtime enforces triggers + scorch/one_time | ✅ (anti-debug detect; scorch artifact+config; one_time; key zeroize) |
| Native: retool/timing/`secret`-wipe detection | ◐ (debugger detected natively; retool/timing/secret are limited/deferred) |
| Gradual static type checker (`ashlock check`) | ✅ (typecheck.py; annotations optional, `any` gradual; no runtime change yet) |
| Cranelift JIT for numeric functions | ✅ (feature `jit`; ~86× loops, ~37× recursion; interpreter fallback) |
| JIT: inter-function calls + recursion + inline abs/int | ✅ (numeric calls compile to native call) |
| JIT: numeric array params (`[num]`) - len/index/set | ✅ (~38× on a 10M-access kernel; via runtime helpers) |
| JIT: strings/maps, list locals/literals, decrypt→JIT in RAM | ☐ (fall back to interpreter) |
| Cross-compile to drone/ARM targets | ✅ (CI cross-builds a real aarch64 binary + runs it under QEMU; local `cargo check` for aarch64/armv7) |
| CI pipeline (.github/workflows/ci.yml) | ✅ (python tests, rust builds incl. all features, native↔python parity, cross-build+QEMU; not yet run on a remote) |
| Hardening: no backdoor, key+IR zeroize, overflow-checks, key mlock/VirtualLock | ✅ (SecureBuf; see docs/hardening.md) |
| Native remote-key provider | ◐ (coded behind `--features remote`; TLS deps need newer Rust than 1.74; `command` provider works today) |
| Hardening: guard-pages/anti-dump, node-lock native, audit, signed releases | ☐ (not yet) |
| True in-memory secrecy vs RAM dump | ✖ (needs hardware TEE/HSM) |
| Source self-destruct on view | ✖ (impossible) |
| Compiler self-wipe on device | ✖ (compiler not on device) |
| GPU execution of general code | ✖ (out of scope; maybe `@kernel` far future) |
| PyPI publication | ✖ (deliberately not doing - it's a language) |

---

## 4. Architecture & file map

```
.cdr source
  → lexer.py      tokens (indentation-aware, Python-like)
  → parser.py     AST (recursive descent)   [nodes.py]
  → compiler.py   stack-VM code objects      [opcodes.py]
  → package.py    metamorphic encode + AES-256-GCM + integrity/config/key binding → .cby
  → vm.py         decrypt + execute + enforce policy (triggers → break actions)
```

| File | Role |
|------|------|
| `src/ashlock/lexer.py` | Tokenizer; emits INDENT/DEDENT/NEWLINE. |
| `src/ashlock/nodes.py` | AST dataclasses. |
| `src/ashlock/parser.py` | Recursive-descent parser → AST. |
| `src/ashlock/opcodes.py` | Canonical stack-VM instruction set (`Op`). |
| `src/ashlock/compiler.py` | AST → `Program` of `Code` objects; loop backpatching. |
| `src/ashlock/package.py` | `.cby` build/load: opcode permutation, key derivation, AEAD, AAD binding (policy+config+key), `scorch_file`, `consume_artifact`. |
| `src/ashlock/vm.py` | Stack VM; `SecretValue`; builtins; triggers→`_break`→actions. |
| `src/ashlock/config.py` | `Policy`, `BuildConfig` (shield.json). |
| `src/ashlock/keys.py` | `KeyRef` + providers (env/file/command/remote), `coerce_key`. |
| `src/ashlock/errors.py` | Error hierarchy incl. `TamperBreak`. |
| `src/ashlock/cli.py` | `build/build-ir/run/dev/check/inspect/keygen/emit-ir/run-ir`. |
| `src/ashlock/typecheck.py` | Gradual static type checker (`ashlock check`). |
| `src/ashlock/ir.py` | IR v1 data model + `.cir` text emitter (docs/ir-spec.md). |
| `src/ashlock/irgen.py` | AST → IR v1 (second backend; core subset). |
| `src/ashlock/irvm.py` | Reference IR interpreter (parity-tested vs stack VM). |
| `runtime-rs/` | Native Rust runtime: IR interpreter + `.cby` decrypt + policy enforcement; optional Cranelift JIT in `src/jit.rs` (feature `jit`). |
| `src/ashlock/runtime/crypto.py` | AES-256-GCM, scrypt KDF, HMAC. |
| `src/ashlock/runtime/secrets.py` | `SecureBytes` (encrypt-at-rest + wipe). |
| `src/ashlock/runtime/detectors/*` | Debugger/instrument/trace/env triggers. |
| `src/ashlock/runtime/engine.py`, `actions.py`, `types.py` | Earlier generic trigger/action engine; the VM uses the detectors directly. Candidate for cleanup. |

---

## 5. Run / build / test

```bash
export PYTHONPATH=src            # (Windows Git Bash). Or: pip install -e .

python -m ashlock.cli dev examples/inventory.cdr          # compile+run, no crypto
python -m ashlock.cli build examples/shield.json          # → examples/demo.cby
python -m ashlock.cli run examples/demo.cby
python -m ashlock.cli build examples/mission.json         # config-bound + scorch + one_time
python -m ashlock.cli run examples/mission.cby --config examples/mission.json
python -m ashlock.cli keygen                              # 256-bit key (base64)
python -m pytest -q                                      # 40 tests
```

---

## 6. Maintainer gotchas (read before editing)

1. **Editing `vm.py` or `detectors/debugger.py` invalidates existing `.cby`.**
   They are the integrity-hashed guard surface, so the key changes. **Rebuild
   artifacts after touching them** (tests/examples rebuild fresh, so tests stay
   green; committed `.cby` files are gitignored).
2. **`_aad()` in `package.py` binds policy + config digest + key field.** Any
   change to AAD content invalidates old artifacts. Keep build and load in sync.
3. **Metamorphic:** `_make_perm()` randomizes opcodes per build; `load` inverts
   via the stored `perm_inv` inside the encrypted payload. Don't expect byte
   stability across builds - assert on decrypted equality instead.
4. **Secrets:** Python strings are immutable; `SecureBytes`/`SecretValue` do
   best-effort wiping only. Real zeroization is a Phase-1 (Rust) win.
5. **`scorch` leaves gibberish, not empty files** (by explicit user intent).
6. **Honesty is a hard requirement with this project** (see §1). Never describe
   it as unhackable/military-grade/unrecoverable-against-RAM-capture.

### How to add a language feature (end-to-end)
lexer (tokens) → nodes (AST) → parser (grammar) → opcodes (if new op) →
compiler (lower) → vm (execute) → tests → README reference. See how `for`/maps
were added as a template.

### How to add a trigger or break action
Trigger: add a detector under `runtime/detectors/`, wire it in `VM._arm()`, add
its name to `config.VALID_TRIGGERS`. Action: handle it in `VM._break()` and add
to `config.VALID_ACTIONS`.

---

## 7. Roadmap / next decision

The agreed next direction is the **native backend for speed** - full plan in
[`docs/native-backend.md`](native-backend.md). Recommended stack: **Rust runtime
+ Cranelift JIT + gradual typing**, shipping encrypted IR that is JIT-compiled
in RAM so the security model survives.

**Milestone 1 - DONE (2026-12-28):** IR v1 spec frozen; Python emitter
(`irgen.py`) + reference interpreter (`irvm.py`) validated against the stack VM;
native Rust runtime (`runtime-rs/`) executes the IR with output identical to
Python.

**Milestone 2 - DONE (2026-12-28):** the native runtime decrypts an encrypted
IR `.cby` directly (AES-256-GCM + scrypt + exact AAD reconstruction + seed
de-obfuscation), with key providers (env/file/command) and config-binding -
byte-for-byte parity with Python, verified including the refuse cases (missing/
wrong key, missing/tampered config). Build IR artifacts with `ashlock build-ir`.
Not yet native: remote-key provider, node-lock, Python-guard integrity binding,
and runtime trigger enforcement/scorch (policy is still enforced only by the
Python VM).

**Milestone 3 - DONE (2026-12-30):** the native runtime now enforces policy -
anti-debug detection (Windows `IsDebuggerPresent`, Linux `TracerPid`), checked
at start/call/loop-back-edge; `on_break` actions run natively, including
**`scorch`** (overwrites the artifact AND the `--config` file with random
gibberish), plus `one_time` (consumes the artifact after a successful run) and
`ephemeral` + key zeroize. Verified: normal run, forced-break scorch of both
files, one_time re-run refusal. A documented test hook `ASHLOCK_TEST_FORCE_BREAK`
simulates a detection for exercising the response path. Natively detected so
far: debugger/retool via OS APIs; `timing` and `secret`-wipe are deferred (no
`secret` in the IR yet).

**Milestone 4 - DONE (2026-12-30):** gradual static type system - optional
annotations on params/returns/vars (`a: num`, `-> str`, `x: [str]`), a checker
(`typecheck.py`) with `any` as the gradual escape hatch so untyped code passes
unchanged. `ashlock check` runs it standalone; `build`/`build-ir` run it and
refuse on type errors (`--no-typecheck` bypasses). It catches bad operands,
return/arg mismatches, non-iterables, unknown type names. **No runtime change
yet** - types are not exploited for speed until the JIT.

**Milestone 5 - DONE (2026-12-30):** Cranelift JIT (`runtime-rs`, feature `jit`).
Numeric functions - all-number params/locals/return, body of arithmetic +
comparisons + branches + loops (no calls/strings/lists/`pow`) - are JIT-compiled
to native `extern "C" fn(f64..)->f64`; everything else falls back to the
interpreter, so output is unchanged (verified == Python). **Measured ~86×** on a
20M-iteration loop (32.4s → 0.37s). Cranelift pins for Rust 1.74: `indexmap
=2.2.6` (and `base64ct =1.6.0`). Build with `cargo build --release --features
jit`; `ASHLOCK_JIT_DEBUG=1` logs compiled/skipped/failed functions + CLIF.
`jit.rs` reconstructs basic blocks from jump targets and maps IR regs/locals to
Cranelift variables.

**Milestone 6 - DONE (2026-12-30):** JIT now compiles **inter-function calls**
- a candidate set is found by fixpoint (a function JITs only if every user-call
target also JITs, matching arity; supports self- and mutual recursion), all
candidates are declared in the module up front, then defined with calls lowered
to native `call` instructions. Inline `abs`/`int` too. Verified: `fib` and
`is_even`/`is_odd` mutual recursion run native and match Python; `fib(32)` 4.19s
→ 0.114s (~37×). Still numeric-f64 only (no int/float split, strings, lists).

**Milestone 7 - DONE (2026-12-30):** JIT now handles **numeric array params**.
Type tags (`num`/`list`/`any`) are threaded through the IR (`.cir` `PARAM name
tag`, `FUNC … rettag`); a `[num]` param is passed as the f64 bit-pattern of a
pointer to its `RefCell<Vec<Value>>`, and `len(a)` / `a[i]` / `a[i]=x` lower to
three exported runtime helpers (`ashlock_list_{len,get,set}`). The JIT tracks
which registers are list pointers (single-assignment scan) and only allows them
as index/set objects or `len` args. In-place writes are visible back in the
interpreter (same `Rc`). Verified dot-product + in-place scale == Python;
**~38×** on a 10M-access kernel (18.0s → 0.47s).

**Milestone 8 - DONE (2026-12-30): cross-compile + hardening (round 1).** See
`docs/hardening.md`. The `ASHLOCK_TEST_FORCE_BREAK` hook is gated behind an
off-by-default `test-hooks` feature (release builds ship no backdoor - verified);
the decrypted IR text is zeroized after parse (key already was); release profile
adds `overflow-checks`. The lean runtime (no `jit`) **cross-checks for
aarch64-unknown-linux-gnu** (`rustup target add` + `cargo check --target`; full
link needs a cross linker). Still not done: `mlock`/guard pages, native
remote-key/node-lock, security audit + fuzzing + signed releases - and the
hardware-root-of-trust limits remain (hardening.md spells them out).

Open choices before Phase 1 (see native-backend.md §9): runtime language, JIT
engine, types mandatory vs gradual, first target platforms, build-toolchain
policy.

---

## 8. For AI models resuming this project

- Keep the user's scope decisions: **it's a language, no PyPI**; next work is the
  **native backend**.
- Lead with **honesty about security limits**; propose, don't overclaim.
- Preserve the invariants in §6. Run `pytest -q` after changes.
- The `.cby` format and CLI are the stable contract across backends.
