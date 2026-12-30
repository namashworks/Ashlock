# ashlock-runtime (native)

A native Ashlock runtime in Rust. The default build is a zero-dependency
interpreter of the Ashlock IR (`.cir`, see [`../docs/ir-spec.md`](../docs/ir-spec.md))
that also decrypts and runs encrypted `.cby` artifacts and enforces their policy
(triggers/scorch). The optional **`jit` feature** adds a Cranelift JIT that
compiles numeric functions to native code (~86× on hot numeric loops); anything
it doesn't support falls back to the interpreter, so behaviour is unchanged.
Output is byte-identical to the Python reference interpreter
(`src/ashlock/irvm.py`), which the test suite validates against the stack VM.

```bash
cargo build --release               # interpreter only (no heavy deps)
cargo build --release --features jit # + Cranelift JIT
```

## Build & run

```bash
cargo build --release          # -> target/release/ashlock-rt(.exe)

# Plaintext IR (dev):
PYTHONPATH=src python -m ashlock.cli emit-ir prog.cdr -o prog.cir
runtime-rs/target/release/ashlock-rt prog.cir

# Encrypted IR artifact (.cby): the native runtime decrypts it directly.
PYTHONPATH=src python -m ashlock.cli build-ir prog.cdr -o prog.cby          # embedded key
runtime-rs/target/release/ashlock-rt run prog.cby

# External key (env/file/command/HSM) and config-binding:
ASHLOCK_KEY=$(python -m ashlock.cli keygen) \
  python -m ashlock.cli build-ir prog.cdr -o prog.cby --key-env ASHLOCK_KEY
ASHLOCK_KEY=... runtime-rs/target/release/ashlock-rt run prog.cby
#   build-ir app.shield.json  (with "bind_config": true)  ->  run ... --config app.shield.json
```

`.cby` decrypt is byte-for-byte compatible with `src/ashlock/package.py`
(AES-256-GCM + scrypt + exact AAD + seed de-obfuscation). Supported key
providers: embedded (non-bound), `env`, `file`, `command` (HSM/KMS). The runtime
enforces the policy natively: anti-debug triggers, `on_break` actions (incl.
`scorch`), `one_time`, and `ephemeral`. Not yet: `remote` key, node-lock,
Python-guard integrity binding, and `timing`/`secret` detection.

## Scope (v1 IR subset)

Implemented: numbers, strings, bools, null, lists; variables; arithmetic
(`+ - * / % ** //`), comparisons, `and/or/not`; `if/elif/else`, `while`,
`for … in`, `break`/`continue`; functions + recursion; `print`; builtins
`len str int abs min max range`; indexing + index-assignment; list concat.

Not yet (still on the Python stack VM): maps, `secret` values, `in`/`not in`.

## What's next (see ../docs/native-backend.md)

1. ~~Decrypt `.cby` directly~~ - **done** (embedded + env/file/command keys +
   config-binding).
2. ~~Trigger enforcement + `scorch`~~ - **done**: anti-debug (Windows
   `IsDebuggerPresent`, Linux `TracerPid`) checked at start/call/loop-back-edge;
   `on_break` runs natively incl. `scorch` (overwrites artifact + `--config`
   with random gibberish), `one_time`, `ephemeral`, and key zeroize. Test hook:
   `ASHLOCK_TEST_FORCE_BREAK=1` simulates a detection. Remaining: `remote` key,
   node-lock, Python-guard integrity; `timing`/`secret` detection; `mlock` +
   guard pages for stronger in-memory hygiene.
3. ~~Cranelift JIT~~ - **done** (feature `jit`): numeric functions are
   JIT-compiled to native `f64` code, including **inter-function calls and
   recursion** (self + mutual) and inline `abs`/`int`; everything else falls
   back to the interpreter. Measured ~**86×** on a 20M loop (32.4s → 0.37s) and
   ~**37×** on recursive `fib(32)` (4.19s → 0.11s), and handles **numeric array
   params** (`a: [num]` → `len(a)`/`a[i]`/`a[i]=x` via runtime helpers; ~**38×**
   on a 10M-access kernel, writes visible back in the interpreter). Build/run
   `--features jit`; `ASHLOCK_JIT_DEBUG=1` logs what compiled. Remaining:
   strings/maps in JIT, int/float split, decrypt→JIT fully in RAM.

## Design notes

- Values use `Rc<RefCell<Vec<Value>>>` for lists so mutation/aliasing matches
  Python semantics (a stored list seen through two names mutates once).
- Semantics are kept deliberately in lock-step with `irvm.py`: Python-style `%`,
  `True == 1.0`, float display that prints integers without a trailing `.0`.
  If you change one, change both and re-run the cross-check.
