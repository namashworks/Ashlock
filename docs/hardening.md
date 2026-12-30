# Ashlock - hardening & cross-compilation

What the native runtime does for production hardening, how to cross-compile it,
and - stated plainly - what it still does **not** give you. Read the honest
limits before pitching this into any sensitive deployment.

---

## Implemented (native runtime, `runtime-rs`)

- **No shipped backdoor.** The `ASHLOCK_TEST_FORCE_BREAK` simulate-tamper hook is
  compiled out unless you build `--features test-hooks` (tests only). Release
  builds ignore it entirely (verified: force-break does nothing, artifact stays
  intact).
- **Locked, self-zeroizing key memory.** The AES key is held in a `SecureBuf`
  that `mlock`s (Linux) / `VirtualLock`s (Windows) its pages so the key stays
  out of swap, and volatile-zeroizes + unlocks on drop, immediately after the
  decrypt. (Best-effort: lock failures are ignored; zeroization always runs.)
- **Program zeroization.** The decrypted IR text is wiped from RAM right after
  it is parsed, so the plaintext program does not linger for the whole run.
- **Tamper response.** Anti-debug detection (Windows `IsDebuggerPresent`, Linux
  `TracerPid`) at start/call/loop-back; `on_break` runs natively including
  `scorch` (overwrites artifact + config with random gibberish); `one_time`
  consumes the artifact after a run.
- **Build profile.** Release builds use `panic = "abort"`, LTO, and
  `overflow-checks = true` (integer overflow is caught, not silently wrapped).

## Cross-compilation

The default runtime is **zero-dependency-heavy** (only `cryptography`-free Rust
crates: aes-gcm, scrypt, sha2, getrandom) and portable. Verified to type-check
for ARM64 Linux:

```bash
rustup target add aarch64-unknown-linux-gnu
cargo check --release --target aarch64-unknown-linux-gnu      # passes
# A full link needs a cross linker (e.g. aarch64-linux-gnu-gcc) configured in
# .cargo/config.toml; building the binary is then `cargo build --target ...`.
```

### CI (`.github/workflows/ci.yml`)

GitHub Actions runs on every push/PR: Python toolchain tests; Rust builds of the
default, `jit`, `test-hooks`, and `remote` feature sets (the `remote` TLS deps
build on CI's modern Rust even though this repo's local 1.74 can't); a
**native↔Python parity** check (compile `examples/native_demo.cdr` to an
encrypted `.cby`, run it with the native binary, diff against the Python
reference); `cargo check` for aarch64 + armv7; and a job that installs the
aarch64 cross linker + QEMU, **builds a real aarch64 binary, runs it under QEMU**
on an encrypted artifact, and uploads the binary as an artifact. (Authored and
YAML-validated; it executes once pushed to GitHub.)

Notes:
- Build **without** `--features jit` for small/embedded targets (the JIT pulls
  in Cranelift). The interpreter + decrypt + policy enforcement is the lean,
  portable core. Cranelift itself supports aarch64, but a cross JIT build is not
  verified here.
- OS-specific anti-debug uses `cfg` (Linux `TracerPid`, Windows API); other
  targets fall back to no OS debugger check.

## Native key providers

Working today with **zero extra dependencies**: `env`, `file`, and `command`.
The `command` provider is the recommended vendor-neutral *remote/HSM* path - it
shells out to whatever your operator configures (`curl https://keyserver/...`,
`aws kms decrypt …`, a PKCS#11 tool) and reads the key from stdout.

A built-in **`remote`** HTTPS provider is implemented behind `--features remote`
(uses `ureq` + OS TLS). **It does not build on this repo's Rust 1.74**, because
the current `ureq`/`url`/`idna`/`icu` chain requires crate edition 2024; build
it on a newer Rust toolchain, or use the `command` provider, which needs no new
crates. Without the feature the provider returns a clear "not compiled in" error.

## NOT done yet - needed before real deployment

- Guard pages / anti-dump beyond `mlock`; locking the decrypted IR too.
- Node-lock on the native runtime (currently Python-side only).
- Native integrity binding to the runtime binary (today integrity binding uses
  the Python guard hash; external keys are the native way to bind).
- A security audit, fuzzing of the `.cby`/IR parsers, and signed releases.

## The hard limits (these are not "todo" - they are physics / scope)

Ashlock is **application-layer defense-in-depth**, not a security boundary for
classified or weapons/intelligence systems. For that threat model you need,
*outside* this language:

- a **hardware root of trust** (TPM / secure enclave / HSM / TEE) - because on a
  normal CPU the decrypted code and keys exist in RAM while running and a
  privileged attacker on that host can dump them; `scorch` destroys data at
  rest, not what was already captured mid-run;
- **secure boot** and **signed firmware**;
- **FIPS 140-3 validated** crypto modules;
- compliance with **ITAR/EAR** export control and the relevant accreditation
  (e.g. DoD RMF, Common Criteria).

No amount of Ashlock work reaches 100% here, because software alone cannot. Pitch
it honestly as cost-raising and tamper-reactive, not unbreakable.
