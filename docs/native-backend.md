# Ashlock native backend - design plan

Goal: make Ashlock **fast (toward Rust/C), lightweight, low-memory**, and remove
Python from the deployed device - **without losing** the security model
(metamorphic builds, integrity-as-key, encrypted artifact, scorch/zeroize,
one-time/ephemeral, config binding, external keys).

This is a plan, with honest trade-offs and a staged path. It is a real rewrite
of the execution layer, not a flag on the current interpreter.

---

## 1. Where we are vs. where this goes

Today: `.cdr → AST → stack code → encrypted .cby → tree/stack VM written in
Python`. The Python VM is portable and tiny but **interpreted and dynamically
typed**, so it is ~1–2 orders of magnitude slower than native and carries a
Python runtime on the device.

Two things block native speed, and both must be addressed:

1. **Dynamic typing.** Every value is boxed; locals live in dicts. Native speed
   needs **unboxed ints/floats and slot-based locals**, which needs types.
2. **Interpretation.** Even a fast VM has dispatch overhead. Closing the last
   gap to C/Rust needs **compilation to machine code** (JIT or AOT).

So the plan has two independent tracks that compose: a **type system** and a
**compilation pipeline**.

---

## 2. The security constraint (this drives the backend choice)

Ashlock's value is that the shipped artifact is **encrypted and tamper-reactive**
- it is decrypted at runtime with a key (embedded/integrity-bound or external
HSM/KMS), and tampering makes it fail to decrypt. A plain AOT native binary is
**plaintext machine code on disk**, which breaks that property.

Reconciliation: keep the shipped program as an **encrypted payload** and
compile/execute it **in memory after decryption**:

- **JIT model (preferred):** ship encrypted, portable **IR/bytecode**; at
  startup, verify integrity → derive/fetch key → decrypt into RAM → **JIT to
  machine code in memory** → execute. Native code is *never written to disk*.
  Tamper ⇒ wrong key ⇒ no IR ⇒ nothing to run. This preserves every current
  property and adds near-native speed.
- **AOT-packed model (fallback):** emit native object code, then wrap it as an
  encrypted payload inside a small **native loader stub** that decrypts into
  `RW` memory, flips to `RX` (`mprotect`/`VirtualProtect`), and jumps. Needed
  where JIT is disallowed (locked-down OSes, iOS) or instant cold-start matters.

Either way, the **loader/guard stub becomes the integrity surface** (its hash
feeds key derivation, exactly like `vm.py` does now).

---

## 3. Backend choice

| Option | Speed | Build weight | Fits encrypted-in-RAM? | Embedded/ARM | Verdict |
|--------|-------|--------------|------------------------|--------------|---------|
| Transpile → C, system `cc` | High | Needs a C toolchain at build | Via AOT packer only | Good | Fallback/AOT |
| **LLVM** (llvmlite) | Highest | **Heavy**, version-locked | JIT (ORC) or AOT | Good | Overkill for v1 |
| **Cranelift** (pure-Rust) | High (near-native) | **Light, fast compile** | JIT-first, also objects | Good | **Recommended** |
| Fast register VM (Rust/C) | ~10–40× over today | Light | Unchanged model | Great | **Phase-1 stepping stone** |

**Recommendation: Rust runtime + Cranelift.** Rationale:

- **Rust** gives us what Python can't for security: *real* zeroization, `mlock`
  to keep secrets out of swap, `mprotect`/guard pages, and self-`ptrace`
  anti-debug - plus a single small static binary on the device (no interpreter).
- **Cranelift** (the Wasmtime backend) is pure-Rust, **compiles fast**, is small,
  supports x86-64 and aarch64, and is built for exactly the
  "decrypt-then-JIT-in-memory" pattern. LLVM is faster-optimizing but a heavy,
  version-fragile dependency that fights the "lightweight" goal. We can add an
  LLVM/AOT path later for peak throughput if a workload needs it.

---

## 4. Type system ("easy like Python", fast when it matters)

Gradual typing: annotations are **optional**; the compiler **infers** where it
can. Annotated/inferred-concrete code takes the **fast path** (unboxed `int`,
`float`, `bool`, fixed-layout structs, typed arrays); anything still dynamic
falls back to a boxed slow path. This keeps the Python-like feel while unlocking
native speed on hot code.

```
def dot(a: [float], b: [float]) -> float:   # typed -> compiles to tight native
    s = 0.0
    for i in range(len(a)):
        s = s + a[i] * b[i]
    return s
```

Minimum type lattice for v1: `int` (i64), `float` (f64), `bool`, `str`, `bytes`,
`[T]` (typed list/array), `{K: V}`, `fn`, `any` (boxed). Secrets stay a distinct
type that never takes a code path that could spill it (no implicit `str()`).

---

## 5. Security-preservation matrix

| Property | How it survives natively |
|----------|--------------------------|
| Metamorphic per build | Randomize IR register allocation, instruction selection, and opcode/bitcode encoding per build; per-build JIT seed. |
| Integrity-as-key | Key derived from hash of the Rust loader/guard section (replaces `vm.py` hashing). Patch the guard ⇒ wrong key ⇒ no decrypt. |
| Encrypted artifact | Ship encrypted IR/bitcode; JIT in RAM; never emit native to disk (JIT model). |
| Scorch / wipe | **Stronger in Rust**: truly overwrite buffers, `mlock` against swap, drop RX pages; scorch artifact+config on disk as today. |
| one-time / ephemeral | Unchanged - same `.cby` lifecycle flags. |
| Config binding | Unchanged - config hash folded into AEAD. |
| External keys (HSM/KMS) | Unchanged - env/file/command/remote providers; unwrap in HSM, JIT in RAM. |
| Anti-debug | Add native checks: Linux self-`ptrace`, `PTRACE_TRACEME`, `/proc` checks, Windows `IsDebuggerPresent`/`CheckRemoteDebuggerPresent`, timing. |

Net: going native **improves** the at-rest and in-memory story; the one ceiling
is unchanged (a privileged attacker can still dump RAM mid-run - only hardware
TEE/HSM-side execution closes that).

---

## 6. Performance expectations (honest)

Relative to today's Python interpreter (= 1×), scalar/loop code:

| Stage | Expected | Notes |
|-------|----------|-------|
| Rust register VM (Phase 1) | ~10–40× | Removes Python; still interpreted dispatch. |
| + static types, unboxed | ~30–80× | No boxing, slot locals. |
| Cranelift JIT (Phase 2) | ~50–200× | Within ~1.2–3× of C/Rust for typed hot loops. |
| LLVM/AOT (optional) | peak | A bit faster than Cranelift; much heavier. |

"Rust-fast" is realistic **only on the typed JIT/AOT path**. Dynamic code stays
interpreter-speed. Memory: a Rust VM/runtime is a few hundred KB static binary
with a small heap - far lighter than shipping Python.

---

## 7. GPU - honest scope

General control logic (a drone's decision loop) does **not** run on a GPU; GPUs
execute narrow, data-parallel kernels. A realistic future feature is an explicit
`@kernel` path that compiles marked data-parallel functions to **SPIR-V/CUDA/
Metal** and offloads them, while normal code runs on the CPU. This is a separate,
far-later track - **out of scope** for the native backend here, and not a reason
to compromise the CPU design.

---

## 8. Staged roadmap

- **Phase 0 - Typed core IR (prereq).** Define a compact, typed, register-based
  IR and a binary bytecode encoding to replace the ad-hoc stack ops. Keep the
  current Python VM working against it (refactor, no behavior change).
- **Phase 1 - Rust runtime (highest ROI).** A small Rust crate: loads today's
  `.cby`, runs the register IR, implements the full security model natively
  (crypto, key providers, integrity, scorch, anti-debug, zeroize+`mlock`).
  Ship as one static binary per target (x86-64, aarch64). ~10–40× faster, no
  Python on device.
- **Phase 1.5 - Gradual types.** Inference + optional annotations; unboxed fast
  path in the IR.
- **Phase 2 - Cranelift JIT.** Decrypt-in-RAM → JIT typed hot code → execute.
  Near-native on typed workloads; native never touches disk.
- **Phase 3 (optional) - AOT packer + LLVM.** Encrypted-payload native loader
  stub for no-JIT platforms / instant cold-start; LLVM path for peak throughput.

Each phase ships independently and keeps the `.cby` format and CLI stable.

---

## 9. Decisions needed before Phase 1

1. **Runtime language:** Rust (recommended) or C.
2. **JIT engine for Phase 2:** Cranelift (recommended) or LLVM.
3. **Types required for the fast path?** Gradual (recommended) vs. mandatory.
4. **Target platforms first:** x86-64 + aarch64 (Linux), Windows? drone RTOS?
5. **Toolchain policy:** is a Rust build toolchain acceptable in the build step?
   (The *device* needs only the resulting binary.)

---

## 10. Recommended first milestone

Phase 0 + the Phase 1 skeleton:

1. Freeze a **typed register IR spec** (`docs/ir-spec.md`).
2. Refactor the Python compiler to emit it; keep the Python VM green on it.
3. Scaffold a **Rust runtime crate** (`runtime-rs/`) that decrypts a `.cby`,
   executes a first IR subset (ints, arithmetic, branches, calls, `print`), and
   implements integrity + scorch - proving the model end-to-end in native code.

This de-risks everything downstream (types, JIT) behind a stable IR and a real
native runtime, with the security properties demonstrated from day one.
