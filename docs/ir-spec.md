# Ashlock IR v1 - specification

A small **three-address / register IR** that sits between the front end (AST)
and the execution backends. It is the stable contract the Python reference
interpreter and the Rust native runtime both execute, and the input the future
Cranelift JIT will compile.

Status: **v1 core subset.** Covers the performance-relevant core (numbers,
arithmetic, control flow, functions, loops, lists, builtins). Deferred to a
later revision: maps, `secret` values (these remain on the stack VM for now).

---

## 1. Value model (v1)

Dynamically typed for v1 (types are a later layer that annotates registers for
unboxing). Values:

- `Num` - IEEE-754 f64 (all Ashlock numbers are floats)
- `Str` - UTF-8 string
- `Bool`
- `Null`
- `List` - ordered sequence of values

Truthiness: `Null`/`false`/`0.0`/`""`/empty list are false; else true.

---

## 2. Program structure

A program is a constant pool plus functions:

```
consts : [Const]                  # shared, immutable
main   : Func                     # entry point
funcs  : { name -> Func }
```

A `Func` has: `name`, `params : [str]`, `nregs : int` (registers used), and
`code : [Instr]`. Registers `r0..r{nregs-1}` are function-local scratch. Named
variables live in an environment (locals shadow globals); `main`'s environment
is the globals.

Jump targets are **absolute instruction indices** within the same `Func.code`.

---

## 3. Instruction set (v1)

Registers are integers; names are identifiers; `k` indexes `consts`.

| Instr | Effect |
|-------|--------|
| `CONST r k` | `r <- consts[k]` |
| `LOADV r name` | `r <- env[name]` (local, then global; error if unset) |
| `STOREV name r` | `env[name] <- r` |
| `BINOP r op a b` | `r <- a op b` (`op` ∈ ADD SUB MUL DIV MOD POW FDIV EQ NE LT LE GT GE) |
| `NOT r a` | `r <- not truthy(a)` |
| `NEG r a` | `r <- -a` |
| `JUMP t` | goto `t` |
| `JF a t` | if not truthy(`a`): goto `t` |
| `CALL r name argc a1..aN` | `r <- name(a1..aN)` (user func or builtin) |
| `PRINT argc a1..aN` | print args, space-joined, newline |
| `BLIST r n e1..eN` | `r <- [e1..eN]` |
| `INDEX r obj idx` | `r <- obj[idx]` (list/str; negative ok) |
| `SETIDX obj idx val` | `obj[idx] <- val` (list) |
| `RET a` | return `a` |
| `HALT` | stop `main` |

Semantics match the current stack VM: `ADD` concatenates if either operand is a
string and appends if both are lists; `DIV`/`MOD`/`FDIV` by zero is an error;
comparisons and arithmetic coerce bools to 1.0/0.0. Short-circuit `and`/`or` are
lowered by the front end to `JF`/`JUMP` + boolean consts (no dedicated opcode).

Builtins resolvable by `CALL`: `len str int abs min max range`.

---

## 4. On-disk text form (`.cir`)

Line-oriented, ASCII, std-parseable in any language (no JSON dependency). Used
to hand IR to the Rust runtime. Strings are hex-encoded UTF-8 so the format has
no quoting/escaping edge cases.

```
ASHLOCK-IR 1
CONSTS <count>
F <float>                 # e.g. F 3.0
S <hexbytes>              # utf-8, hex (empty allowed)
B 0|1
N
FUNC <name> <nparams> <nregs>
PARAM <name>              # repeated nparams times
<instr>                   # see below
...
ENDFUNC
MAIN <nregs>
<instr>
...
ENDMAIN
```

Instruction lines are the opcode token followed by space-separated integer
registers / `k` indices / identifier names, matching §3, e.g.:

```
CONST 0 2
LOADV 1 x
BINOP 2 ADD 0 1
CALL 3 len 1 2
PRINT 2 2 3
JF 2 11
JUMP 4
RET 3
HALT
```

A later revision will add a compact binary encoding; the text form is the
reference.

---

## 5. Backends

- **Reference:** `src/ashlock/irvm.py` - executes an in-memory IR `Program`.
  Used in tests to prove `irgen` matches the stack VM.
- **Native:** `runtime-rs/` - Rust, zero-dependency, parses `.cir` and executes
  it. First native milestone (interpreter). Cranelift JIT over this IR is the
  next phase.

Security note: the `.cir` text form here is **plaintext IR** for the compiler
bring-up. The shipping path still wraps IR as the encrypted `.cby` payload; the
Rust runtime will gain decrypt + integrity + scorch next, reusing the existing
package design.
