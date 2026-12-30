"""Ashlock IR v1: a three-address / register IR and its text (`.cir`) form.

See docs/ir-spec.md. This module holds the data model and the text serializer;
`irgen.py` produces it from the AST, `irvm.py` interprets it, and the Rust
runtime in ``runtime-rs/`` parses the text form.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Tuple

# An instruction is (opcode, *operands). Operands are ints (registers / const
# indices) or strings (names / op tokens). Kept as plain tuples so both the
# emitter and the interpreter stay trivial.
Instr = Tuple

BINOPS = {"ADD", "SUB", "MUL", "DIV", "MOD", "POW", "FDIV",
          "EQ", "NE", "LT", "LE", "GT", "GE"}


@dataclass
class Func:
    name: str
    params: List[str] = field(default_factory=list)
    nregs: int = 0
    code: List[Instr] = field(default_factory=list)
    param_tags: List[str] = field(default_factory=list)  # parallel to params: num|list|any
    ret_tag: str = "any"


@dataclass
class Program:
    consts: List[object] = field(default_factory=list)
    main: Func = field(default_factory=lambda: Func("<main>"))
    funcs: dict = field(default_factory=dict)


# --------------------------------------------------------------------------
# text serialization (.cir)
# --------------------------------------------------------------------------
def _const_line(value: object) -> str:
    if value is None:
        return "N"
    if value is True:
        return "B 1"
    if value is False:
        return "B 0"
    if isinstance(value, (int, float)):
        return f"F {float(value)!r}"
    if isinstance(value, str):
        return "S " + value.encode("utf-8").hex()
    raise TypeError(f"unsupported const type: {type(value).__name__}")


def _instr_line(ins: Instr) -> str:
    return " ".join(str(x) for x in ins)


def emit_text(program: Program) -> str:
    out: List[str] = ["ASHLOCK-IR 1", f"CONSTS {len(program.consts)}"]
    for c in program.consts:
        out.append(_const_line(c))
    for fn in program.funcs.values():
        out.append(f"FUNC {fn.name} {len(fn.params)} {fn.nregs} {fn.ret_tag or 'any'}")
        for i, p in enumerate(fn.params):
            tag = fn.param_tags[i] if i < len(fn.param_tags) else "any"
            out.append(f"PARAM {p} {tag}")
        for ins in fn.code:
            out.append(_instr_line(ins))
        out.append("ENDFUNC")
    out.append(f"MAIN {program.main.nregs}")
    for ins in program.main.code:
        out.append(_instr_line(ins))
    out.append("ENDMAIN")
    return "\n".join(out) + "\n"
