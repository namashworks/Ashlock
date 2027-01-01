"""Reference interpreter for Ashlock IR v1.

Executes an in-memory :class:`ashlock.ir.Program`. It reuses the stack VM's value
helpers (display, numeric coercion, builtins) so its observable behaviour is
identical to the stack VM - which the tests assert. The Rust runtime in
``runtime-rs/`` is a second, native implementation of the same IR.
"""

from __future__ import annotations

from typing import Dict, List

from . import ir
from .errors import AshlockRuntimeError
from .vm import VM, _BUILTINS, _as_num, _truthy


def _index(obj, idx):
    if isinstance(obj, (list, str)):
        i = int(_as_num(idx))
        if i < 0:
            i += len(obj)
        if not 0 <= i < len(obj):
            raise AshlockRuntimeError("index out of range")
        return obj[i]
    raise AshlockRuntimeError(f"cannot index {type(obj).__name__}")


def _set_index(obj, idx, val) -> None:
    if isinstance(obj, list):
        i = int(_as_num(idx))
        if i < 0:
            i += len(obj)
        if not 0 <= i < len(obj):
            raise AshlockRuntimeError("index out of range")
        obj[i] = val
    else:
        raise AshlockRuntimeError(f"cannot assign into {type(obj).__name__}")


def _binop(op: str, a, b):
    if op == "ADD":
        if isinstance(a, list) and isinstance(b, list):
            return a + b
        if isinstance(a, str) or isinstance(b, str):
            return VM._display(a) + VM._display(b)
        return _as_num(a) + _as_num(b)
    if op == "SUB":
        return _as_num(a) - _as_num(b)
    if op == "MUL":
        return _as_num(a) * _as_num(b)
    if op == "DIV":
        if _as_num(b) == 0.0:
            raise AshlockRuntimeError("division by zero")
        return _as_num(a) / _as_num(b)
    if op == "MOD":
        if _as_num(b) == 0.0:
            raise AshlockRuntimeError("modulo by zero")
        return _as_num(a) % _as_num(b)
    if op == "POW":
        return _as_num(a) ** _as_num(b)
    if op == "FDIV":
        if _as_num(b) == 0.0:
            raise AshlockRuntimeError("division by zero")
        return float(_as_num(a) // _as_num(b))
    if op == "EQ":
        return a == b
    if op == "NE":
        return a != b
    if op == "LT":
        return a < b
    if op == "LE":
        return a <= b
    if op == "GT":
        return a > b
    if op == "GE":
        return a >= b
    raise AshlockRuntimeError(f"unknown binop {op}")


class IRVM:
    def __init__(self, program: ir.Program):
        self.program = program
        self.globals: Dict[str, object] = {}

    def run(self) -> None:
        self._run(self.program.main, self.globals)

    def _run(self, func: ir.Func, env: Dict[str, object]):
        regs: List[object] = [None] * func.nregs
        consts = self.program.consts
        code = func.code
        ip = 0
        n = len(code)
        while ip < n:
            ins = code[ip]
            ip += 1
            op = ins[0]

            if op == "CONST":
                regs[ins[1]] = consts[ins[2]]
            elif op == "LOADV":
                name = ins[2]
                if name in env:
                    regs[ins[1]] = env[name]
                elif name in self.globals:
                    regs[ins[1]] = self.globals[name]
                else:
                    raise AshlockRuntimeError(f"undefined variable {name!r}")
            elif op == "STOREV":
                env[ins[1]] = regs[ins[2]]
            elif op == "BINOP":
                regs[ins[1]] = _binop(ins[2], regs[ins[3]], regs[ins[4]])
            elif op == "NOT":
                regs[ins[1]] = not _truthy(regs[ins[2]])
            elif op == "NEG":
                regs[ins[1]] = -_as_num(regs[ins[2]])
            elif op == "JUMP":
                ip = ins[1]
            elif op == "JF":
                if not _truthy(regs[ins[1]]):
                    ip = ins[2]
            elif op == "CALL":
                dst, name, argc = ins[1], ins[2], ins[3]
                args = [regs[r] for r in ins[4:4 + argc]]
                fn = self.program.funcs.get(name)
                if fn is not None:
                    if len(fn.params) != argc:
                        raise AshlockRuntimeError(
                            f"{name}() expects {len(fn.params)} args, got {argc}")
                    regs[dst] = self._run(fn, dict(zip(fn.params, args)))
                elif name in _BUILTINS:
                    regs[dst] = _BUILTINS[name](args)
                else:
                    raise AshlockRuntimeError(f"call to undefined function {name!r}")
            elif op == "PRINT":
                argc = ins[1]
                vals = [VM._display(regs[r]) for r in ins[2:2 + argc]]
                print(" ".join(vals))
            elif op == "BLIST":
                count = ins[2]
                regs[ins[1]] = [regs[r] for r in ins[3:3 + count]]
            elif op == "INDEX":
                regs[ins[1]] = _index(regs[ins[2]], regs[ins[3]])
            elif op == "SETIDX":
                _set_index(regs[ins[1]], regs[ins[2]], regs[ins[3]])
            elif op == "RET":
                return regs[ins[1]]
            elif op == "HALT":
                return None
            else:
                raise AshlockRuntimeError(f"illegal IR op {op!r}")
        return None


def run_program(program: ir.Program) -> None:
    IRVM(program).run()
