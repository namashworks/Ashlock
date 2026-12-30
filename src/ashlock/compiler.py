"""Lower a Ashlock AST into stack-VM code objects.

The output :class:`Program` is plain data (ints, strings, lists) so it can be
serialized, metamorphically re-encoded, and encrypted by :mod:`ashlock.package`.
Nothing here knows about encryption - separation of concerns.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from . import nodes
from .errors import CompileError
from .opcodes import Op

Instr = Tuple[int, int]  # (opcode, arg) ; arg = -1 when unused


@dataclass
class Code:
    name: str
    params: List[str] = field(default_factory=list)
    consts: List[object] = field(default_factory=list)
    names: List[str] = field(default_factory=list)
    instrs: List[Instr] = field(default_factory=list)
    secret_names: List[str] = field(default_factory=list)


@dataclass
class Program:
    main: Code
    functions: Dict[str, Code] = field(default_factory=dict)
    protect: List[Tuple[str, List[str]]] = field(default_factory=list)


class _CodeBuilder:
    def __init__(self, name: str, params: List[str]):
        self.code = Code(name=name, params=list(params))
        self._const_index: Dict[tuple, int] = {}
        self._name_index: Dict[str, int] = {}
        self._raw: List[List[int]] = []  # mutable instrs for backpatching
        self.loops: List[Dict[str, List[int]]] = []  # break/continue backpatch
        self._hidden = 0

    def hidden_name(self, kind: str) -> str:
        # NUL makes these impossible to type as user identifiers.
        self._hidden += 1
        return f"\x00{kind}{self._hidden}"

    def push_loop(self) -> Dict[str, List[int]]:
        ctx: Dict[str, List[int]] = {"breaks": [], "continues": []}
        self.loops.append(ctx)
        return ctx

    def pop_loop(self) -> Dict[str, List[int]]:
        return self.loops.pop()

    # pools
    def const(self, value: object) -> int:
        key = (type(value).__name__, value)
        if key not in self._const_index:
            self._const_index[key] = len(self.code.consts)
            self.code.consts.append(value)
        return self._const_index[key]

    def name(self, ident: str) -> int:
        if ident not in self._name_index:
            self._name_index[ident] = len(self.code.names)
            self.code.names.append(ident)
        return self._name_index[ident]

    # emit / labels
    def emit(self, op: Op, arg: int = -1) -> int:
        self._raw.append([int(op), arg])
        return len(self._raw) - 1

    def here(self) -> int:
        return len(self._raw)

    def patch(self, idx: int, target: int) -> None:
        self._raw[idx][1] = target

    def finish(self) -> Code:
        self.code.instrs = [(a, b) for a, b in self._raw]
        return self.code


class Compiler:
    def __init__(self) -> None:
        self.program = Program(main=Code(name="<main>"))

    def compile(self, module: nodes.Module) -> Program:
        main = _CodeBuilder("<main>", [])
        for stmt in module.body:
            if isinstance(stmt, nodes.FuncDef):
                self._compile_function(stmt)
            elif isinstance(stmt, nodes.Protect):
                self._compile_protect(stmt)
            else:
                self._stmt(main, stmt)
        main.emit(Op.HALT)
        self.program.main = main.finish()
        return self.program

    def _compile_function(self, fn: nodes.FuncDef) -> None:
        if fn.name in self.program.functions:
            raise CompileError(f"function {fn.name!r} already defined")
        b = _CodeBuilder(fn.name, fn.params)
        for stmt in fn.body:
            if isinstance(stmt, (nodes.FuncDef, nodes.Protect)):
                raise CompileError("nested def/protect is not supported in v0")
            self._stmt(b, stmt)
        # implicit `return null`
        b.emit(Op.PUSH_CONST, b.const(None))
        b.emit(Op.RET)
        self.program.functions[fn.name] = b.finish()

    def _compile_protect(self, p: nodes.Protect) -> None:
        for rule in p.rules:
            self.program.protect.append((rule.trigger, list(rule.actions)))

    # -- statements --------------------------------------------------------
    def _stmt(self, b: _CodeBuilder, stmt: nodes.Node) -> None:
        if isinstance(stmt, nodes.Assign):
            self._expr(b, stmt.value)
            if stmt.secret:
                if stmt.target not in b.code.secret_names:
                    b.code.secret_names.append(stmt.target)
                b.emit(Op.STORE_SECRET, b.name(stmt.target))
            else:
                b.emit(Op.STORE, b.name(stmt.target))
        elif isinstance(stmt, nodes.ExprStmt):
            self._expr(b, stmt.value)
            b.emit(Op.POP)
        elif isinstance(stmt, nodes.Return):
            if stmt.value is None:
                b.emit(Op.PUSH_CONST, b.const(None))
            else:
                self._expr(b, stmt.value)
            b.emit(Op.RET)
        elif isinstance(stmt, nodes.SetIndex):
            self._expr(b, stmt.obj)
            self._expr(b, stmt.index)
            self._expr(b, stmt.value)
            b.emit(Op.SET_INDEX)
        elif isinstance(stmt, nodes.If):
            self._if(b, stmt)
        elif isinstance(stmt, nodes.While):
            self._while(b, stmt)
        elif isinstance(stmt, nodes.For):
            self._for(b, stmt)
        elif isinstance(stmt, nodes.Break):
            if not b.loops:
                raise CompileError("'break' outside a loop")
            b.loops[-1]["breaks"].append(b.emit(Op.JUMP))
        elif isinstance(stmt, nodes.Continue):
            if not b.loops:
                raise CompileError("'continue' outside a loop")
            b.loops[-1]["continues"].append(b.emit(Op.JUMP))
        else:
            raise CompileError(f"cannot compile statement {type(stmt).__name__}")

    def _if(self, b: _CodeBuilder, stmt: nodes.If) -> None:
        self._expr(b, stmt.test)
        jfalse = b.emit(Op.JUMP_IF_FALSE)
        for s in stmt.body:
            self._stmt(b, s)
        if stmt.orelse:
            jend = b.emit(Op.JUMP)
            b.patch(jfalse, b.here())
            for s in stmt.orelse:
                self._stmt(b, s)
            b.patch(jend, b.here())
        else:
            b.patch(jfalse, b.here())

    def _while(self, b: _CodeBuilder, stmt: nodes.While) -> None:
        start = b.here()
        self._expr(b, stmt.test)
        jfalse = b.emit(Op.JUMP_IF_FALSE)
        ctx = b.push_loop()
        for s in stmt.body:
            self._stmt(b, s)
        b.pop_loop()
        b.emit(Op.JUMP, start)
        end = b.here()
        b.patch(jfalse, end)
        for idx in ctx["continues"]:
            b.patch(idx, start)      # continue -> re-test
        for idx in ctx["breaks"]:
            b.patch(idx, end)        # break -> after loop

    def _for(self, b: _CodeBuilder, stmt: nodes.For) -> None:
        # Desugar `for x in it` into an index loop over a normalised sequence.
        iter_name = b.hidden_name("iter")
        idx_name = b.hidden_name("idx")

        self._expr(b, stmt.iterable)
        b.emit(Op.MAKE_ITER)
        b.emit(Op.STORE, b.name(iter_name))
        b.emit(Op.PUSH_CONST, b.const(0.0))
        b.emit(Op.STORE, b.name(idx_name))

        start = b.here()
        b.emit(Op.LOAD, b.name(idx_name))
        b.emit(Op.PUSH_CONST, b.const("len"))   # len(iter) via builtin call
        b.emit(Op.LOAD, b.name(iter_name))
        b.emit(Op.CALL, 1)
        b.emit(Op.LT)
        jfalse = b.emit(Op.JUMP_IF_FALSE)

        b.emit(Op.LOAD, b.name(iter_name))
        b.emit(Op.LOAD, b.name(idx_name))
        b.emit(Op.INDEX)
        b.emit(Op.STORE, b.name(stmt.var))

        ctx = b.push_loop()
        for s in stmt.body:
            self._stmt(b, s)
        b.pop_loop()

        inc = b.here()                           # continue -> increment
        b.emit(Op.LOAD, b.name(idx_name))
        b.emit(Op.PUSH_CONST, b.const(1.0))
        b.emit(Op.ADD)
        b.emit(Op.STORE, b.name(idx_name))
        b.emit(Op.JUMP, start)
        end = b.here()

        b.patch(jfalse, end)
        for idx in ctx["continues"]:
            b.patch(idx, inc)
        for idx in ctx["breaks"]:
            b.patch(idx, end)

    # -- expressions -------------------------------------------------------
    def _expr(self, b: _CodeBuilder, node: nodes.Node) -> None:
        if isinstance(node, nodes.Num):
            b.emit(Op.PUSH_CONST, b.const(node.value))
        elif isinstance(node, nodes.Str):
            b.emit(Op.PUSH_CONST, b.const(node.value))
        elif isinstance(node, nodes.Bool):
            b.emit(Op.PUSH_CONST, b.const(node.value))
        elif isinstance(node, nodes.Null):
            b.emit(Op.PUSH_CONST, b.const(None))
        elif isinstance(node, nodes.Name):
            b.emit(Op.LOAD, b.name(node.ident))
        elif isinstance(node, nodes.UnaryOp):
            self._expr(b, node.operand)
            b.emit(Op.NOT if node.op == "not" else Op.NEG)
        elif isinstance(node, nodes.BinOp):
            self._binop(b, node)
        elif isinstance(node, nodes.Call):
            self._call(b, node)
        elif isinstance(node, nodes.ListLit):
            for el in node.elements:
                self._expr(b, el)
            b.emit(Op.BUILD_LIST, len(node.elements))
        elif isinstance(node, nodes.MapLit):
            for key, val in node.pairs:
                self._expr(b, key)
                self._expr(b, val)
            b.emit(Op.BUILD_MAP, len(node.pairs))
        elif isinstance(node, nodes.Subscript):
            self._expr(b, node.obj)
            self._expr(b, node.index)
            b.emit(Op.INDEX)
        else:
            raise CompileError(f"cannot compile expression {type(node).__name__}")

    _ARITH = {
        "+": Op.ADD, "-": Op.SUB, "*": Op.MUL, "/": Op.DIV,
        "%": Op.MOD, "**": Op.POW, "//": Op.FLOORDIV,
    }
    _CMP = {"==": Op.EQ, "!=": Op.NE, "<": Op.LT, "<=": Op.LE, ">": Op.GT, ">=": Op.GE}

    def _binop(self, b: _CodeBuilder, node: nodes.BinOp) -> None:
        if node.op in ("and", "or"):
            self._boolop(b, node)
            return
        if node.op in ("in", "not in"):
            self._expr(b, node.left)    # item
            self._expr(b, node.right)   # container
            b.emit(Op.CONTAINS)
            if node.op == "not in":
                b.emit(Op.NOT)
            return
        self._expr(b, node.left)
        self._expr(b, node.right)
        if node.op in self._ARITH:
            b.emit(self._ARITH[node.op])
        elif node.op in self._CMP:
            b.emit(self._CMP[node.op])
        else:  # pragma: no cover
            raise CompileError(f"unknown operator {node.op!r}")

    def _boolop(self, b: _CodeBuilder, node: nodes.BinOp) -> None:
        # Lowered to jumps; result is a strict boolean (true/false const).
        true_i = b.const(True)
        false_i = b.const(False)
        if node.op == "and":
            self._expr(b, node.left)
            jf1 = b.emit(Op.JUMP_IF_FALSE)
            self._expr(b, node.right)
            jf2 = b.emit(Op.JUMP_IF_FALSE)
            b.emit(Op.PUSH_CONST, true_i)
            jend = b.emit(Op.JUMP)
            b.patch(jf1, b.here())
            b.patch(jf2, b.here())
            b.emit(Op.PUSH_CONST, false_i)
            b.patch(jend, b.here())
        else:  # or
            self._expr(b, node.left)
            jf1 = b.emit(Op.JUMP_IF_FALSE)
            b.emit(Op.PUSH_CONST, true_i)
            jend1 = b.emit(Op.JUMP)
            b.patch(jf1, b.here())
            self._expr(b, node.right)
            jf2 = b.emit(Op.JUMP_IF_FALSE)
            b.emit(Op.PUSH_CONST, true_i)
            jend2 = b.emit(Op.JUMP)
            b.patch(jf2, b.here())
            b.emit(Op.PUSH_CONST, false_i)
            b.patch(jend1, b.here())
            b.patch(jend2, b.here())

    def _call(self, b: _CodeBuilder, node: nodes.Call) -> None:
        if node.func == "print":
            for arg in node.args:
                self._expr(b, arg)
            b.emit(Op.PRINT, len(node.args))
            b.emit(Op.PUSH_CONST, b.const(None))  # print yields null
            return
        # user function: push name const, then args, then CALL argc
        b.emit(Op.PUSH_CONST, b.const(node.func))
        for arg in node.args:
            self._expr(b, arg)
        b.emit(Op.CALL, len(node.args))


def compile_source(source: str) -> Program:
    from .parser import parse

    return Compiler().compile(parse(source))
