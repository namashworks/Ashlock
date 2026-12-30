"""Lower a Ashlock AST to IR v1 (see docs/ir-spec.md).

A second compiler backend, independent of the stack compiler in
``compiler.py``. The stack VM remains the full-featured path; this targets the
native runtime. v1 covers the performance core and raises ``CompileError`` for
features not yet in the IR (maps, ``secret``).
"""

from __future__ import annotations

from typing import Dict, List

from . import ir, nodes
from .errors import CompileError

_OP = {
    "+": "ADD", "-": "SUB", "*": "MUL", "/": "DIV", "%": "MOD",
    "**": "POW", "//": "FDIV",
    "==": "EQ", "!=": "NE", "<": "LT", "<=": "LE", ">": "GT", ">=": "GE",
}


class _FuncBuilder:
    def __init__(self, gen: "IRGen", name: str, params: List[str]):
        self.gen = gen
        self.func = ir.Func(name=name, params=list(params))
        self.code: List[list] = []
        self.nregs = 0
        self.loops: List[Dict[str, List[int]]] = []
        self._hidden = 0

    def reg(self) -> int:
        r = self.nregs
        self.nregs += 1
        return r

    def hidden(self, kind: str) -> str:
        self._hidden += 1
        return f"${kind}{self._hidden}"  # '$' can't appear in user identifiers

    def emit(self, *parts) -> int:
        self.code.append(list(parts))
        return len(self.code) - 1

    def patch_target(self, idx: int, pos: int) -> None:
        self.code[idx][-1] = pos

    def here(self) -> int:
        return len(self.code)

    def finish(self) -> ir.Func:
        self.func.nregs = self.nregs
        self.func.code = [tuple(c) for c in self.code]
        return self.func


class IRGen:
    def __init__(self) -> None:
        self.program = ir.Program()
        self._const_index: Dict[tuple, int] = {}

    def const(self, value: object) -> int:
        key = (type(value).__name__, value)
        if key not in self._const_index:
            self._const_index[key] = len(self.program.consts)
            self.program.consts.append(value)
        return self._const_index[key]

    # -- entry -------------------------------------------------------------
    def compile(self, module: nodes.Module) -> ir.Program:
        main = _FuncBuilder(self, "<main>", [])
        for stmt in module.body:
            if isinstance(stmt, nodes.FuncDef):
                self._func(stmt)
            elif isinstance(stmt, nodes.Protect):
                continue  # policy is handled by packaging, not the IR
            else:
                self._stmt(main, stmt)
        main.emit("HALT")
        self.program.main = main.finish()
        return self.program

    def _func(self, fn: nodes.FuncDef) -> None:
        if fn.name in self.program.funcs:
            raise CompileError(f"function {fn.name!r} already defined")
        b = _FuncBuilder(self, fn.name, fn.params)
        for stmt in fn.body:
            if isinstance(stmt, (nodes.FuncDef, nodes.Protect)):
                raise CompileError("nested def/protect not supported")
            self._stmt(b, stmt)
        r = b.reg()
        b.emit("CONST", r, self.const(None))
        b.emit("RET", r)
        func = b.finish()
        ptypes = fn.param_types or [None] * len(fn.params)
        func.param_tags = [self._tag(t) for t in ptypes]
        func.ret_tag = self._tag(fn.ret_type)
        self.program.funcs[fn.name] = func

    @staticmethod
    def _tag(node) -> str:
        """Map a type annotation to a coarse IR tag: num | list | any."""
        if node is None:
            return "any"
        if isinstance(node, nodes.TypeList):
            return "list"
        if isinstance(node, nodes.TypeRef):
            name = node.name.lower()
            if name in ("int", "float", "num", "number", "bool"):
                return "num"
            if name == "list":
                return "list"
        return "any"

    # -- statements --------------------------------------------------------
    def _stmt(self, b: _FuncBuilder, stmt: nodes.Node) -> None:
        if isinstance(stmt, nodes.Assign):
            if stmt.secret:
                raise CompileError("'secret' is not supported by the IR backend yet")
            r = self._expr(b, stmt.value)
            b.emit("STOREV", stmt.target, r)
        elif isinstance(stmt, nodes.SetIndex):
            o = self._expr(b, stmt.obj)
            i = self._expr(b, stmt.index)
            v = self._expr(b, stmt.value)
            b.emit("SETIDX", o, i, v)
        elif isinstance(stmt, nodes.ExprStmt):
            self._expr(b, stmt.value)
        elif isinstance(stmt, nodes.Return):
            r = self._expr(b, stmt.value) if stmt.value is not None else self._null(b)
            b.emit("RET", r)
        elif isinstance(stmt, nodes.If):
            self._if(b, stmt)
        elif isinstance(stmt, nodes.While):
            self._while(b, stmt)
        elif isinstance(stmt, nodes.For):
            self._for(b, stmt)
        elif isinstance(stmt, nodes.Break):
            if not b.loops:
                raise CompileError("'break' outside a loop")
            b.loops[-1]["breaks"].append(b.emit("JUMP", -1))
        elif isinstance(stmt, nodes.Continue):
            if not b.loops:
                raise CompileError("'continue' outside a loop")
            b.loops[-1]["continues"].append(b.emit("JUMP", -1))
        else:
            raise CompileError(f"IR backend cannot compile statement {type(stmt).__name__}")

    def _null(self, b: _FuncBuilder) -> int:
        r = b.reg()
        b.emit("CONST", r, self.const(None))
        return r

    def _if(self, b: _FuncBuilder, stmt: nodes.If) -> None:
        cond = self._expr(b, stmt.test)
        jf = b.emit("JF", cond, -1)
        for s in stmt.body:
            self._stmt(b, s)
        if stmt.orelse:
            jend = b.emit("JUMP", -1)
            b.patch_target(jf, b.here())
            for s in stmt.orelse:
                self._stmt(b, s)
            b.patch_target(jend, b.here())
        else:
            b.patch_target(jf, b.here())

    def _while(self, b: _FuncBuilder, stmt: nodes.While) -> None:
        start = b.here()
        cond = self._expr(b, stmt.test)
        jf = b.emit("JF", cond, -1)
        ctx: Dict[str, List[int]] = {"breaks": [], "continues": []}
        b.loops.append(ctx)
        for s in stmt.body:
            self._stmt(b, s)
        b.loops.pop()
        b.emit("JUMP", start)
        end = b.here()
        b.patch_target(jf, end)
        for i in ctx["continues"]:
            b.patch_target(i, start)
        for i in ctx["breaks"]:
            b.patch_target(i, end)

    def _for(self, b: _FuncBuilder, stmt: nodes.For) -> None:
        itr = self._expr(b, stmt.iterable)
        iter_name = b.hidden("iter")
        idx_name = b.hidden("idx")
        b.emit("STOREV", iter_name, itr)
        z = b.reg()
        b.emit("CONST", z, self.const(0.0))
        b.emit("STOREV", idx_name, z)

        start = b.here()
        ri = b.reg(); b.emit("LOADV", ri, idx_name)
        robj = b.reg(); b.emit("LOADV", robj, iter_name)
        rlen = b.reg(); b.emit("CALL", rlen, "len", 1, robj)
        rc = b.reg(); b.emit("BINOP", rc, "LT", ri, rlen)
        jf = b.emit("JF", rc, -1)

        ro = b.reg(); b.emit("LOADV", ro, iter_name)
        ri2 = b.reg(); b.emit("LOADV", ri2, idx_name)
        re = b.reg(); b.emit("INDEX", re, ro, ri2)
        b.emit("STOREV", stmt.var, re)

        ctx: Dict[str, List[int]] = {"breaks": [], "continues": []}
        b.loops.append(ctx)
        for s in stmt.body:
            self._stmt(b, s)
        b.loops.pop()

        inc = b.here()
        ri3 = b.reg(); b.emit("LOADV", ri3, idx_name)
        one = b.reg(); b.emit("CONST", one, self.const(1.0))
        rs = b.reg(); b.emit("BINOP", rs, "ADD", ri3, one)
        b.emit("STOREV", idx_name, rs)
        b.emit("JUMP", start)
        end = b.here()
        b.patch_target(jf, end)
        for i in ctx["continues"]:
            b.patch_target(i, inc)
        for i in ctx["breaks"]:
            b.patch_target(i, end)

    # -- expressions -------------------------------------------------------
    def _expr(self, b: _FuncBuilder, node: nodes.Node) -> int:
        if isinstance(node, nodes.Num):
            r = b.reg(); b.emit("CONST", r, self.const(node.value)); return r
        if isinstance(node, nodes.Str):
            r = b.reg(); b.emit("CONST", r, self.const(node.value)); return r
        if isinstance(node, nodes.Bool):
            r = b.reg(); b.emit("CONST", r, self.const(node.value)); return r
        if isinstance(node, nodes.Null):
            return self._null(b)
        if isinstance(node, nodes.Name):
            r = b.reg(); b.emit("LOADV", r, node.ident); return r
        if isinstance(node, nodes.UnaryOp):
            a = self._expr(b, node.operand)
            r = b.reg()
            b.emit("NOT" if node.op == "not" else "NEG", r, a)
            return r
        if isinstance(node, nodes.BinOp):
            return self._binop(b, node)
        if isinstance(node, nodes.Call):
            return self._call(b, node)
        if isinstance(node, nodes.ListLit):
            elems = [self._expr(b, e) for e in node.elements]
            r = b.reg()
            b.emit("BLIST", r, len(elems), *elems)
            return r
        if isinstance(node, nodes.Subscript):
            o = self._expr(b, node.obj)
            i = self._expr(b, node.index)
            r = b.reg()
            b.emit("INDEX", r, o, i)
            return r
        if isinstance(node, nodes.MapLit):
            raise CompileError("maps are not supported by the IR backend yet")
        raise CompileError(f"IR backend cannot compile expression {type(node).__name__}")

    def _binop(self, b: _FuncBuilder, node: nodes.BinOp) -> int:
        if node.op in ("and", "or"):
            return self._boolop(b, node)
        if node.op in ("in", "not in"):
            raise CompileError("'in' is not supported by the IR backend yet")
        a = self._expr(b, node.left)
        c = self._expr(b, node.right)
        r = b.reg()
        b.emit("BINOP", r, _OP[node.op], a, c)
        return r

    def _boolop(self, b: _FuncBuilder, node: nodes.BinOp) -> int:
        rt = b.reg()
        if node.op == "and":
            la = self._expr(b, node.left)
            jf1 = b.emit("JF", la, -1)
            lb = self._expr(b, node.right)
            jf2 = b.emit("JF", lb, -1)
            b.emit("CONST", rt, self.const(True))
            j = b.emit("JUMP", -1)
            lfalse = b.here()
            b.patch_target(jf1, lfalse)
            b.patch_target(jf2, lfalse)
            b.emit("CONST", rt, self.const(False))
            b.patch_target(j, b.here())
        else:  # or
            la = self._expr(b, node.left)
            jf1 = b.emit("JF", la, -1)
            b.emit("CONST", rt, self.const(True))
            j1 = b.emit("JUMP", -1)
            b.patch_target(jf1, b.here())
            lb = self._expr(b, node.right)
            jf2 = b.emit("JF", lb, -1)
            b.emit("CONST", rt, self.const(True))
            j2 = b.emit("JUMP", -1)
            b.patch_target(jf2, b.here())
            b.emit("CONST", rt, self.const(False))
            end = b.here()
            b.patch_target(j1, end)
            b.patch_target(j2, end)
        return rt

    def _call(self, b: _FuncBuilder, node: nodes.Call) -> int:
        if node.func == "print":
            args = [self._expr(b, a) for a in node.args]
            b.emit("PRINT", len(args), *args)
            return self._null(b)
        args = [self._expr(b, a) for a in node.args]
        r = b.reg()
        b.emit("CALL", r, node.func, len(args), *args)
        return r


def compile_ir(source: str) -> ir.Program:
    from .parser import parse

    return IRGen().compile(parse(source))
