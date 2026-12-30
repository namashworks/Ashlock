"""Gradual static type checker for Ashlock.

Annotations are optional. Anything unannotated (or explicitly ``any``) flows as
the gradual type ``any`` and never triggers an error, so existing untyped
programs type-check cleanly. Where types *are* known, the checker catches
mismatches (bad operands, wrong return type, wrong argument types).

This pass does not change runtime semantics; it is a safety/intent layer and
the foundation for unboxing in the forthcoming JIT. Numbers are a single
numeric type (``num``) for now - ``int``/``float`` annotations are accepted and
treated as ``num`` until the JIT introduces unboxed integer/float paths.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import nodes
from .errors import AshlockTypeError


# -- type model ------------------------------------------------------------
class Ty:
    pass


@dataclass(frozen=True)
class TAny(Ty):
    pass


@dataclass(frozen=True)
class TNum(Ty):
    pass


@dataclass(frozen=True)
class TBool(Ty):
    pass


@dataclass(frozen=True)
class TStr(Ty):
    pass


@dataclass(frozen=True)
class TNull(Ty):
    pass


@dataclass(frozen=True)
class TList(Ty):
    elem: Ty


@dataclass(frozen=True)
class TMap(Ty):
    key: Ty
    val: Ty


def tyname(t: Ty) -> str:
    if isinstance(t, TAny):
        return "any"
    if isinstance(t, TNum):
        return "num"
    if isinstance(t, TBool):
        return "bool"
    if isinstance(t, TStr):
        return "str"
    if isinstance(t, TNull):
        return "null"
    if isinstance(t, TList):
        return f"[{tyname(t.elem)}]"
    if isinstance(t, TMap):
        return f"{{{tyname(t.key)}: {tyname(t.val)}}}"
    return "?"


_SCALARS = {
    "int": TNum(), "float": TNum(), "num": TNum(), "number": TNum(),
    "bool": TBool(), "str": TStr(), "string": TStr(),
    "null": TNull(), "none": TNull(), "any": TAny(),
    "list": TList(TAny()), "map": TMap(TAny(), TAny()),
}


def from_annotation(node) -> Ty:
    if node is None:
        return TAny()
    if isinstance(node, nodes.TypeRef):
        t = _SCALARS.get(node.name.lower())
        if t is None:
            raise AshlockTypeError(f"unknown type {node.name!r}", getattr(node, "line", None))
        return t
    if isinstance(node, nodes.TypeList):
        return TList(from_annotation(node.elem))
    if isinstance(node, nodes.TypeMap):
        return TMap(from_annotation(node.key), from_annotation(node.value))
    raise AshlockTypeError("invalid type annotation", getattr(node, "line", None))


def is_any(t: Ty) -> bool:
    return isinstance(t, TAny)


def numeric(t: Ty) -> bool:
    return isinstance(t, (TNum, TBool, TAny))


def assignable(src: Ty, dst: Ty) -> bool:
    if is_any(src) or is_any(dst):
        return True
    if isinstance(src, TBool) and isinstance(dst, TNum):
        return True  # bool coerces to number at runtime
    if type(src) is not type(dst):
        return False
    if isinstance(src, TList):
        return assignable(src.elem, dst.elem)
    if isinstance(src, TMap):
        return assignable(src.key, dst.key) and assignable(src.val, dst.val)
    return True


def join(a: Ty, b: Ty) -> Ty:
    if a == b:
        return a
    if is_any(a) or is_any(b):
        return TAny()
    if numeric(a) and numeric(b):
        return TNum()
    return TAny()


# -- checker ---------------------------------------------------------------
_ORDERED = {"<", "<=", ">", ">="}
_ARITH = {"-", "*", "/", "%", "**", "//"}


class Checker:
    def __init__(self) -> None:
        self.funcs: dict = {}  # name -> (param_types, ret_type)

    def check(self, module: nodes.Module) -> None:
        for s in module.body:
            if isinstance(s, nodes.FuncDef):
                ptys = [from_annotation(t) for t in (s.param_types or [None] * len(s.params))]
                self.funcs[s.name] = (ptys, from_annotation(s.ret_type) if s.ret_type else None)
        genv: dict = {}
        for s in module.body:
            if isinstance(s, nodes.FuncDef):
                self._check_func(s)
            elif isinstance(s, nodes.Protect):
                continue
            else:
                self._stmt(s, genv, None)

    def _check_func(self, fn: nodes.FuncDef) -> None:
        ptys, ret = self.funcs[fn.name]
        env = {name: ty for name, ty in zip(fn.params, ptys)}
        for s in fn.body:
            self._stmt(s, env, ret)

    # -- statements --------------------------------------------------------
    def _stmt(self, s: nodes.Node, env: dict, ret) -> None:
        if isinstance(s, nodes.Assign):
            t = self._infer(s.value, env)
            if s.declared is not None:
                dt = from_annotation(s.declared)
                if not assignable(t, dt):
                    raise AshlockTypeError(
                        f"cannot assign {tyname(t)} to {s.target!r} declared {tyname(dt)}", s.line)
                env[s.target] = dt
            else:
                env[s.target] = t
        elif isinstance(s, nodes.SetIndex):
            o = self._infer(s.obj, env)
            if not isinstance(o, (TList, TMap, TAny)):
                raise AshlockTypeError(f"cannot index-assign into {tyname(o)}", s.line)
            self._infer(s.index, env)
            self._infer(s.value, env)
        elif isinstance(s, nodes.ExprStmt):
            self._infer(s.value, env)
        elif isinstance(s, nodes.Return):
            t = self._infer(s.value, env) if s.value is not None else TNull()
            if ret is not None and not assignable(t, ret):
                raise AshlockTypeError(
                    f"returning {tyname(t)} from a function declared -> {tyname(ret)}", s.line)
        elif isinstance(s, nodes.If):
            self._infer(s.test, env)
            for b in s.body:
                self._stmt(b, env, ret)
            for b in s.orelse:
                self._stmt(b, env, ret)
        elif isinstance(s, nodes.While):
            self._infer(s.test, env)
            for b in s.body:
                self._stmt(b, env, ret)
        elif isinstance(s, nodes.For):
            it = self._infer(s.iterable, env)
            env[s.var] = self._elem_of(it, s.line)
            for b in s.body:
                self._stmt(b, env, ret)
        elif isinstance(s, (nodes.Break, nodes.Continue)):
            pass

    def _elem_of(self, it: Ty, line: int) -> Ty:
        if isinstance(it, TList):
            return it.elem
        if isinstance(it, TStr):
            return TStr()
        if isinstance(it, TMap):
            return it.key
        if isinstance(it, TAny):
            return TAny()
        raise AshlockTypeError(f"{tyname(it)} is not iterable", line)

    # -- expressions -------------------------------------------------------
    def _infer(self, e: nodes.Node, env: dict) -> Ty:
        if isinstance(e, nodes.Num):
            return TNum()
        if isinstance(e, nodes.Str):
            return TStr()
        if isinstance(e, nodes.Bool):
            return TBool()
        if isinstance(e, nodes.Null):
            return TNull()
        if isinstance(e, nodes.Name):
            return env.get(e.ident, TAny())  # unknown -> gradual any
        if isinstance(e, nodes.UnaryOp):
            t = self._infer(e.operand, env)
            if e.op == "not":
                return TBool()
            if not numeric(t):
                raise AshlockTypeError(f"cannot negate {tyname(t)}", e.line)
            return TNum()
        if isinstance(e, nodes.BinOp):
            return self._binop(e, env)
        if isinstance(e, nodes.Call):
            return self._call(e, env)
        if isinstance(e, nodes.ListLit):
            t: Ty = TAny()
            for i, el in enumerate(e.elements):
                et = self._infer(el, env)
                t = et if i == 0 else join(t, et)
            return TList(t if e.elements else TAny())
        if isinstance(e, nodes.MapLit):
            kt: Ty = TAny()
            vt: Ty = TAny()
            for i, (k, v) in enumerate(e.pairs):
                ik, iv = self._infer(k, env), self._infer(v, env)
                kt = ik if i == 0 else join(kt, ik)
                vt = iv if i == 0 else join(vt, iv)
            return TMap(kt, vt)
        if isinstance(e, nodes.Subscript):
            o = self._infer(e.obj, env)
            self._infer(e.index, env)
            if isinstance(o, TList):
                return o.elem
            if isinstance(o, TStr):
                return TStr()
            if isinstance(o, TMap):
                return o.val
            if isinstance(o, TAny):
                return TAny()
            raise AshlockTypeError(f"cannot index {tyname(o)}", e.line)
        return TAny()

    def _binop(self, e: nodes.BinOp, env: dict) -> Ty:
        if e.op in ("and", "or"):
            self._infer(e.left, env)
            self._infer(e.right, env)
            return TBool()
        if e.op in ("in", "not in"):
            self._infer(e.left, env)
            self._infer(e.right, env)
            return TBool()
        a = self._infer(e.left, env)
        b = self._infer(e.right, env)
        if e.op in ("==", "!="):
            return TBool()
        if e.op in _ORDERED:
            if not (is_any(a) or is_any(b)):
                ok = (numeric(a) and numeric(b)) or (isinstance(a, TStr) and isinstance(b, TStr))
                if not ok:
                    raise AshlockTypeError(f"cannot compare {tyname(a)} and {tyname(b)}", e.line)
            return TBool()
        if e.op == "+":
            if is_any(a) or is_any(b):
                return TAny()
            if isinstance(a, TStr) or isinstance(b, TStr):
                return TStr()
            if isinstance(a, TList) and isinstance(b, TList):
                return TList(join(a.elem, b.elem))
            if numeric(a) and numeric(b):
                return TNum()
            raise AshlockTypeError(f"cannot add {tyname(a)} and {tyname(b)}", e.line)
        if e.op in _ARITH:
            if is_any(a) or is_any(b):
                return TAny()
            if numeric(a) and numeric(b):
                return TNum()
            raise AshlockTypeError(
                f"operator {e.op!r} needs numbers, got {tyname(a)} and {tyname(b)}", e.line)
        return TAny()

    def _call(self, e: nodes.Call, env: dict) -> Ty:
        argtys = [self._infer(a, env) for a in e.args]
        name = e.func
        if name == "print":
            return TNull()
        builtin = self._builtin(name, argtys, e)
        if builtin is not None:
            return builtin
        sig = self.funcs.get(name)
        if sig is None:
            return TAny()  # unknown callee -> gradual
        ptys, ret = sig
        if len(argtys) != len(ptys):
            raise AshlockTypeError(
                f"{name}() expects {len(ptys)} argument(s), got {len(argtys)}", e.line)
        for i, (at, pt) in enumerate(zip(argtys, ptys)):
            if not assignable(at, pt):
                raise AshlockTypeError(
                    f"{name}() argument {i + 1}: expected {tyname(pt)}, got {tyname(at)}", e.line)
        return ret if ret is not None else TAny()

    def _builtin(self, name: str, argtys, e: nodes.Call):
        if name == "len":
            if argtys and not isinstance(argtys[0], (TStr, TList, TMap, TAny)):
                raise AshlockTypeError(f"len() needs a str/list/map, got {tyname(argtys[0])}", e.line)
            return TNum()
        if name == "str":
            return TStr()
        if name == "int":
            return TNum()
        if name == "abs":
            if argtys and not numeric(argtys[0]):
                raise AshlockTypeError(f"abs() needs a number, got {tyname(argtys[0])}", e.line)
            return TNum()
        if name in ("min", "max"):
            if len(argtys) == 1 and isinstance(argtys[0], TList):
                return argtys[0].elem
            return join(argtys[0], argtys[1]) if len(argtys) >= 2 else TAny()
        if name == "range":
            return TList(TNum())
        return None


def check_source(source: str) -> None:
    """Parse and type-check source. Raises AshlockTypeError on the first error."""
    from .parser import parse

    Checker().check(parse(source))
