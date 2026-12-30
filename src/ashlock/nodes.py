"""Abstract syntax tree node definitions for the Ashlock language.

Nodes are plain dataclasses. The parser builds them; the compiler walks them.
They are intentionally small and JSON-free here - serialization happens later
on the *compiled* code, not on the AST.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional


class Node:
    """Base marker for all AST nodes."""

    __slots__ = ()


# -- type annotations ------------------------------------------------------
@dataclass
class TypeRef(Node):
    name: str  # int|float|num|bool|str|null|any (and list/map via below)
    line: int = 0


@dataclass
class TypeList(Node):
    elem: Node
    line: int = 0


@dataclass
class TypeMap(Node):
    key: Node
    value: Node
    line: int = 0


# -- expressions -----------------------------------------------------------
@dataclass
class Num(Node):
    value: float
    line: int = 0


@dataclass
class Str(Node):
    value: str
    line: int = 0


@dataclass
class Bool(Node):
    value: bool
    line: int = 0


@dataclass
class Null(Node):
    line: int = 0


@dataclass
class Name(Node):
    ident: str
    line: int = 0


@dataclass
class BinOp(Node):
    op: str  # + - * / % == != < <= > >= and or
    left: Node
    right: Node
    line: int = 0


@dataclass
class UnaryOp(Node):
    op: str  # - not
    operand: Node
    line: int = 0


@dataclass
class Call(Node):
    func: str
    args: List[Node]
    line: int = 0


@dataclass
class ListLit(Node):
    elements: List[Node]
    line: int = 0


@dataclass
class MapLit(Node):
    pairs: List[tuple]  # list of (key_node, value_node)
    line: int = 0


@dataclass
class Subscript(Node):
    obj: Node
    index: Node
    line: int = 0


# -- statements ------------------------------------------------------------
@dataclass
class Assign(Node):
    target: str
    value: Node
    secret: bool = False  # declared with the `secret` keyword
    declared: "Node | None" = None  # optional type annotation
    line: int = 0


@dataclass
class SetIndex(Node):
    obj: Node
    index: Node
    value: Node
    line: int = 0


@dataclass
class ExprStmt(Node):
    value: Node
    line: int = 0


@dataclass
class Return(Node):
    value: Optional[Node]
    line: int = 0


@dataclass
class If(Node):
    test: Node
    body: List[Node]
    orelse: List[Node] = field(default_factory=list)
    line: int = 0


@dataclass
class While(Node):
    test: Node
    body: List[Node]
    line: int = 0


@dataclass
class For(Node):
    var: str
    iterable: Node
    body: List[Node]
    line: int = 0


@dataclass
class Break(Node):
    line: int = 0


@dataclass
class Continue(Node):
    line: int = 0


@dataclass
class FuncDef(Node):
    name: str
    params: List[str]
    body: List[Node]
    line: int = 0
    param_types: List[object] = field(default_factory=list)  # parallel to params; None where unannotated
    ret_type: object = None


@dataclass
class GuardRule(Node):
    """One line inside a `protect:` block, e.g. `on debugger: wipe, halt`."""

    trigger: str            # debugger | retool | integrity | timing
    actions: List[str]      # wipe | halt | corrupt | log
    line: int = 0


@dataclass
class Protect(Node):
    """A `protect:` block arming triggers and their responses."""

    rules: List[GuardRule]
    line: int = 0


@dataclass
class Module(Node):
    body: List[Node]
