"""Recursive-descent parser: tokens -> AST (:mod:`ashlock.nodes`)."""

from __future__ import annotations

from typing import List, Optional

from . import nodes
from .errors import AshlockSyntaxError
from .lexer import Token, tokenize

_KEYWORDS = {
    "if", "elif", "else", "while", "for", "in", "def", "return",
    "break", "continue", "protect", "on", "secret", "and", "or", "not",
    "true", "false", "null",
}
_COMPARE = {"==", "!=", "<", "<=", ">", ">="}


class Parser:
    def __init__(self, tokens: List[Token]):
        self.toks = tokens
        self.pos = 0

    # -- token helpers -----------------------------------------------------
    @property
    def cur(self) -> Token:
        return self.toks[self.pos]

    def _peek(self, offset: int = 1) -> Token:
        idx = self.pos + offset
        return self.toks[idx] if idx < len(self.toks) else self.toks[-1]

    def _advance(self) -> Token:
        tok = self.toks[self.pos]
        self.pos += 1
        return tok

    def _at_op(self, value: str) -> bool:
        return self.cur.type == "OP" and self.cur.value == value

    def _at_kw(self, value: str) -> bool:
        return self.cur.type == "NAME" and self.cur.value == value

    def _expect_op(self, value: str) -> Token:
        if not self._at_op(value):
            raise AshlockSyntaxError(f"expected {value!r}, got {self.cur.value!r}", self.cur.line)
        return self._advance()

    def _expect(self, ttype: str) -> Token:
        if self.cur.type != ttype:
            raise AshlockSyntaxError(f"expected {ttype}, got {self.cur.type}", self.cur.line)
        return self._advance()

    def _name(self) -> str:
        if self.cur.type != "NAME":
            raise AshlockSyntaxError(f"expected name, got {self.cur.type}", self.cur.line)
        return str(self._advance().value)

    # -- entry -------------------------------------------------------------
    def parse(self) -> nodes.Module:
        body = self._statements(("EOF",))
        self._expect("EOF")
        return nodes.Module(body=body)

    def _statements(self, terminators: tuple) -> List[nodes.Node]:
        stmts: List[nodes.Node] = []
        while self.cur.type not in terminators and self.cur.type != "EOF":
            stmts.append(self._statement())
        return stmts

    def _block(self) -> List[nodes.Node]:
        self._expect_op(":")
        self._expect("NEWLINE")
        self._expect("INDENT")
        body = self._statements(("DEDENT",))
        self._expect("DEDENT")
        if not body:
            raise AshlockSyntaxError("empty block", self.cur.line)
        return body

    # -- statements --------------------------------------------------------
    def _statement(self) -> nodes.Node:
        if self._at_kw("if"):
            return self._if()
        if self._at_kw("while"):
            return self._while()
        if self._at_kw("for"):
            return self._for()
        if self._at_kw("def"):
            return self._func()
        if self._at_kw("protect"):
            return self._protect()
        if self._at_kw("return"):
            return self._return()
        if self._at_kw("break"):
            line = self._advance().line
            self._expect("NEWLINE")
            return nodes.Break(line=line)
        if self._at_kw("continue"):
            line = self._advance().line
            self._expect("NEWLINE")
            return nodes.Continue(line=line)
        if self._at_kw("secret"):
            return self._secret_assignment()
        # general: parse an expression; if '=' follows, it's an assignment.
        line = self.cur.line
        expr = self._expr()
        if isinstance(expr, nodes.Name) and self._at_op(":"):
            self._advance()
            declared = self._type()
            self._expect_op("=")
            value = self._expr()
            self._expect("NEWLINE")
            return nodes.Assign(target=expr.ident, value=value, secret=False,
                                declared=declared, line=line)
        if self._at_op("="):
            self._advance()
            value = self._expr()
            self._expect("NEWLINE")
            if isinstance(expr, nodes.Name):
                return nodes.Assign(target=expr.ident, value=value, secret=False, line=line)
            if isinstance(expr, nodes.Subscript):
                return nodes.SetIndex(obj=expr.obj, index=expr.index, value=value, line=line)
            raise AshlockSyntaxError("invalid assignment target", line)
        self._expect("NEWLINE")
        return nodes.ExprStmt(value=expr, line=line)

    def _secret_assignment(self) -> nodes.Assign:
        line = self._advance().line  # 'secret'
        target = self._name()
        declared = None
        if self._at_op(":"):
            self._advance()
            declared = self._type()
        self._expect_op("=")
        value = self._expr()
        self._expect("NEWLINE")
        return nodes.Assign(target=target, value=value, secret=True, declared=declared, line=line)

    # -- type annotations --------------------------------------------------
    def _type(self) -> nodes.Node:
        line = self.cur.line
        if self._at_op("["):
            self._advance()
            elem = self._type()
            self._expect_op("]")
            return nodes.TypeList(elem=elem, line=line)
        if self._at_op("{"):
            self._advance()
            key = self._type()
            self._expect_op(":")
            val = self._type()
            self._expect_op("}")
            return nodes.TypeMap(key=key, value=val, line=line)
        return nodes.TypeRef(name=self._name(), line=line)

    def _return(self) -> nodes.Return:
        line = self._advance().line  # 'return'
        value: Optional[nodes.Node] = None
        if self.cur.type != "NEWLINE":
            value = self._expr()
        self._expect("NEWLINE")
        return nodes.Return(value=value, line=line)

    def _if(self) -> nodes.If:
        line = self._advance().line  # 'if'
        test = self._expr()
        body = self._block()
        orelse: List[nodes.Node] = []
        if self._at_kw("elif"):
            orelse = [self._if_from_elif()]
        elif self._at_kw("else"):
            self._advance()
            orelse = self._block()
        return nodes.If(test=test, body=body, orelse=orelse, line=line)

    def _if_from_elif(self) -> nodes.If:
        line = self._advance().line  # 'elif'
        test = self._expr()
        body = self._block()
        orelse: List[nodes.Node] = []
        if self._at_kw("elif"):
            orelse = [self._if_from_elif()]
        elif self._at_kw("else"):
            self._advance()
            orelse = self._block()
        return nodes.If(test=test, body=body, orelse=orelse, line=line)

    def _while(self) -> nodes.While:
        line = self._advance().line
        test = self._expr()
        body = self._block()
        return nodes.While(test=test, body=body, line=line)

    def _for(self) -> nodes.For:
        line = self._advance().line  # 'for'
        var = self._name()
        if not self._at_kw("in"):
            raise AshlockSyntaxError("expected 'in' in for-loop", self.cur.line)
        self._advance()
        iterable = self._expr()
        body = self._block()
        return nodes.For(var=var, iterable=iterable, body=body, line=line)

    def _func(self) -> nodes.FuncDef:
        line = self._advance().line  # 'def'
        name = self._name()
        self._expect_op("(")
        params: List[str] = []
        ptypes: List[object] = []

        def one_param() -> None:
            params.append(self._name())
            if self._at_op(":"):
                self._advance()
                ptypes.append(self._type())
            else:
                ptypes.append(None)

        if not self._at_op(")"):
            one_param()
            while self._at_op(","):
                self._advance()
                one_param()
        self._expect_op(")")
        ret_type = None
        if self._at_op("->"):
            self._advance()
            ret_type = self._type()
        body = self._block()
        return nodes.FuncDef(name=name, params=params, body=body, line=line,
                             param_types=ptypes, ret_type=ret_type)

    def _protect(self) -> nodes.Protect:
        line = self._advance().line  # 'protect'
        self._expect_op(":")
        self._expect("NEWLINE")
        self._expect("INDENT")
        rules: List[nodes.GuardRule] = []
        while self.cur.type != "DEDENT" and self.cur.type != "EOF":
            rules.append(self._guard_rule())
        self._expect("DEDENT")
        if not rules:
            raise AshlockSyntaxError("empty protect block", line)
        return nodes.Protect(rules=rules, line=line)

    def _guard_rule(self) -> nodes.GuardRule:
        if not self._at_kw("on"):
            raise AshlockSyntaxError("guard rule must start with 'on'", self.cur.line)
        line = self._advance().line
        trigger = self._name()
        self._expect_op(":")
        actions = [self._name()]
        while self._at_op(","):
            self._advance()
            actions.append(self._name())
        self._expect("NEWLINE")
        return nodes.GuardRule(trigger=trigger, actions=actions, line=line)

    # -- expressions (precedence climbing) --------------------------------
    def _expr(self) -> nodes.Node:
        return self._or()

    def _or(self) -> nodes.Node:
        node = self._and()
        while self._at_kw("or"):
            line = self._advance().line
            node = nodes.BinOp("or", node, self._and(), line)
        return node

    def _and(self) -> nodes.Node:
        node = self._not()
        while self._at_kw("and"):
            line = self._advance().line
            node = nodes.BinOp("and", node, self._not(), line)
        return node

    def _not(self) -> nodes.Node:
        if self._at_kw("not"):
            line = self._advance().line
            return nodes.UnaryOp("not", self._not(), line)
        return self._comparison()

    def _comparison(self) -> nodes.Node:
        node = self._additive()
        while True:
            if self.cur.type == "OP" and self.cur.value in _COMPARE:
                op = str(self._advance().value)
                node = nodes.BinOp(op, node, self._additive(), self.cur.line)
            elif self._at_kw("in"):
                self._advance()
                node = nodes.BinOp("in", node, self._additive(), self.cur.line)
            elif self._at_kw("not") and self._peek().type == "NAME" and self._peek().value == "in":
                self._advance()  # not
                self._advance()  # in
                node = nodes.BinOp("not in", node, self._additive(), self.cur.line)
            else:
                break
        return node

    def _additive(self) -> nodes.Node:
        node = self._multiplicative()
        while self._at_op("+") or self._at_op("-"):
            op = str(self._advance().value)
            node = nodes.BinOp(op, node, self._multiplicative(), self.cur.line)
        return node

    def _multiplicative(self) -> nodes.Node:
        node = self._unary()
        while self._at_op("*") or self._at_op("/") or self._at_op("%") or self._at_op("//"):
            op = str(self._advance().value)
            node = nodes.BinOp(op, node, self._unary(), self.cur.line)
        return node

    def _unary(self) -> nodes.Node:
        if self._at_op("-"):
            line = self._advance().line
            return nodes.UnaryOp("-", self._unary(), line)
        return self._power()

    def _power(self) -> nodes.Node:
        base = self._postfix()
        if self._at_op("**"):
            line = self._advance().line
            # right-associative: 2 ** 3 ** 2 == 2 ** (3 ** 2)
            return nodes.BinOp("**", base, self._unary(), line)
        return base

    def _postfix(self) -> nodes.Node:
        node = self._primary()
        while self._at_op("["):
            line = self._advance().line
            index = self._expr()
            self._expect_op("]")
            node = nodes.Subscript(obj=node, index=index, line=line)
        return node

    def _primary(self) -> nodes.Node:
        tok = self.cur
        if tok.type == "NUMBER":
            self._advance()
            return nodes.Num(float(tok.value), tok.line)
        if tok.type == "STRING":
            self._advance()
            return nodes.Str(str(tok.value), tok.line)
        if self._at_kw("true"):
            self._advance()
            return nodes.Bool(True, tok.line)
        if self._at_kw("false"):
            self._advance()
            return nodes.Bool(False, tok.line)
        if self._at_kw("null"):
            self._advance()
            return nodes.Null(tok.line)
        if self._at_op("("):
            self._advance()
            node = self._expr()
            self._expect_op(")")
            return node
        if self._at_op("["):
            return self._list_literal()
        if self._at_op("{"):
            return self._map_literal()
        if tok.type == "NAME":
            if tok.value in _KEYWORDS:
                raise AshlockSyntaxError(f"unexpected keyword {tok.value!r}", tok.line)
            self._advance()
            if self._at_op("("):  # function call
                self._advance()
                args: List[nodes.Node] = []
                if not self._at_op(")"):
                    args.append(self._expr())
                    while self._at_op(","):
                        self._advance()
                        args.append(self._expr())
                self._expect_op(")")
                return nodes.Call(func=str(tok.value), args=args, line=tok.line)
            return nodes.Name(str(tok.value), tok.line)
        raise AshlockSyntaxError(f"unexpected token {tok.type} {tok.value!r}", tok.line)

    def _list_literal(self) -> nodes.ListLit:
        line = self._advance().line  # '['
        elements: List[nodes.Node] = []
        if not self._at_op("]"):
            elements.append(self._expr())
            while self._at_op(","):
                self._advance()
                if self._at_op("]"):  # allow trailing comma
                    break
                elements.append(self._expr())
        self._expect_op("]")
        return nodes.ListLit(elements=elements, line=line)

    def _map_literal(self) -> nodes.MapLit:
        line = self._advance().line  # '{'
        pairs: List[tuple] = []
        if not self._at_op("}"):
            pairs.append(self._map_pair())
            while self._at_op(","):
                self._advance()
                if self._at_op("}"):
                    break
                pairs.append(self._map_pair())
        self._expect_op("}")
        return nodes.MapLit(pairs=pairs, line=line)

    def _map_pair(self) -> tuple:
        key = self._expr()
        self._expect_op(":")
        value = self._expr()
        return (key, value)


def parse(source: str) -> nodes.Module:
    return Parser(tokenize(source)).parse()
