"""Tokenizer for Ashlock source (``.cdr``).

Python-like: indentation defines blocks, ``#`` starts a comment, strings use
single or double quotes. Emits INDENT/DEDENT/NEWLINE structural tokens so the
parser can stay simple.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional

from .errors import AshlockSyntaxError

_TWO_CHAR_OPS = {"==", "!=", "<=", ">=", "**", "//", "->"}
_ONE_CHAR_OPS = set("+-*/%()[]{},:=.<>")


@dataclass
class Token:
    type: str          # NAME NUMBER STRING OP NEWLINE INDENT DEDENT EOF
    value: object
    line: int


def tokenize(source: str) -> List[Token]:
    tokens: List[Token] = []
    indent_stack = [0]
    lines = source.splitlines()

    for lineno, raw in enumerate(lines, start=1):
        # Determine indentation; reject tabs to avoid ambiguity.
        stripped = raw.lstrip(" ")
        indent = len(raw) - len(stripped)
        if "\t" in raw[:indent]:
            raise AshlockSyntaxError("tabs are not allowed for indentation", lineno)

        # Skip blank lines and full-line comments (no structural tokens).
        if stripped == "" or stripped.startswith("#"):
            continue

        # Emit INDENT / DEDENT relative to the indentation stack.
        if indent > indent_stack[-1]:
            indent_stack.append(indent)
            tokens.append(Token("INDENT", indent, lineno))
        else:
            while indent < indent_stack[-1]:
                indent_stack.pop()
                tokens.append(Token("DEDENT", indent, lineno))
            if indent != indent_stack[-1]:
                raise AshlockSyntaxError("inconsistent indentation", lineno)

        _tokenize_content(stripped, lineno, tokens)
        tokens.append(Token("NEWLINE", None, lineno))

    # Close any open blocks at EOF.
    while indent_stack[-1] > 0:
        indent_stack.pop()
        tokens.append(Token("DEDENT", 0, len(lines) + 1))
    tokens.append(Token("EOF", None, len(lines) + 1))
    return tokens


def _tokenize_content(text: str, lineno: int, out: List[Token]) -> None:
    i = 0
    n = len(text)
    while i < n:
        c = text[i]

        if c == " ":
            i += 1
            continue
        if c == "#":  # inline comment: ignore the rest of the line
            break

        # strings
        if c in "\"'":
            value, i = _read_string(text, i, lineno)
            out.append(Token("STRING", value, lineno))
            continue

        # numbers
        if c.isdigit() or (c == "." and i + 1 < n and text[i + 1].isdigit()):
            value, i = _read_number(text, i, lineno)
            out.append(Token("NUMBER", value, lineno))
            continue

        # identifiers / keywords
        if c.isalpha() or c == "_":
            j = i
            while j < n and (text[j].isalnum() or text[j] == "_"):
                j += 1
            out.append(Token("NAME", text[i:j], lineno))
            i = j
            continue

        # two-char then one-char operators
        two = text[i : i + 2]
        if two in _TWO_CHAR_OPS:
            out.append(Token("OP", two, lineno))
            i += 2
            continue
        if c in _ONE_CHAR_OPS:
            out.append(Token("OP", c, lineno))
            i += 1
            continue

        raise AshlockSyntaxError(f"unexpected character {c!r}", lineno)


def _read_string(text: str, i: int, lineno: int) -> tuple[str, int]:
    quote = text[i]
    i += 1
    buf: List[str] = []
    n = len(text)
    while i < n and text[i] != quote:
        ch = text[i]
        if ch == "\\":
            i += 1
            if i >= n:
                break
            esc = text[i]
            buf.append({"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"'}.get(esc, esc))
        else:
            buf.append(ch)
        i += 1
    if i >= n or text[i] != quote:
        raise AshlockSyntaxError("unterminated string", lineno)
    return "".join(buf), i + 1


def _read_number(text: str, i: int, lineno: int) -> tuple[float, int]:
    j = i
    n = len(text)
    seen_dot = False
    while j < n and (text[j].isdigit() or text[j] == "."):
        if text[j] == ".":
            if seen_dot:
                break
            seen_dot = True
        j += 1
    return float(text[i:j]), j
