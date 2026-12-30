"""Gradual type checker tests."""

import pytest

from ashlock.errors import AshlockTypeError
from ashlock.typecheck import check_source


def ok(src):
    check_source(src)  # must not raise


def bad(src):
    with pytest.raises(AshlockTypeError):
        check_source(src)


# -- gradual: untyped code is always fine ----------------------------------
def test_untyped_passes():
    ok("x = 5\ny = x + 1\nprint(y)\n")
    ok("def f(a, b):\n    return a + b\nprint(f(1, 2))\n")
    # unannotated params are `any`, so even a dubious call is allowed
    ok("def f(a):\n    return a - 1\nf(\"not a number\")\n")


# -- well-typed annotated code ---------------------------------------------
def test_typed_ok():
    ok("def add(a: num, b: num) -> num:\n    return a + b\ntotal: num = add(1, 2)\nprint(total)\n")
    ok("def greet(name: str) -> str:\n    return \"hi \" + name\nprint(greet(\"al\"))\n")
    ok("xs: [num] = [1, 2, 3]\nfor v in xs:\n    print(v)\n")
    ok("def f(a: int, b: float) -> num:\n    return a + b\n")  # int/float both num


# -- caught mismatches ------------------------------------------------------
def test_return_type_mismatch():
    bad("def f() -> num:\n    return \"x\"\n")


def test_assign_annotation_mismatch():
    bad("x: str = 5\n")


def test_bad_arithmetic():
    bad("y = \"a\" - 1\n")
    bad("z: num = 3\nw = z + \"x\" - 1\n")  # (z + "x") is str, then str - 1


def test_bad_comparison():
    bad('print("a" < 1)\n')


def test_arg_type_mismatch():
    bad("def f(a: num) -> num:\n    return a\nf(\"x\")\n")


def test_arg_count_mismatch():
    bad("def f(a: num) -> num:\n    return a\nf(1, 2)\n")


def test_unknown_type_name():
    bad("x: frobnicate = 1\n")


def test_not_iterable():
    bad("for i in 5:\n    print(i)\n")


def test_list_plus_num():
    bad("y = [1, 2] + 3\n")


def test_len_on_num():
    bad("print(len(5))\n")


# -- the shipped examples type-check (they are untyped -> all `any`) --------
def test_examples_typecheck():
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent
    for name in ("demo.cdr", "inventory.cdr"):
        ok((root / "examples" / name).read_text(encoding="utf-8"))
