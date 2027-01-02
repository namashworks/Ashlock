"""Cross-runtime semantic contract tests.

These pin the behaviours an external audit found diverging between the Python
runtimes and the native runtime: clean errors on divide/modulo by zero, and
structural list equality. Variables are used (not literals) so the compiler
does not constant-fold the operation away before it runs.
"""

import pytest

from ashlock import compile_source, run_program
from ashlock import package as pkg
from ashlock.config import Policy
from ashlock.errors import AshlockRuntimeError
from ashlock.irgen import compile_ir
from ashlock.irvm import run_program as run_ir


def run_stack(source):
    program = compile_source(source)
    policy = Policy(triggers=[], on_break=["log"], integrity_bound=False)
    run_program(pkg._program_to_dict(program), policy)


# -- clean errors on zero divisors (both Python paths) ---------------------
def test_stack_division_by_zero_is_clean_error():
    with pytest.raises(AshlockRuntimeError):
        run_stack("z = 0\nprint(5 / z)\n")


def test_stack_modulo_by_zero_is_clean_error():
    with pytest.raises(AshlockRuntimeError):
        run_stack("z = 0\nprint(5 % z)\n")


def test_stack_floor_division_by_zero_is_clean_error():
    with pytest.raises(AshlockRuntimeError):
        run_stack("z = 0\nprint(5 // z)\n")


def test_reference_ir_modulo_by_zero_is_clean_error():
    with pytest.raises(AshlockRuntimeError):
        run_ir(compile_ir("z = 0\nprint(5 % z)\n"))


# -- int() text format (canonical, shared with the native runtime) ---------
def test_int_accepts_ascii_digits_and_underscores(capsys):
    run_stack('print(int("42"))\nprint(int("  -7 "))\nprint(int("1_000"))\n')
    assert capsys.readouterr().out.splitlines() == ["42", "-7", "1000"]


@pytest.mark.parametrize("bad", ["", "  ", "+", "_1", "1_", "1__0", "1.0", "0x10", "１２", "12a"])
def test_int_rejects_noncanonical(bad):
    esc = bad.replace("\\", "\\\\").replace('"', '\\"')
    with pytest.raises(AshlockRuntimeError):
        run_stack(f'print(int("{esc}"))\n')


# -- structural list equality ----------------------------------------------
def test_stack_list_equality_is_structural(capsys):
    run_stack("print([1, 2] == [1, 2])\nprint([1, 2] == [1, 3])\n")
    assert capsys.readouterr().out.splitlines() == ["true", "false"]


def test_stack_nested_list_equality(capsys):
    run_stack("print([[1], 2] == [[1], 2])\n")
    assert capsys.readouterr().out.splitlines() == ["true"]
