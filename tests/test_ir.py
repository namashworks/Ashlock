"""IR backend parity: the IR interpreter must match the stack VM, program
for program. This validates irgen + the IR spec and locks the contract the
Rust runtime implements.
"""

import pytest

from ashlock import compile_source
from ashlock import package as pkg
from ashlock.config import Policy
from ashlock.irgen import compile_ir
from ashlock.irvm import run_program as run_ir
from ashlock.vm import run_program as run_stack

PROGRAMS = [
    'print(2 + 3 * 4)\nprint(10 / 4)\nprint(10 % 3)\nprint(2 ** 10)\nprint(7 // 2)\n',
    'print("a" + "b" + "c")\nprint("n=" + 5)\nprint(-3)\n',
    (
        "def g(x):\n"
        "    if x > 5:\n"
        "        return \"big\"\n"
        "    elif x > 2:\n"
        "        return \"mid\"\n"
        "    else:\n"
        "        return \"small\"\n"
        "print(g(9))\nprint(g(3))\nprint(g(1))\n"
    ),
    "i = 0\nwhile i < 3:\n    print(i)\n    i = i + 1\n",
    (
        "for i in range(10):\n"
        "    if i == 2:\n"
        "        continue\n"
        "    if i == 5:\n"
        "        break\n"
        "    print(i)\n"
    ),
    (
        "def fact(n):\n"
        "    if n <= 1:\n"
        "        return 1\n"
        "    return n * fact(n - 1)\n"
        "print(fact(6))\n"
    ),
    "xs = [1, 2, 3]\nxs[0] = 9\nprint(xs)\nprint(xs[-1])\nprint(len(xs))\n",
    "a = [1, 2]\nb = [3]\nprint(a + b)\n",
    "s = 0\nfor x in [4, 2, 8]:\n    s = s + x\nprint(s)\nprint(min([4,2,8]), max([4,2,8]))\n",
    'print(abs(-3))\nprint(str(5) + "!")\nprint(int("12") + 1)\n',
    "print(true and false)\nprint(true or false)\nprint(not true)\n",
    'for c in "ab":\n    print(c)\n',
]


def _stack_out(src, capsys):
    run_stack(pkg._program_to_dict(compile_source(src)),
              Policy(triggers=[], on_break=["log"], integrity_bound=False))
    return capsys.readouterr().out


def _ir_out(src, capsys):
    run_ir(compile_ir(src))
    return capsys.readouterr().out


@pytest.mark.parametrize("src", PROGRAMS)
def test_ir_matches_stack_vm(src, capsys):
    expected = _stack_out(src, capsys)
    got = _ir_out(src, capsys)
    assert got == expected, f"IR output diverged for:\n{src}"


def test_ir_package_roundtrip():
    import os
    from ashlock.ir import emit_text
    from ashlock.package import build_ir_package, load_ir_text
    from ashlock.errors import TamperBreak

    text = emit_text(compile_ir("print(1 + 2)\n"))
    policy = Policy(triggers=[], on_break=["halt"], integrity_bound=False)
    blob = build_ir_package(text, policy)
    got, pol = load_ir_text(blob)
    assert got == text

    # external key: no key -> refuse; correct key -> ok
    raw = os.urandom(32)
    blob2 = build_ir_package(text, policy, external_key=raw)
    with pytest.raises(TamperBreak):
        load_ir_text(blob2)
    assert load_ir_text(blob2, external_key=raw)[0] == text


def test_ir_package_config_bound():
    from ashlock.ir import emit_text
    from ashlock.package import build_ir_package, load_ir_text
    from ashlock.errors import TamperBreak

    text = emit_text(compile_ir("print(1)\n"))
    cfg = b'{"triggers":["integrity"]}'
    blob = build_ir_package(text, Policy(triggers=["integrity"], on_break=["halt"],
                                         integrity_bound=False), config_bytes=cfg)
    with pytest.raises(TamperBreak):
        load_ir_text(blob)                       # missing config
    with pytest.raises(TamperBreak):
        load_ir_text(blob, config_bytes=cfg + b"x")  # altered config
    assert load_ir_text(blob, config_bytes=cfg)[0] == text


def test_backend_tag_mismatch_refused():
    from ashlock.ir import emit_text
    from ashlock.package import build_ir_package, build_package, load_ir_text, load_package
    from ashlock.errors import TamperBreak

    ir_blob = build_ir_package(emit_text(compile_ir("print(1)\n")),
                               Policy(triggers=[], on_break=["halt"], integrity_bound=False))
    with pytest.raises(TamperBreak):
        load_package(ir_blob)                    # stack loader on IR artifact

    stack_blob = build_package(compile_source("print(1)\n"),
                               Policy(triggers=[], on_break=["halt"], integrity_bound=False))
    with pytest.raises(TamperBreak):
        load_ir_text(stack_blob)                 # IR loader on stack artifact


def test_ir_rejects_unsupported_features():
    from ashlock.errors import CompileError

    for src in ('secret k = "x"\n', 'm = {"a": 1}\n', 'print(1 in [1,2])\n'):
        with pytest.raises(CompileError):
            compile_ir(src)
