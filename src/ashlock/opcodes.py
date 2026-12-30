"""Canonical instruction set for the Ashlock stack VM.

These integers are the *canonical* opcodes the compiler emits. At packaging
time the metamorphic engine remaps them through a random per-build permutation,
so the bytes on disk never use these values directly - two builds of the same
program encode their instructions differently. The VM un-permutes at load.
"""

from __future__ import annotations

import enum


class Op(enum.IntEnum):
    # stack / vars
    PUSH_CONST = 1    # arg: const index
    LOAD = 2          # arg: name index
    STORE = 3         # arg: name index
    STORE_SECRET = 4  # arg: name index (wrap value as a secret)
    POP = 5

    # arithmetic
    ADD = 10
    SUB = 11
    MUL = 12
    DIV = 13
    MOD = 14
    NEG = 15
    POW = 16
    FLOORDIV = 17

    # comparison
    EQ = 20
    NE = 21
    LT = 22
    LE = 23
    GT = 24
    GE = 25
    NOT = 26

    # control flow (arg: absolute instruction index within the code object)
    JUMP = 30
    JUMP_IF_FALSE = 31

    # calls
    CALL = 40         # arg: argument count; stack: [funcname, a1..aN]
    RET = 41

    # collections
    BUILD_LIST = 60   # arg: element count
    BUILD_MAP = 61    # arg: pair count
    INDEX = 62        # stack: obj, idx -> obj[idx]
    SET_INDEX = 63    # stack: obj, idx, value -> obj[idx] = value
    CONTAINS = 64     # stack: item, container -> bool
    MAKE_ITER = 65    # normalise top into an indexable sequence (map -> keys)

    # builtins / misc
    PRINT = 50        # arg: argument count (space-joined)
    HALT = 51


# Short-circuit boolean ops (and/or) are lowered to jumps by the compiler, so
# they need no dedicated opcode.

ALL_OPS = tuple(int(o) for o in Op)
