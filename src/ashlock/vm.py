"""The Ashlock stack virtual machine: executes a decrypted program.

Lightweight by design - a small stack machine, a handful of dicts, no heavy
frameworks - so it is cheap to embed and light on memory/energy, which is a
stated goal. It enforces the compiled :class:`Policy`:

  * arms the configured detection triggers,
  * runs the ``on_break`` response when a trigger fires (wipe/corrupt/halt),
  * zeroizes secrets when the task finishes (``ephemeral``),
  * consumes the artifact after one run (``one_time``).

If this file is modified, the integrity-bound key derived in
:mod:`ashlock.package` no longer matches and the program will not decrypt - so
this VM is part of the guard surface, not just its executor.
"""

from __future__ import annotations

import re
import sys
from typing import Dict, List, Optional

from .config import Policy
from .errors import AshlockRuntimeError, TamperBreak
from .opcodes import Op
from .runtime.detectors import (
    DebuggerTrigger,
    ReverseEngineeringToolTrigger,
    TraceTrigger,
)
from .runtime.secrets import SecureBytes


class SecretValue:
    """A sensitive value living in a wipeable buffer.

    Created by ``secret x = ...``. Revealed transiently when the program
    actually uses it; wiped by a break response or on task completion.
    """

    __slots__ = ("_buf",)

    def __init__(self, raw: str):
        self._buf = SecureBytes(raw.encode("utf-8"), label="ashlock-secret")

    def reveal(self) -> str:
        if self._buf.wiped:
            raise TamperBreak("secret accessed after wipe")
        with self._buf.unlock() as raw:
            return bytes(raw).decode("utf-8", "replace")

    def wipe(self) -> None:
        self._buf.wipe()

    def __repr__(self) -> str:  # never leak the plaintext
        return "<secret>"


def _reveal(v: object) -> object:
    return v.reveal() if isinstance(v, SecretValue) else v


def _truthy(v: object) -> bool:
    v = _reveal(v)
    if v is None or v is False:
        return False
    if v is True:
        return True
    if isinstance(v, float):
        return v != 0.0
    if isinstance(v, str):
        return len(v) > 0
    return bool(v)


class _Frame:
    __slots__ = ("code", "ip", "locals", "stack")

    def __init__(self, code: dict, local_vars: Dict[str, object]):
        self.code = code
        self.ip = 0
        self.locals = local_vars
        self.stack: List[object] = []


class VM:
    def __init__(self, program: dict, policy: Policy, *, artifact_path: Optional[str] = None,
                 config_path: Optional[str] = None, check_every_jump: bool = True,
                 scorch_hook=None, consume_hook=None):
        self.program = program
        self.policy = policy
        self.artifact_path = artifact_path
        self.config_path = config_path
        self.check_every_jump = check_every_jump
        self.globals: Dict[str, object] = {}
        self._secrets: List[SecretValue] = []
        self._broken = False
        self._triggers = self._arm()
        # Optional sinks for the destructive actions. When set (e.g. by the
        # simulator) they replace the real on-disk scorch/consume so behaviour
        # can be observed without touching any file; left None, the real
        # package functions run. This is a plain dependency-injection seam, not
        # a global patch.
        self._scorch_hook = scorch_hook
        self._consume_hook = consume_hook

    # -- trigger setup -----------------------------------------------------
    def _arm(self) -> list:
        triggers = []
        t = set(self.policy.triggers)
        if "debugger" in t:
            triggers.append(DebuggerTrigger())
            triggers.append(TraceTrigger())
        if "retool" in t:
            triggers.append(ReverseEngineeringToolTrigger())
        if "timing" in t:
            triggers.append(TraceTrigger())
        return triggers

    def _check_triggers(self) -> None:
        for trig in self._triggers:
            try:
                threat = trig.check()
            except Exception:
                continue
            if threat is not None:
                self._break(threat)

    # -- break handling ----------------------------------------------------
    def _break(self, threat) -> None:
        abort = False
        for action in self.policy.on_break:
            if action == "log":
                print(f"[ashlock] BREAK: {threat}", file=sys.stderr)
            elif action == "wipe":
                self._wipe_secrets()
            elif action == "corrupt":
                self._wipe_secrets()
                self.globals.clear()
                abort = True
            elif action == "scorch":
                # Destroy everything at rest: secrets, in-memory program, and
                # the on-disk artifact + config. Attacker is left with gibberish.
                from .package import scorch_file

                scorch = self._scorch_hook or scorch_file
                self._wipe_secrets()
                self.globals.clear()
                self.program = {}
                scorch(self.artifact_path)
                scorch(self.config_path)
                abort = True
            elif action in ("halt", "raise"):
                self._wipe_secrets()
                abort = True
        self._broken = True
        if abort:
            raise TamperBreak(f"tamper response triggered by {getattr(threat, 'source', 'trigger')}")

    def _wipe_secrets(self) -> None:
        for s in self._secrets:
            s.wipe()

    # -- execution ---------------------------------------------------------
    def run(self) -> None:
        self._check_triggers()  # pre-flight
        main = _Frame(self.program["main"], self.globals)
        self._run_frame(main)
        if self.policy.ephemeral:
            self._wipe_secrets()
        if self.policy.one_time and self.artifact_path:
            from .package import consume_artifact

            consume = self._consume_hook or consume_artifact
            consume(self.artifact_path)

    def _run_frame(self, frame: _Frame) -> object:
        code = frame.code
        instrs = code["instrs"]
        consts = code["consts"]
        names = code["names"]
        stack = frame.stack
        n = len(instrs)

        while frame.ip < n:
            op, arg = instrs[frame.ip]
            frame.ip += 1
            op = Op(op)

            if op is Op.PUSH_CONST:
                stack.append(consts[arg])
            elif op is Op.LOAD:
                name = names[arg]
                if name in frame.locals:
                    stack.append(frame.locals[name])
                elif name in self.globals:
                    stack.append(self.globals[name])
                else:
                    raise AshlockRuntimeError(f"undefined variable {name!r}")
            elif op is Op.STORE:
                frame.locals[names[arg]] = stack.pop()
            elif op is Op.STORE_SECRET:
                val = _reveal(stack.pop())
                sv = SecretValue(str(val))
                self._secrets.append(sv)
                frame.locals[names[arg]] = sv
            elif op is Op.POP:
                stack.pop()

            elif op is Op.ADD:
                self._add(stack)
            elif op is Op.SUB:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(self._num(a) - self._num(b))
            elif op is Op.MUL:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(self._num(a) * self._num(b))
            elif op is Op.DIV:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                if self._num(b) == 0.0:
                    raise AshlockRuntimeError("division by zero")
                stack.append(self._num(a) / self._num(b))
            elif op is Op.MOD:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                if self._num(b) == 0.0:
                    raise AshlockRuntimeError("modulo by zero")
                stack.append(self._num(a) % self._num(b))
            elif op is Op.NEG:
                stack.append(-self._num(_reveal(stack.pop())))
            elif op is Op.POW:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(self._num(a) ** self._num(b))
            elif op is Op.FLOORDIV:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                if self._num(b) == 0.0:
                    raise AshlockRuntimeError("division by zero")
                stack.append(float(self._num(a) // self._num(b)))

            elif op is Op.EQ:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(a == b)
            elif op is Op.NE:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(a != b)
            elif op is Op.LT:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(a < b)
            elif op is Op.LE:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(a <= b)
            elif op is Op.GT:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(a > b)
            elif op is Op.GE:
                b, a = _reveal(stack.pop()), _reveal(stack.pop())
                stack.append(a >= b)
            elif op is Op.NOT:
                stack.append(not _truthy(stack.pop()))

            elif op is Op.JUMP:
                if self.check_every_jump and arg < frame.ip:
                    self._check_triggers()
                frame.ip = arg
            elif op is Op.JUMP_IF_FALSE:
                cond = stack.pop()
                if not _truthy(cond):
                    frame.ip = arg

            elif op is Op.CALL:
                self._call(stack, arg)
            elif op is Op.RET:
                return stack.pop()

            elif op is Op.BUILD_LIST:
                items = [stack.pop() for _ in range(arg)][::-1]
                stack.append(items)
            elif op is Op.BUILD_MAP:
                pairs = {}
                tmp = [stack.pop() for _ in range(2 * arg)][::-1]
                for k in range(0, len(tmp), 2):
                    pairs[self._key(_reveal(tmp[k]))] = tmp[k + 1]
                stack.append(pairs)
            elif op is Op.INDEX:
                idx = _reveal(stack.pop())
                obj = _reveal(stack.pop())
                stack.append(self._index(obj, idx))
            elif op is Op.SET_INDEX:
                value = stack.pop()
                idx = _reveal(stack.pop())
                obj = _reveal(stack.pop())
                self._set_index(obj, idx, value)
            elif op is Op.CONTAINS:
                container = _reveal(stack.pop())
                item = _reveal(stack.pop())
                stack.append(self._contains(item, container))
            elif op is Op.MAKE_ITER:
                obj = _reveal(stack.pop())
                if isinstance(obj, dict):
                    stack.append(list(obj.keys()))
                else:
                    stack.append(obj)

            elif op is Op.PRINT:
                vals = [self._display(_reveal(stack.pop())) for _ in range(arg)][::-1]
                print(" ".join(vals))
            elif op is Op.HALT:
                return None
            else:  # pragma: no cover
                raise AshlockRuntimeError(f"illegal opcode {op}")

        return None

    # -- helpers -----------------------------------------------------------
    def _call(self, stack: List[object], argc: int) -> None:
        self._check_triggers()  # calls are a cheap, natural checkpoint
        args = [stack.pop() for _ in range(argc)][::-1]
        fname = _reveal(stack.pop())
        fn = self.program["functions"].get(fname)
        if fn is not None:
            params = fn["params"]
            if len(params) != argc:
                raise AshlockRuntimeError(f"{fname}() expects {len(params)} args, got {argc}")
            result = self._run_frame(_Frame(fn, dict(zip(params, args))))
            stack.append(result)
            return
        if fname in _BUILTINS:
            stack.append(_BUILTINS[fname]([_reveal(a) for a in args]))
            return
        raise AshlockRuntimeError(f"call to undefined function {fname!r}")

    # -- collection helpers ------------------------------------------------
    @staticmethod
    def _key(k: object) -> object:
        # Map keys: normalise so 1 and 1.0 behave the same; keep strings/bools.
        if isinstance(k, float) and k.is_integer():
            return int(k)
        return k

    def _index(self, obj: object, idx: object) -> object:
        if isinstance(obj, (list, str)):
            i = int(self._num(idx))
            if i < 0:
                i += len(obj)
            if not 0 <= i < len(obj):
                raise AshlockRuntimeError("index out of range")
            return obj[i]
        if isinstance(obj, dict):
            key = self._key(idx)
            if key not in obj:
                raise AshlockRuntimeError(f"key not found: {idx!r}")
            return obj[key]
        raise AshlockRuntimeError(f"cannot index {type(obj).__name__}")

    def _set_index(self, obj: object, idx: object, value: object) -> None:
        if isinstance(obj, list):
            i = int(self._num(idx))
            if i < 0:
                i += len(obj)
            if not 0 <= i < len(obj):
                raise AshlockRuntimeError("index out of range")
            obj[i] = value
        elif isinstance(obj, dict):
            obj[self._key(idx)] = value
        else:
            raise AshlockRuntimeError(f"cannot assign into {type(obj).__name__}")

    def _contains(self, item: object, container: object) -> bool:
        if isinstance(container, dict):
            return self._key(item) in container
        if isinstance(container, str):
            return self._display(item) in container
        if isinstance(container, list):
            return any(item == _reveal(x) for x in container)
        raise AshlockRuntimeError(f"'in' not supported on {type(container).__name__}")

    def _add(self, stack: List[object]) -> None:
        b, a = _reveal(stack.pop()), _reveal(stack.pop())
        if isinstance(a, list) and isinstance(b, list):
            stack.append(a + b)
        elif isinstance(a, str) or isinstance(b, str):
            stack.append(self._display(a) + self._display(b))
        else:
            stack.append(self._num(a) + self._num(b))

    @staticmethod
    def _num(v: object) -> float:
        if isinstance(v, bool):
            return 1.0 if v else 0.0
        if isinstance(v, (int, float)):
            return float(v)
        raise AshlockRuntimeError(f"expected a number, got {type(v).__name__}")

    @classmethod
    def _display(cls, v: object, nested: bool = False) -> str:
        v = _reveal(v)
        if v is None:
            return "null"
        if v is True:
            return "true"
        if v is False:
            return "false"
        if isinstance(v, float):
            return str(int(v)) if v.is_integer() else str(v)
        if isinstance(v, int):
            return str(v)
        if isinstance(v, str):
            return '"' + v + '"' if nested else v
        if isinstance(v, list):
            return "[" + ", ".join(cls._display(e, nested=True) for e in v) + "]"
        if isinstance(v, dict):
            inner = ", ".join(
                f"{cls._display(k, nested=True)}: {cls._display(val, nested=True)}"
                for k, val in v.items()
            )
            return "{" + inner + "}"
        return str(v)


# --------------------------------------------------------------------------
# built-in functions (resolved by CALL when no user function matches)
# --------------------------------------------------------------------------
def _as_num(v: object) -> float:
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if isinstance(v, (int, float)):
        return float(v)
    raise AshlockRuntimeError(f"expected a number, got {type(v).__name__}")


def _bi_len(args: List[object]) -> float:
    (x,) = args
    if isinstance(x, (str, list, dict)):
        return float(len(x))
    raise AshlockRuntimeError(f"len() not supported on {type(x).__name__}")


def _bi_str(args: List[object]) -> str:
    return VM._display(args[0])


# Canonical int() text format, identical in the native runtime (main.rs
# parse_int_text): ASCII digits with an optional single sign and single
# underscores between digits. Unicode / full-width digits are rejected, so the
# stack VM, the IR interpreter and ashlock-rt all parse the same strings.
_INT_TEXT_RE = re.compile(r"^[+-]?[0-9]+(?:_[0-9]+)*$")


def _parse_int_text(s: str) -> int:
    t = s.strip()
    if not _INT_TEXT_RE.match(t):
        raise AshlockRuntimeError(f"int(): invalid literal {s!r}")
    return int(t.replace("_", ""))


def _bi_int(args: List[object]) -> float:
    x = args[0]
    if isinstance(x, str):
        return float(_parse_int_text(x))
    return float(int(_as_num(x)))


def _bi_abs(args: List[object]) -> float:
    return abs(_as_num(args[0]))


def _bi_min(args: List[object]) -> object:
    vals = args[0] if len(args) == 1 and isinstance(args[0], list) else args
    if not vals:
        raise AshlockRuntimeError("min() of empty sequence")
    return min(vals, key=_as_num)


def _bi_max(args: List[object]) -> object:
    vals = args[0] if len(args) == 1 and isinstance(args[0], list) else args
    if not vals:
        raise AshlockRuntimeError("max() of empty sequence")
    return max(vals, key=_as_num)


def _bi_range(args: List[object]) -> list:
    nums = [int(_as_num(a)) for a in args]
    if len(nums) == 1:
        rng = range(nums[0])
    elif len(nums) == 2:
        rng = range(nums[0], nums[1])
    elif len(nums) == 3:
        if nums[2] == 0:
            raise AshlockRuntimeError("range() step must not be zero")
        rng = range(nums[0], nums[1], nums[2])
    else:
        raise AshlockRuntimeError("range() takes 1 to 3 arguments")
    return [float(i) for i in rng]


_BUILTINS = {
    "len": _bi_len,
    "str": _bi_str,
    "int": _bi_int,
    "abs": _bi_abs,
    "min": _bi_min,
    "max": _bi_max,
    "range": _bi_range,
}


def run_program(program: dict, policy: Policy, *, artifact_path: Optional[str] = None,
                config_path: Optional[str] = None) -> None:
    VM(program, policy, artifact_path=artifact_path, config_path=config_path).run()
