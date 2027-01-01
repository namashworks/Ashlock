"""Command-line interface: ``ashlock build | run | dev | inspect | keygen``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .compiler import compile_source
from .config import BuildConfig, Policy
from .errors import AshlockError, TamperBreak
from .keys import KeyRef
from .package import build_package, load_package
from .typecheck import check_source
from .vm import run_program


def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


def _keyref_from_args(args: argparse.Namespace) -> KeyRef:
    if args.key_env:
        return KeyRef(provider="env", locator=args.key_env)
    if args.key_file:
        return KeyRef(provider="file", locator=args.key_file)
    if args.key_cmd:
        return KeyRef(provider="command", locator=args.key_cmd)
    if args.key_url:
        return KeyRef(provider="remote", locator=args.key_url,
                      auth_env=args.key_auth_env, allow_insecure=args.key_insecure)
    return KeyRef()  # embedded


def cmd_build(args: argparse.Namespace) -> int:
    config_bytes = None
    if args.source.endswith(".json"):
        cfg = BuildConfig.load(args.source)
        source = _read(cfg.entry)
        policy, output = cfg.policy, cfg.output
        key_ref = cfg.key_ref or _keyref_from_args(args)
        if cfg.bind_config or args.bind_config:
            with open(args.source, "rb") as fh:
                config_bytes = fh.read()
    else:
        key_ref = _keyref_from_args(args)
        policy = Policy(
            triggers=args.triggers.split(",") if args.triggers else ["debugger", "integrity"],
            on_break=args.on_break.split(",") if args.on_break else ["corrupt", "halt"],
            ephemeral=args.ephemeral,
            one_time=args.one_time,
            integrity_bound=not args.no_integrity,
            node_lock=args.node_lock,
        )
        policy.validate()
        source = _read(args.source)
        output = args.output or (args.source.rsplit(".", 1)[0] + ".cby")

    if not args.no_typecheck:
        check_source(source)
    program = compile_source(source)
    # If building straight from source with no explicit --triggers, let an
    # in-source `protect:` block drive the policy.
    if not args.source.endswith(".json") and not args.triggers and program.protect:
        trigs: List[str] = []
        acts: List[str] = []
        for trig, actions in program.protect:
            if trig not in trigs:
                trigs.append(trig)
            for a in actions:
                if a not in acts:
                    acts.append(a)
        if trigs:
            policy.triggers = trigs
        if acts:
            policy.on_break = acts
        policy.validate()

    blob = build_package(program, policy, key_ref=key_ref, config_bytes=config_bytes)
    with open(output, "wb") as fh:
        fh.write(blob)
    print(f"built {output}  ({len(blob)} bytes, key={key_ref.provider}, "
          f"config_bound={config_bytes is not None}, policy: "
          f"triggers={policy.triggers} on_break={policy.on_break} "
          f"ephemeral={policy.ephemeral} one_time={policy.one_time})")
    if key_ref.provider not in ("embedded",):
        print(f"  note: key is external ({key_ref.provider}); the artifact alone "
              f"cannot be decrypted without it.")
    if config_bytes is not None:
        print("  note: config-bound; run with --config <file>. Editing either "
              "file makes the artifact refuse to decrypt.")
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    import base64
    import os

    key = os.urandom(32)
    if args.hex:
        out = key.hex()
    elif args.raw:
        out = None
    else:
        out = base64.b64encode(key).decode()
    if args.output:
        with open(args.output, "wb") as fh:
            fh.write(key if args.raw else out.encode())
        print(f"wrote 256-bit key to {args.output} "
              f"({'raw' if args.raw else 'hex' if args.hex else 'base64'})")
    else:
        if args.raw:
            sys.stdout.buffer.write(key)
        else:
            print(out)
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    with open(args.artifact, "rb") as fh:
        blob = fh.read()
    config_bytes = None
    if args.config:
        with open(args.config, "rb") as fh:
            config_bytes = fh.read()
    try:
        program, policy = load_package(blob, config_bytes=config_bytes)
    except TamperBreak as exc:
        print(f"[ashlock] REFUSING TO RUN: {exc}", file=sys.stderr)
        return 3
    try:
        run_program(program, policy, artifact_path=args.artifact, config_path=args.config)
    except TamperBreak as exc:
        print(f"[ashlock] TERMINATED: {exc}", file=sys.stderr)
        return 3
    return 0


def cmd_dev(args: argparse.Namespace) -> int:
    """Compile and run source directly (no encryption) for fast iteration."""
    program = compile_source(_read(args.source))
    policy = Policy(triggers=[], on_break=["log"], ephemeral=True, integrity_bound=False)
    # Convert Program -> plain dict the VM expects, via a throwaway package.
    from .package import _program_to_dict

    run_program(_program_to_dict(program), policy, artifact_path=None)
    return 0


def cmd_emit_ir(args: argparse.Namespace) -> int:
    from .ir import emit_text
    from .irgen import compile_ir

    program = compile_ir(_read(args.source))
    text = emit_text(program)
    out = args.output or (args.source.rsplit(".", 1)[0] + ".cir")
    with open(out, "w", encoding="ascii", newline="\n") as fh:
        fh.write(text)
    print(f"emitted {out}  ({len(program.funcs)} function(s), {len(program.consts)} consts)")
    return 0


def cmd_build_ir(args: argparse.Namespace) -> int:
    """Seal an IR-backed .cby for the native (Rust) runtime."""
    from .ir import emit_text
    from .irgen import compile_ir
    from .package import build_ir_package

    config_bytes = None
    if args.source.endswith(".json"):
        cfg = BuildConfig.load(args.source)
        source = _read(cfg.entry)
        policy, output = cfg.policy, (args.output or cfg.output)
        key_ref = cfg.key_ref or _keyref_from_args(args)
        if cfg.bind_config or args.bind_config:
            with open(args.source, "rb") as fh:
                config_bytes = fh.read()
    else:
        key_ref = _keyref_from_args(args)
        policy = Policy(
            triggers=args.triggers.split(",") if args.triggers else ["debugger", "integrity"],
            on_break=args.on_break.split(",") if args.on_break else ["corrupt", "halt"],
            ephemeral=args.ephemeral, one_time=args.one_time,
            integrity_bound=not args.no_integrity, node_lock=args.node_lock,
        )
        policy.validate()
        source = _read(args.source)
        output = args.output or (args.source.rsplit(".", 1)[0] + ".cby")

    if not output.endswith(".cby"):
        output = output.rsplit(".", 1)[0] + ".cby"

    if not args.no_typecheck:
        check_source(source)
    ir_text = emit_text(compile_ir(source))

    # The native runtime v1 cannot reproduce the Python guard hash or the host
    # MAC, so for an embedded key these bindings are turned off (use external
    # keys to bind an IR artifact). They don't affect externally-keyed builds.
    notes = []
    if key_ref.provider == "embedded":
        if policy.integrity_bound:
            policy.integrity_bound = False
            notes.append("integrity_bound disabled (native guard-hash binding not yet implemented)")
        if policy.node_lock:
            policy.node_lock = False
            notes.append("node_lock disabled (native host binding not yet implemented)")

    blob = build_ir_package(ir_text, policy, key_ref=key_ref, config_bytes=config_bytes)
    with open(output, "wb") as fh:
        fh.write(blob)
    print(f"built {output}  (IR backend, {len(blob)} bytes, key={key_ref.provider}, "
          f"config_bound={config_bytes is not None})")
    for n in notes:
        print(f"  note: {n}")
    print("  run natively:  ashlock-rt run " + output
          + ("  (set the key env/provider; add --config <file> if bound)" if key_ref.provider != "embedded" or config_bytes else ""))
    return 0


def cmd_run_ir(args: argparse.Namespace) -> int:
    """Compile source to IR and run it through the reference IR interpreter."""
    from .irgen import compile_ir
    from .irvm import run_program as run_ir

    run_ir(compile_ir(_read(args.source)))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    check_source(_read(args.source))
    print(f"{args.source}: type check passed")
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    with open(args.artifact, "rb") as fh:
        pkg = json.loads(fh.read())
    meta = {k: pkg.get(k) for k in ("magic", "version", "policy", "key", "config", "consumed")}
    meta["payload_bytes"] = len(pkg.get("payload", ""))
    print(json.dumps(meta, indent=2))
    return 0


def cmd_sim(args: argparse.Namespace) -> int:
    """Dry-run scenarios against a program before launching it for real."""
    from .simulate import run_suite

    return run_suite(args.scenarios, args.target)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ashlock", description="Ashlock language toolchain")
    p.add_argument("--version", action="version", version=f"ashlock {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="compile a .cdr (or shield.json config) to an encrypted .cby")
    b.add_argument("source", help="a .cdr source file, or a shield.json build config")
    b.add_argument("-o", "--output")
    b.add_argument("--triggers", help="comma list: debugger,retool,timing,integrity")
    b.add_argument("--on-break", dest="on_break", help="comma list: corrupt,halt,wipe,raise,log")
    b.add_argument("--ephemeral", action="store_true", default=True)
    b.add_argument("--no-ephemeral", dest="ephemeral", action="store_false")
    b.add_argument("--one-time", dest="one_time", action="store_true")
    b.add_argument("--node-lock", dest="node_lock", action="store_true")
    b.add_argument("--no-integrity", dest="no_integrity", action="store_true")
    b.add_argument("--key-env", dest="key_env", help="read key from this env var")
    b.add_argument("--key-file", dest="key_file", help="read key from this file")
    b.add_argument("--key-cmd", dest="key_cmd", help="run this command; its stdout is the key (HSM/KMS)")
    b.add_argument("--key-url", dest="key_url", help="fetch key from this https URL")
    b.add_argument("--key-auth-env", dest="key_auth_env", help="env var holding a bearer token for --key-url")
    b.add_argument("--key-insecure", dest="key_insecure", action="store_true", help="allow http for --key-url")
    b.add_argument("--bind-config", dest="bind_config", action="store_true",
                   help="cryptographically bind the shield.json config to the artifact")
    b.add_argument("--no-typecheck", dest="no_typecheck", action="store_true",
                   help="skip the static type check")
    b.set_defaults(func=cmd_build)

    bi = sub.add_parser("build-ir", help="compile a .cdr (or shield.json) to an IR-backed encrypted .cby for the native runtime")
    bi.add_argument("source", help="a .cdr source file, or a shield.json build config")
    bi.add_argument("-o", "--output")
    bi.add_argument("--triggers")
    bi.add_argument("--on-break", dest="on_break")
    bi.add_argument("--ephemeral", action="store_true", default=True)
    bi.add_argument("--no-ephemeral", dest="ephemeral", action="store_false")
    bi.add_argument("--one-time", dest="one_time", action="store_true")
    bi.add_argument("--node-lock", dest="node_lock", action="store_true")
    bi.add_argument("--no-integrity", dest="no_integrity", action="store_true")
    bi.add_argument("--key-env", dest="key_env")
    bi.add_argument("--key-file", dest="key_file")
    bi.add_argument("--key-cmd", dest="key_cmd")
    bi.add_argument("--key-url", dest="key_url")
    bi.add_argument("--key-auth-env", dest="key_auth_env")
    bi.add_argument("--key-insecure", dest="key_insecure", action="store_true")
    bi.add_argument("--bind-config", dest="bind_config", action="store_true")
    bi.add_argument("--no-typecheck", dest="no_typecheck", action="store_true")
    bi.set_defaults(func=cmd_build_ir)

    c = sub.add_parser("check", help="static type-check a .cdr without building")
    c.add_argument("source")
    c.set_defaults(func=cmd_check)

    k = sub.add_parser("keygen", help="generate a random 256-bit key for external key modes")
    k.add_argument("-o", "--output", help="write to a file instead of stdout")
    k.add_argument("--hex", action="store_true", help="hex encoding")
    k.add_argument("--raw", action="store_true", help="raw 32 bytes")
    k.set_defaults(func=cmd_keygen)

    r = sub.add_parser("run", help="run an encrypted .cby artifact")
    r.add_argument("artifact")
    r.add_argument("--config", help="the config file, required for config-bound artifacts")
    r.set_defaults(func=cmd_run)

    d = sub.add_parser("dev", help="compile+run a .cdr directly (no encryption)")
    d.add_argument("source")
    d.set_defaults(func=cmd_dev)

    ei = sub.add_parser("emit-ir", help="compile a .cdr to the native IR text form (.cir)")
    ei.add_argument("source")
    ei.add_argument("-o", "--output")
    ei.set_defaults(func=cmd_emit_ir)

    ri = sub.add_parser("run-ir", help="compile+run a .cdr via the reference IR interpreter")
    ri.add_argument("source")
    ri.set_defaults(func=cmd_run_ir)

    i = sub.add_parser("inspect", help="print an artifact's policy/metadata (not its code)")
    i.add_argument("artifact")
    i.set_defaults(func=cmd_inspect)

    sm = sub.add_parser("sim", help="dry-run scenarios (inputs + simulated triggers) against a program before launch")
    sm.add_argument("scenarios", help="a scenarios .json file")
    sm.add_argument("target", help="a .cdr source file, or a shield.json config, to rehearse")
    sm.set_defaults(func=cmd_sim)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (AshlockError, OSError) as exc:
        print(f"ashlock: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
