"""CLI entry point for symz3-check: `symz3-check verify <file> [--json] [--strict]`."""

from __future__ import annotations

import argparse
import json
import sys

from .sandbox import verify_in_sandbox
from .verifier import verify_derivation


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.file == "-":
        source = sys.stdin.read()
    else:
        with open(args.file, "r", encoding="utf-8") as fh:
            source = fh.read()

    if args.no_sandbox:
        res = verify_derivation(source, assumptions=args.assume or []).to_dict()
    else:
        res = verify_in_sandbox(source, assumptions=args.assume or [], total_timeout_s=args.timeout)

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        print(f"Overall: {res['overall_verdict']} ({res['took_ms']} ms)")
        for st in res.get("steps", []):
            tag = st["verdict"]
            print(f"  [L{st['line_no']:02d}] {tag:11s} | {st['raw']}  -- {st['message']}")
            if st.get("missing_conditions"):
                print(f"        missing: {', '.join(st['missing_conditions'])}")
            if st.get("counterexample"):
                print(f"        witness: {st['counterexample'].get('summary')}")

    verdict = res.get("overall_verdict")
    if args.strict:
        return 0 if verdict == "VALID" else 1
    return 0 if verdict in ("VALID", "CONDITIONAL") else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="symz3-check", description="SymPy + Z3 line-by-line derivation verifier")
    sub = parser.add_subparsers(dest="cmd", required=True)

    pv = sub.add_parser("verify", help="Verify a derivation file (or '-' for stdin)")
    pv.add_argument("file", help="Path to derivation text file, or '-' for stdin")
    pv.add_argument("--assume", "-a", action="append", default=[], help="Extra assumption, e.g. 'x > 0'")
    pv.add_argument("--json", action="store_true", help="Output structured JSON")
    pv.add_argument("--strict", action="store_true", help="Exit non-zero unless every step is strictly VALID")
    pv.add_argument("--no-sandbox", action="store_true", help="Run in-process instead of subprocess sandbox")
    pv.add_argument("--timeout", type=float, default=6.0, help="Hard sandbox wall timeout in seconds")
    pv.set_defaults(func=_cmd_verify)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
