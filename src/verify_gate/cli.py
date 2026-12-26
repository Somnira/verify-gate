"""Stateless CLI entrypoint (`verify-gate` / `vgate`) for verify-gate."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence

from .errors import GateError
from .runner import run_review
from .scanners.rules import validate_rules_dir
from .stack_detect import detect_stack
from .verdict import render_sarif


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace", newline="\n")
            except (OSError, ValueError):
                pass


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify-gate",
        description="Deterministic verification gate CLI for AI coding agents (stateless, read-only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_detect = sub.add_parser("detect", help="Detect tech stacks under a project root")
    p_detect.add_argument("--root", default=".", help="Project root directory (default: .)")
    p_detect.add_argument("--format", choices=("json", "text"), default="json")

    for name, help_text in (
        ("scan", "Scan git diff changes for deterministic candidates"),
        ("review", "Run full deterministic gate review and compute verdict"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--root", default=".", help="Git repository root (default: .)")
        p.add_argument("--mode", choices=("committed", "staged", "working"), default="working")
        p.add_argument("--changed", default=None, help="Base ref for committed mode (e.g. HEAD~1 or main)")
        p.add_argument("--stack", default=None, help="Comma-separated stacks override (e.g. python,typescript)")
        p.add_argument("--rules-dir", action="append", default=[], help="External rule pack directory (repeatable)")
        p.add_argument("--no-builtin-rules", action="store_true", help="Disable built-in starter rules")
        p.add_argument("--format", choices=("md", "json", "sarif"), default="md")
        p.add_argument("--strict", action="store_true", help="Exit 1 on blockers/blocked verdict (or any high+ on scan)")
        p.add_argument("--fail-on-empty", action="store_true", help="Exit 1 if no changed files were found")
        p.add_argument("--out", default=None, help="Optional output file path")

    p_val = sub.add_parser("validate-rules", help="Validate custom rule pack directory schema & regexes")
    p_val.add_argument("--rules-dir", required=True, help="Rule directory to validate")
    p_val.add_argument("--format", choices=("json", "text"), default="text")

    p_rules = sub.add_parser("rules", help="Manage and validate rule packs")
    rules_sub = p_rules.add_subparsers(dest="rules_command", required=True)
    p_rules_check = rules_sub.add_parser("check", help="Validate custom rule pack directory schema & regexes")
    p_rules_check.add_argument("path", nargs="?", default=None, help="Rule directory path (or pass --rules-dir)")
    p_rules_check.add_argument("--rules-dir", default=None, help="Rule directory to validate")
    p_rules_check.add_argument("--format", choices=("json", "text"), default="text")

    sub.add_parser("mcp", help="Start the stdio MCP server (alias for vgate-mcp)")

    return parser


def _run_validate_rules(rules_dir: str, fmt: str) -> int:
    res = validate_rules_dir(rules_dir)
    if fmt == "json":
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        status = "OK" if res["valid"] else "FAILED"
        print(f"Rules validation {status}: {res['count']} rules checked")
        for err in res["errors"]:
            print(f"  ERROR: {err}", file=sys.stderr)
        for warn in res["warnings"]:
            print(f"  WARN: {warn}", file=sys.stderr)
    return 0 if res["valid"] else 1


def main(argv: Sequence[str] | None = None) -> int:
    _configure_stdio()
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        if args.command == "mcp":
            from .mcp_server import main as mcp_main

            mcp_main()
            return 0

        if args.command == "detect":
            res = detect_stack(args.root)
            if args.format == "json":
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                print(f"Stacks: {', '.join(res['stackNames']) or '(none)'}")
                for item in res["unresolved"]:
                    print(f"Unresolved: {item['reason']}", file=sys.stderr)
            return 0

        if args.command == "validate-rules":
            return _run_validate_rules(args.rules_dir, args.format)

        if args.command == "rules" and args.rules_command == "check":
            target_dir = args.rules_dir or args.path
            if not target_dir:
                print("✖ Please pass a rule directory path or --rules-dir", file=sys.stderr)
                return 2
            return _run_validate_rules(target_dir, args.format)

        # scan / review
        if args.mode == "committed" and not args.changed:
            print("✖ --changed <base-ref> is required when --mode=committed", file=sys.stderr)
            return 2

        stacks = [s.strip() for s in args.stack.split(",") if s.strip()] if args.stack else None
        res = run_review(
            args.root,
            mode=args.mode,
            changed=args.changed,
            stacks=stacks,
            rules_dirs=args.rules_dir,
            include_builtin_rules=False if args.no_builtin_rules else None,
        )

        if args.format == "json":
            output = json.dumps(
                {k: v for k, v in res.items() if k != "report"},
                ensure_ascii=False,
                indent=2,
            )
        elif args.format == "sarif":
            output = json.dumps(render_sarif(res), ensure_ascii=False, indent=2)
        else:
            output = res["report"]

        if args.out:
            out_path = os.path.abspath(args.out)
            with open(out_path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(output + ("\n" if not output.endswith("\n") else ""))
            print(f"Wrote {out_path}", file=sys.stderr)
        else:
            print(output)

        stats = res["stats"]
        print(
            f"files={len(res['anchors']['files'])} candidates={stats['totalCandidates']} "
            f"blockers={stats['blockers']} verdict={res['verdict']}",
            file=sys.stderr,
        )

        if args.fail_on_empty and len(res["anchors"]["files"]) == 0:
            print("✖ Empty diff surface (--fail-on-empty)", file=sys.stderr)
            return 1

        if args.strict:
            if args.command == "scan" and (stats["blockers"] > 0 or stats["high"] > 0):
                return 1
            if res["verdict"] == "blocked" or stats["blockers"] > 0:
                return 1
        return 0
    except GateError as exc:
        print(f"✖ [{exc.code}] {exc.message}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
