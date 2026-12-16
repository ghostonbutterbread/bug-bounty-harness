#!/usr/bin/env python3
"""Render a class-agnostic read-only grid over an Attempts stream."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from agents.attempt_grid import (
        UsageError,
        build_view,
        iter_json,
        iter_markdown,
        parse_axes,
        parse_wheres,
        read_stream,
    )
    from agents.attempts import resolve_attempts_path
except ImportError as exc:
    raise SystemExit(f"render_grid: {exc}") from None

PROG = "bbh scripts/render_grid.py"


class _Parser(argparse.ArgumentParser):
    """Keep usage/input failures to one stderr line with exit 2."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.exit(2, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog=PROG,
        description="Read-only grid of filled and missing probe-ladder cells over Attempts.",
    )
    parser.add_argument("--path", metavar="FILE", help="exact attempts JSONL stream")
    parser.add_argument("--program", help="program name (with --lane and --run-id)")
    parser.add_argument("--lane", help="program lane (with --program and --run-id)")
    parser.add_argument("--run-id", help="attempts run id (with --program and --lane)")
    parser.add_argument("--family", default="web_bounty", help="storage family (default: web_bounty)")
    parser.add_argument("--root", help="Shared storage root override")
    parser.add_argument("--target-contains", metavar="TEXT", help="case-insensitive target/subject substring")
    parser.add_argument("--payload-family", metavar="NAME", help="exact payload_family filter")
    parser.add_argument("--control-id", metavar="ID", help="exact control_id filter")
    parser.add_argument(
        "--where",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="exact top-level field match (repeatable)",
    )
    parser.add_argument(
        "--axis",
        action="append",
        default=[],
        metavar="NAME=VAL1,VAL2,...",
        help="ordered expected axis values (repeatable); inferred when omitted",
    )
    parser.add_argument("--json", action="store_true", help="emit the JSON view")
    return parser


def resolve_stream(args: argparse.Namespace) -> Path:
    if args.path is not None:
        if any(value is not None for value in (args.program, args.lane, args.run_id)):
            raise UsageError("use either --path or --program/--lane/--run-id, not both")
        return Path(args.path)
    if not args.program or not args.lane or not args.run_id:
        raise UsageError("provide --path FILE or all of --program, --lane, and --run-id")
    try:
        return resolve_attempts_path(
            args.program,
            run_id=args.run_id,
            family=args.family,
            lane=args.lane,
            root_override=args.root,
            create=False,
        )
    except ValueError as exc:
        raise UsageError(str(exc)) from None


def _emit(chunks) -> int:
    try:
        for chunk in chunks:
            sys.stdout.write(chunk)
        sys.stdout.flush()
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            try:
                os.dup2(devnull, sys.stdout.fileno())
            finally:
                os.close(devnull)
        except OSError:
            pass
        return 0
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.target_contains is not None and not args.target_contains.strip():
            raise UsageError("--target-contains must not be empty")
        declared_axes = parse_axes(args.axis)
        wheres = parse_wheres(args.where)
        stream = resolve_stream(args)
        events = read_stream(stream)
        view = build_view(
            str(stream),
            events,
            declared_axes=declared_axes,
            target_contains=args.target_contains,
            payload_family=args.payload_family,
            control_id=args.control_id,
            where=wheres,
        )
    except (UsageError, ValueError, OSError) as exc:
        print(f"render_grid: {exc}", file=sys.stderr)
        return 2
    return _emit(iter_json(view) if args.json else iter_markdown(view))


if __name__ == "__main__":
    raise SystemExit(main())
