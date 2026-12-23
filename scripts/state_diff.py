#!/usr/bin/env python3
"""Normalize and diff local owned-world JSON state snapshots.

The CLI is deterministic and offline: it reads local JSON files only and writes
only the normalized snapshot requested with ``normalize --output``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agents.state_diff import (
    NormalizeOptions,
    StateDiffError,
    canonical_json,
    diff_snapshots,
    load_snapshot,
    normalize_snapshot,
    render_markdown,
    validate_pointer,
)

PROG = "bbh scripts/state_diff.py"


class _OneLineErrorParser(argparse.ArgumentParser):
    """Report usage errors as one stderr line and exit 2 without a traceback."""

    def error(self, message: str) -> None:  # type: ignore[override]
        print(f"state_diff: error: {message}", file=sys.stderr)
        raise SystemExit(2)


def _add_normalize_options(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("normalization")
    group.add_argument(
        "--ignore-field",
        action="append",
        default=[],
        metavar="PATTERN",
        help="drop object keys matching this case-insensitive fnmatch pattern (repeatable)",
    )
    group.add_argument(
        "--ignore-path",
        action="append",
        default=[],
        metavar="POINTER",
        help="drop the JSON-pointer subtree at POINTER (repeatable)",
    )
    group.add_argument(
        "--no-default-ignore",
        action="store_true",
        help="keep preset volatile keys instead of dropping them",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = _OneLineErrorParser(
        prog=PROG,
        description="Normalize and diff authoritative local JSON state snapshots without network access.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=_OneLineErrorParser)

    normalize = subparsers.add_parser("normalize", help="sanitize and canonicalize one snapshot")
    normalize.add_argument("--input", required=True, metavar="FILE", help="input JSON snapshot")
    normalize.add_argument("--output", metavar="FILE", help="write canonical JSON here instead of stdout")
    _add_normalize_options(normalize)

    diff = subparsers.add_parser(
        "diff", help="compare two raw snapshots and evaluate pointer assertions; secrets print redacted")
    diff.add_argument("--before", required=True, metavar="FILE", help="before JSON snapshot")
    diff.add_argument("--after", required=True, metavar="FILE", help="after JSON snapshot")
    _add_normalize_options(diff)
    diff.add_argument(
        "--expect-changed",
        action="append",
        default=[],
        metavar="POINTER",
        help="assert at least one change is at or under POINTER (repeatable)",
    )
    diff.add_argument(
        "--expect-unchanged",
        action="append",
        default=[],
        metavar="POINTER",
        help="assert the value at POINTER is the same; fails when neither snapshot has it (repeatable)",
    )
    diff.add_argument("--json", action="store_true", dest="as_json", help="emit JSON instead of Markdown")
    return parser


def _options(args: argparse.Namespace) -> NormalizeOptions:
    return NormalizeOptions(
        ignore_fields=tuple(args.ignore_field),
        ignore_paths=tuple(args.ignore_path),
        default_ignore=not args.no_default_ignore,
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "normalize":
            for pointer in args.ignore_path:
                validate_pointer(pointer)
            snapshot = load_snapshot(args.input)
            text = canonical_json(normalize_snapshot(snapshot, _options(args)))
            if args.output:
                try:
                    Path(args.output).write_text(text, encoding="utf-8")
                except OSError as exc:
                    raise StateDiffError(f"cannot write output {args.output}: {exc.strerror or exc}") from None
            else:
                sys.stdout.write(text)
            return 0

        for pointer in (*args.ignore_path, *args.expect_changed, *args.expect_unchanged):
            validate_pointer(pointer)
        before = load_snapshot(args.before)
        after = load_snapshot(args.after)
        result = diff_snapshots(
            before,
            after,
            _options(args),
            expect_changed=tuple(args.expect_changed),
            expect_unchanged=tuple(args.expect_unchanged),
        )
        if args.as_json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            sys.stdout.write(render_markdown(result))
        return 0 if result["ok"] else 1
    except StateDiffError as exc:
        print(f"state_diff: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
