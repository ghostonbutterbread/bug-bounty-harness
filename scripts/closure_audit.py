#!/usr/bin/env python3
"""Read-only audit of closed live-coverage assessments for reopen candidates."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.closure_audit import ClosureAuditError, audit, render_browser_recheck, render_markdown


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        print(f"closure_audit: {message}", file=sys.stderr)
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="closure_audit.py",
        description="Read-only audit of closed live-coverage assessments across programs.",
    )
    parser.add_argument("--family", default="web_bounty", help="Storage family (default: web_bounty)")
    parser.add_argument("--lane", default="web", help="Storage lane (default: web)")
    parser.add_argument("--root", default="~/Shared", help="Shared base root (default: ~/Shared)")
    parser.add_argument("--program", action="append", nargs="+", metavar="P",
                        help="Program name(s) to scan; repeatable (default: all under family)")
    parser.add_argument("--max-axes", type=int, default=2, help="Shallow axes_count threshold (default: 2)")
    parser.add_argument("--class", dest="classes", metavar="CLASS[,CLASS...]",
                        help="Restrict to vulnerability class(es)")
    parser.add_argument("--browser", metavar="NAME VERSION",
                        help="List closures that rest on a browser rule (CSP, sandboxed iframe) and don't record "
                             "a test in this browser, e.g. 'Chrome 156' for an app that ships an older engine")
    parser.add_argument("--limit", type=int, default=20, help="Most --browser rows to show (default: 20)")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    programs = [name for group in (args.program or []) for name in group]
    try:
        result = audit(
            family=args.family, lane=args.lane, root=args.root,
            programs=programs, max_axes=args.max_axes,
            classes=[args.classes] if args.classes else None,
            browser=args.browser, limit=args.limit,
        )
    except (ClosureAuditError, OSError) as exc:
        print(f"closure_audit: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    elif args.browser is not None:
        sys.stdout.write(render_browser_recheck(result["browser_recheck"]))
    else:
        sys.stdout.write(render_markdown(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
