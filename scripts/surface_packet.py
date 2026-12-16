#!/usr/bin/env python3
"""Print one bounded, read-only surface decision packet from existing lane stores."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.surface_packet import build_packet, render_markdown


class _OneLineErrorParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # type: ignore[override]
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = _OneLineErrorParser(
        description="Build one bounded, read-only decision packet for a selected surface.",
    )
    parser.add_argument("--program", required=True)
    parser.add_argument("--family", default="web_bounty")
    parser.add_argument("--lane", default="web")
    parser.add_argument("--root", default=None, help="Explicit local canonical root override.")
    parser.add_argument("--url", help="Exact surface URL selector.")
    parser.add_argument("--location", help="Behavior/control location anchor selector.")
    parser.add_argument("--host", help="Host selector.")
    parser.add_argument("--class", dest="class_name", default=None, help="Optional vulnerability class.")
    parser.add_argument("--limit", type=int, default=10, help="Displayed sample size per section (default 10).")
    parser.add_argument("--run-id", dest="run_id", default=None, help="Restrict attempts to one run stream.")
    parser.add_argument("--json", action="store_true", help="Print the structured packet as JSON.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        packet = build_packet(
            program=args.program,
            family=args.family,
            lane=args.lane,
            root=args.root,
            url=args.url,
            location=args.location,
            host=args.host,
            class_name=args.class_name,
            limit=args.limit,
            run_id=args.run_id,
        )
    except (ValueError, OSError) as exc:
        print(f"surface_packet: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(packet, indent=2, ensure_ascii=False))
    else:
        print(render_markdown(packet), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
