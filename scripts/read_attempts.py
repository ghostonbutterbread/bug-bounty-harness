#!/usr/bin/env python3
"""Read past attempts: what was already tried on a host, URL or class, with the payload and outcome.

    bbh scripts/read_attempts.py --program <program> --lane web --host app.example.com --class xss

Newest first. Read-only: it never writes, and sends no traffic. It reads every
run in the lane, so ``0 of N`` means nothing recorded matches, not that nothing
was tested. To record an attempt, use ``bbh scripts/append_attempt.py``.
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agents.attempts import iter_lane_attempts  # noqa: E402
from agents.cli_parser import AgentParser, run_cli  # noqa: E402
from agents.storage_resolver import infer_family_from_lane, resolve_storage  # noqa: E402
from agents.surface_packet import _host_from_url, _url_prefix_match  # noqa: E402
from agents.vuln_classes import _class_key, class_labels  # noqa: E402

# What --text looks in: the fields that say what was sent, where, and what came back.
TEXT_FIELDS = ("target", "subject", "input_location", "payload_family", "payload", "variable_changed", "outcome",
               "reason", "stop_reason", "control_id", "notes", "observed")
SHOWN_CHARS = 240
URL_IN_TEXT = re.compile(r"https?://[^\s;,'\"<>|)]+", re.I)
BARE_HOST_IN_TEXT = re.compile(r"(?:^|[\s(;,|])((?:[\w-]+\.)+[a-z]{2,}(?::\d+)?(?:/[^\s;,'\"<>|)]*)?)(?=$|[\s;,|):])", re.I)


def canonical_class(value: object) -> str:
    key = _class_key(str(value or ""))
    return class_labels().get(key, key)


def attempt_classes(attempt: dict) -> set[str]:
    """An attempt's classes; one row can name several (``access-control/idor``)."""
    raw = str(attempt.get("vuln_class") or "")
    return {canonical_class(part) for part in [raw, *re.split(r"[/,+]", raw)] if part.strip()}


def attempt_places(attempt: dict) -> list[str]:
    """Every URL or host an attempt names: one row can list several, or put the method first."""
    places = []
    for value in (str(attempt.get("target") or ""), str(attempt.get("subject") or "")):
        places += [value, *URL_IN_TEXT.findall(value)]
        places += [f"https://{found}" for found in BARE_HOST_IN_TEXT.findall(value)]
    return places


def matches(attempt: dict, args, *, skip_class: bool = False) -> bool:
    places = attempt_places(attempt)
    if args.host and args.host not in {_host_from_url(place) for place in places}:
        return False
    if args.url and not any(_url_prefix_match(place, args.url) for place in places):
        return False
    if args.vuln_class and not skip_class and canonical_class(args.vuln_class) not in attempt_classes(attempt):
        return False
    if args.run_id and attempt.get("run_id") != args.run_id:
        return False
    if args.text:
        haystack = "\n".join(str(attempt.get(field) or "") for field in TEXT_FIELDS).lower()
        if not all(word in haystack for word in args.text.lower().split()):
            return False
    return True


def recorded_lines(runs_root: Path) -> int:
    count = 0
    for path in runs_root.glob("*/attempts.jsonl"):
        with path.open("rb") as handle:
            count += sum(1 for line in handle if line.strip())
    return count


def clip(value: object) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= SHOWN_CHARS else text[:SHOWN_CHARS] + "... (--json for all)"


def render(attempt: dict) -> str:
    where = clip(attempt.get("input_location"))
    sent = clip(attempt.get("payload") or attempt.get("payload_family"))
    lines = [f"{attempt.get('timestamp')}  {attempt.get('vuln_class') or 'no class'}  {clip(attempt.get('target'))}"]
    lines += [f"  {label}: {value}" for label, value in (
        ("input", where), ("sent", sent), ("outcome", clip(attempt.get("outcome"))),
        ("control", attempt.get("control_id"))) if value]
    lines.append(f"  ref: attempt:{attempt.get('run_id')}:{attempt.get('attempt_id') or 'no-id'}")
    return "\n".join(lines)


def build_parser() -> AgentParser:
    parser = AgentParser(prog="bbh scripts/read_attempts.py", description=__doc__.split("\n\n")[0])
    parser.add_argument("--program", required=True)
    parser.add_argument("--lane", required=True, help="Lane to read, such as web; no default, so a wrong lane can't "
                                                      "pass for an empty history")
    parser.add_argument("--family", help="Storage family (default: from the lane)")
    parser.add_argument("--root", dest="root_override", help="Shared root override: the folder that holds web_bounty/")
    parser.add_argument("--host", help="Exact host")
    parser.add_argument("--url", help="URL and everything under it")
    parser.add_argument("--class", dest="vuln_class", help="Vulnerability class; aliases work")
    parser.add_argument("--text", help="Words that must all appear in the target, input, payload or outcome")
    parser.add_argument("--run-id", help="One run only")
    parser.add_argument("--limit", type=int, default=20, help="Attempts to show (default 20; 0 shows all)")
    parser.add_argument("--offset", type=int, default=0, help="Skip this many of the newest matches")
    parser.add_argument("--json", action="store_true", help="Whole records")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.limit < 0 or args.offset < 0:
        parser.error("--limit and --offset can't be negative")
    if args.host:
        args.host = _host_from_url(args.host if "://" in args.host else f"https://{args.host}")
    try:
        family = args.family or infer_family_from_lane(args.lane)
        layout = resolve_storage(args.program, family=family, lane=args.lane, root_override=args.root_override,
                                 create=False)
    except ValueError as exc:
        parser.error(str(exc))
    runs_root = layout.lane_root / "attempts" / "_runs"
    if not runs_root.is_dir():
        parser.error(f"no attempts are stored at {runs_root}; check --program and --lane")

    readable, unclassed, found = 0, 0, []
    for attempt in iter_lane_attempts(layout.lane_root):
        readable += 1
        if matches(attempt, args):
            found.append(attempt)
        elif args.vuln_class and not attempt_classes(attempt) and matches(attempt, args, skip_class=True):
            unclassed += 1
    found.reverse()  # later lines first, so attempts with the same timestamp stay newest first
    found.sort(key=lambda row: str(row.get("timestamp") or ""), reverse=True)
    shown = found[args.offset:args.offset + args.limit if args.limit else None]
    unreadable = max(recorded_lines(runs_root) - readable, 0)

    if args.json:
        print(json.dumps({"matched": len(found), "recorded": readable, "unreadable": unreadable, "without_class": unclassed,
                          "offset": args.offset, "shown": len(shown), "attempts": shown}, ensure_ascii=False, indent=2))
        return 0
    print(f"{len(found)} of {readable} recorded attempts match; showing {len(shown)}"
          + (f" from {args.offset + 1}" if args.offset else ""))
    if unreadable:
        print(f"{unreadable} recorded line(s) could not be read and are not counted: {runs_root}")
    if unclassed:
        print(f"{unclassed} more fit the rest but have no class recorded; drop --class to see them")
    if len(found) > len(shown):
        families = Counter(clip(row.get("payload_family") or "not named") for row in found)
        print("sent so far: " + "; ".join(f"{name} x{count}" for name, count in families.most_common(12))
              + (f"; and {len(families) - 12} more kinds" if len(families) > 12 else ""))
    for attempt in shown:
        print("\n" + render(attempt))
    return 0


if __name__ == "__main__":
    run_cli(main)
