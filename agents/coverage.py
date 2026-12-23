#!/usr/bin/env python3
"""Track which mapped surfaces were tested for which vulnerability class, and what is still open."""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.cli_parser import AgentParser, accept_json, run_cli
from agents.coverage_evidence import verify_references
from agents.surface_coverage import SurfaceCoverageStore


class _JsonErrorParser(AgentParser):
    """Usage errors also reach stdout-parsing callers, as the same error JSON."""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        print(json.dumps({"ok": False, "error": f"{self.prog}: {message}"}))
        raise SystemExit(2)


def _surface_store(args: argparse.Namespace) -> SurfaceCoverageStore:
    return SurfaceCoverageStore(args.program, family=args.family, lane=args.lane,
                                root_override=getattr(args, "root_override", None))


def _xss_canary_inventory(records: list[dict], source_ref: str) -> list[dict]:
    """Project planned mapper inputs, never its canaries or scan verdicts."""
    if not source_ref:
        raise ValueError("--source-ref is required for XSS canary sources")
    rows = []
    for line_number, record in enumerate(records, 1):
        if not isinstance(record, dict):
            raise ValueError(f"XSS source line {line_number}: expected object")
        url = str(record.get("url") or "")
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError(f"XSS source line {line_number}: expected HTTP(S) URL without credentials")
        method = str(record.get("method") or "").upper()
        vector = str(record.get("vector") or "")
        field = str(record.get("field") or "")
        if not method or not vector or not field or not record.get("source_id"):
            raise ValueError(f"XSS source line {line_number}: incomplete mapper source")
        rows.append({"kind": "route", "host": parsed.netloc.lower(),
                     "surface_key": f"{method} {parsed.path or '/'}",
                     "input_key": f"{vector}:{field}", "consumer": "",
                     "class_names": ["xss"], "source_ref": f"{source_ref}:{record['source_id']}",
                     "run_id": record.get("run_id"), "fingerprint": ""})
    return rows


def cmd_surface_discover(args: argparse.Namespace) -> int:
    """Register mapped surfaces; no attempt or finding implies review state."""
    store = _surface_store(args)
    if not store.lane_root.is_dir():
        # Writing here would otherwise create a whole program tree for a typo.
        raise ValueError(f"program lane not found: {store.lane_root}; check --program, --family, --lane and --root, "
                         "or create the lane with bbh scripts/program_init.py")
    if args.input_jsonl and args.xss_canary_sources:
        raise ValueError("select only one inventory input")
    if args.input_jsonl or args.xss_canary_sources:
        input_path = args.input_jsonl or args.xss_canary_sources
        rows = []
        with Path(input_path).open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        raise ValueError("expected JSON object")
                    rows.append(row)
                except ValueError as exc:
                    raise ValueError(f"inventory line {line_number}: {exc}") from exc
        if args.xss_canary_sources:
            rows = _xss_canary_inventory(rows, args.source_ref)
    else:
        rows = [{"kind": args.kind, "host": args.host, "surface_key": args.surface_key,
                 "input_key": args.input_key, "consumer": args.consumer,
                 "class_names": args.class_name or [],
                 "source_ref": args.source_ref, "run_id": args.run_id,
                 "fingerprint": args.fingerprint}]
    surface_ids = store.discover_many(rows)
    result = {"discovered": len(surface_ids), "surface_ids": surface_ids, "coverage_path": str(store.path)}
    near = store.near_matches(surface_ids)
    if near:
        result["near_matches"] = near
        result["warning"] = ("some surfaces resemble existing same-host/class surfaces; if one is the same "
                             "question, rediscover with that existing tuple instead of a new spelling")
    print(json.dumps(result, indent=2))
    return 0


def cmd_surface_assess(args: argparse.Namespace) -> int:
    agent = args.agent or os.environ.get("ME_AGENT")
    if not agent:
        raise ValueError("--agent is required (or set ME_AGENT): name the assessing role and worker, "
                         "e.g. --agent bunny-hunter:w7")
    store = _surface_store(args)
    result = store.assess(args.surface_id, class_name=args.class_name, status=args.status,
                          expected_fingerprint=args.expected_fingerprint,
                          evidence_refs=args.evidence_ref, reason=args.reason,
                          pressure=args.pressure, boundary=args.boundary,
                          axes=args.axis, reopen_when=args.reopen_when,
                          agent=agent, reviewed_version=args.reviewed_version,
                          run_id=args.run_id or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    print(json.dumps({**result, "coverage_path": str(store.path)}, indent=2))
    return 0


def cmd_surface_brief(args: argparse.Namespace) -> int:
    store = _surface_store(args)
    if args.unclassified:
        if args.class_name or args.surface_id:
            raise ValueError("--unclassified lists surfaces that have no class; combine it only with --host")
        result = store.unclassified(host=args.host, limit=args.limit, offset=args.offset)
    else:
        result = store.brief(class_name=args.class_name, host=args.host,
                             surface_id=args.surface_id, limit=args.limit, offset=args.offset)
    print(json.dumps({"family": args.family, "lane": args.lane, **result}, indent=2))
    return 0


def cmd_surface_history(args: argparse.Namespace) -> int:
    events = _surface_store(args).history(args.surface_id, class_name=args.class_name,
                                          limit=args.limit, event_id=args.event_id)
    subject = events[-1] if events and args.event_id is not None else {}
    print(json.dumps({"surface_id": args.surface_id or subject.get("surface_id"),
                      "class_name": args.class_name or subject.get("class_name"),
                      "events": events}, indent=2))
    return 0


def cmd_surface_verify(args: argparse.Namespace) -> int:
    store = _surface_store(args)
    events = store.history(args.surface_id, class_name=args.class_name, limit=1, event_id=args.event_id)
    if not events:
        subject = f"event {args.event_id}" if args.event_id is not None else "this surface/class"
        missing = "" if store.path.exists() else f"; no coverage store at {store.path}"
        raise ValueError(f"no assessment history for {subject}{missing}")
    event = events[-1]
    references = verify_references(args.program, family=args.family, lane=args.lane,
                                   root_override=args.root_override, refs=event["evidence_refs"])
    stored = ("status", "fingerprint", "reviewed_version", "agent", "run_id", "recorded_at",
              "pressure", "reason", "boundary", "axes", "reopen_when")
    print(json.dumps({"surface_id": event["surface_id"], "class_name": event["class_name"],
                      "event_id": event["event_id"], **{key: event.get(key) for key in stored},
                      "references": references}, indent=2))
    return 0


def register_commands(subparsers: argparse._SubParsersAction, *, legacy: bool = False) -> None:
    """Expose one parser/handler contract under dedicated or compatibility names."""
    prefix = "surface-" if legacy else ""

    def common(parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--program", required=True)
        # No default: a default lane silently read another lane's (often empty) store.
        parser.add_argument("--family", required=True, help="Storage family, e.g. web_bounty or binaries.")
        parser.add_argument("--lane", required=True, help="Storage lane, e.g. web, api, apk, exe, mac.")
        parser.add_argument("--root", dest="root_override", help="Explicit local canonical root override.")

    discover = subparsers.add_parser(prefix + "discover", help="Register mapped live surfaces and relevant class questions")
    common(discover)
    discover.add_argument("--input-jsonl", help="Inventory rows with class_names; no review status is inferred")
    discover.add_argument("--xss-canary-sources", help="Import planned XSS canary mapper sources.jsonl as no_assessment inputs; pair with --source-ref")
    for name in ("kind", "host", "surface-key", "input-key", "consumer", "source-ref", "run-id", "fingerprint"):
        discover.add_argument("--" + name)
    discover.add_argument("--class-name", action="append", help="Relevant class question; repeatable")
    discover.set_defaults(func=cmd_surface_discover)

    assess = subparsers.add_parser(prefix + "assess", help="Record an evidence-backed review of one surface/class")
    common(assess)
    assess.add_argument("--surface-id", required=True)
    assess.add_argument("--class-name", required=True)
    assess.add_argument("--status", required=True, choices=("in_progress", "blocked", "bounded_review", "exhausted"),
                        help="Review status; exhausted is a deprecated input alias for bounded_review")
    assess.add_argument("--expected-fingerprint", required=True,
                        help="The surface's current 'fingerprint' from brief --surface-id (a concurrency check; "
                             "'' for unversioned inventory, which also accepts that row's current "
                             "'@mapper-run:<run>' assessed_fingerprint)")
    assess.add_argument("--reviewed-version", default="",
                        help="Build or version actually reviewed, when it differs from the mapped fingerprint")
    assess.add_argument("--evidence-ref", action="append", default=[],
                        help="attempt:<attempt-run-id>:<A-id> or map:<maps-relative-path>; repeatable. An absolute "
                             "MapStore path becomes map:, and a bare A-id resolving in --run-id's stream becomes "
                             "attempt:; other untyped IDs are kept as legacy and reported unverified")
    assess.add_argument("--reason", required=True)
    assess.add_argument("--pressure", default="", help="Optional class-specific state, e.g. XSS warm")
    assess.add_argument("--boundary", default="", help="Exact scoped conclusion, required for bounded_review; "
                        "if a browser rule held (CSP, sandboxed iframe), name the browser version")
    assess.add_argument("--axis", action="append", default=[], help="Tested dimension, required for bounded_review; repeatable")
    assess.add_argument("--reopen-when", default="",
                        help="What would bring someone back, required for blocked and bounded_review")
    assess.add_argument("--agent", help="Assessing role[:worker-id], e.g. bunny-hunter:w7; "
                                        "required unless ME_AGENT is set")
    assess.add_argument("--run-id", help="Assessment run identity; defaults to UTC timestamp")
    assess.set_defaults(func=cmd_surface_assess)

    brief = subparsers.add_parser(prefix + "brief", help="Bounded mapped-versus-tested class coverage")
    common(brief)
    brief.add_argument("--class-name")
    brief.add_argument("--host")
    brief.add_argument("--surface-id", help="One surface: its identity, current fingerprint, and class rows")
    brief.add_argument("--unclassified", action="store_true",
                       help="List the mapped surfaces that have no class question yet, instead of questions; "
                            "rediscover one with --class-name to give it one")
    brief.add_argument("--limit", type=int, default=50)
    brief.add_argument("--offset", type=int, default=0, help="Page offset; follow next_offset until null")
    brief.set_defaults(func=cmd_surface_brief)

    history = subparsers.add_parser(prefix + "history", help="Bounded assessment history for one mapped surface/class")
    common(history)
    history.add_argument("--surface-id", help="Required unless --event-id is given")
    history.add_argument("--class-name", help="Required unless --event-id is given")
    history.add_argument("--limit", type=int, default=50)
    history.add_argument("--event-id", type=int, help="Read one exact assessment event; surface/class optional")
    history.set_defaults(func=cmd_surface_history)

    if not legacy:
        verify = subparsers.add_parser("verify", help="Read-only audit of current assessment evidence pointers")
        common(verify)
        verify.add_argument("--surface-id", help="Required unless --event-id is given")
        verify.add_argument("--class-name", help="Required unless --event-id is given")
        verify.add_argument("--event-id", type=int,
                            help="Audit one assessment event (its stored status and pointers); surface/class optional")
        verify.set_defaults(func=cmd_surface_verify)


def build_parser() -> argparse.ArgumentParser:
    parser = _JsonErrorParser(description="Mapped live-surface coverage coordination")
    register_commands(parser.add_subparsers(dest="command"))
    accept_json(parser)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not hasattr(args, "func"):
        parser.print_help(sys.stderr)
        return 1
    try:
        return int(args.func(args) or 0)
    except ValueError as exc:
        # Same object on both streams, so `2>/dev/null` or stdout parsing still sees it.
        error = json.dumps({"ok": False, "error": str(exc)})
        print(error)
        print(error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    run_cli(main)
