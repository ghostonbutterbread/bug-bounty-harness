#!/usr/bin/env python3
"""Record a known external blocker (account, login, access), check for one before retrying, and brief what is still open."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bounty_core import BlockerStore  # noqa: E402
from bounty_core.evidence import redact_event_value  # noqa: E402

from agents.cli_parser import AgentParser, accept_json, run_cli  # noqa: E402
from agents.storage_resolver import default_root, resolve_storage  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = AgentParser(description=__doc__)
    parser.add_argument("--root", help="Shared storage base override (test/local use)")
    parser.add_argument("--family", default="web_bounty")
    parser.add_argument("--lane", default="web")
    subparsers = parser.add_subparsers(dest="command", required=True)

    record = subparsers.add_parser("record", aliases=["add"], help="Record an external blocker the agent cannot solve")
    record.add_argument("--program", required=True)
    record.add_argument("--producer", required=True)
    record.add_argument("--model-id", help="Optional model identifier for AI-review attribution")
    record.add_argument("--run-id", required=True)
    record.add_argument("--subject", required=True, help="Exact route, operation, or flow being gated")
    record.add_argument("--test-scope", required=True)
    record.add_argument("--blocker-key", required=True, help="Stable prerequisite key")
    record.add_argument("--blocker-type", required=True)
    record.add_argument("--reason", required=True)
    record.add_argument("--state", choices=("open", "resolved", "superseded"), default="open")
    record.add_argument("--unblock-condition", help="External action that wakes an open blocker; omit for resolved/superseded events")
    record.add_argument("--account-ref", action="append", default=[])
    record.add_argument("--capability")
    record.add_argument("--fixture")
    record.add_argument("--remediation-evidence", help="Sanitized attempt reference or attestation showing feasible authorized remedies were exhausted")
    record.add_argument("--attempt-ref")
    record.add_argument("--artifact-ref")
    record.add_argument("--details-json", default="{}")

    check = subparsers.add_parser("check", help="Check for known open blockers before spending effort")
    check.add_argument("--program", required=True)
    check.add_argument("--subject", required=True)
    check.add_argument("--test-scope", required=True)
    check.add_argument("--blocker-key")

    brief = subparsers.add_parser("brief", help="Return open blockers from one completed run")
    brief.add_argument("--program", required=True)
    brief.add_argument("--run-id", required=True)
    brief.add_argument("--limit", type=int, default=100)

    query = subparsers.add_parser("query", help="Diagnostic blocker read; not required for ordinary testing")
    query.add_argument("--program", required=True)
    query.add_argument("--intent", choices=("events", "active"), default="events")
    query.add_argument("--subject")
    query.add_argument("--test-scope")
    query.add_argument("--blocker-key")
    query.add_argument("--limit", type=int, default=100)

    listing = subparsers.add_parser("list", aliases=["show", "get"], help="Every open blocker for the program")
    listing.add_argument("--program", required=True)
    listing.add_argument("--text", "--query", dest="text", default="", help="Only blockers mentioning every one of these words")
    listing.add_argument("--blocker-id", "--id", dest="blocker_id", help="Only this blocker")

    for command in (record, check, brief, query, listing):
        # Agents put these on either side of the subcommand; SUPPRESS keeps a value given before it.
        command.add_argument("--family", default=argparse.SUPPRESS)
        command.add_argument("--lane", default=argparse.SUPPRESS)
        command.add_argument("--root", default=argparse.SUPPRESS)
        accept_json(command)
    return parser


def _details(value: str) -> dict[str, Any]:
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as error:
        raise ValueError(f"--details-json must be a JSON object: {error.msg}") from error
    if not isinstance(parsed, dict):
        raise ValueError("--details-json must be a JSON object")
    return parsed


GENERIC_WORDS = frozenset("and any api app are com for from has have https http into its login net not off org page the "
                          "this via web with www you redacted".split())


def _words(*values: Any) -> set[str]:
    """Distinctive words: hosts and route parts split up, short and generic ones dropped."""
    found = re.findall(r"[a-z0-9]+", " ".join(str(value or "") for value in values).casefold())
    return {word for word in found if len(word) > 2 and word not in GENERIC_WORDS and not word.isdigit()}


def related_blockers(rows: list[dict[str, Any]], *, program: str, subject: str, test_scope: str) -> list[dict[str, Any]]:
    """Open blockers for the same subject or the same scope, then those sharing at least two distinctive words.

    Subject and scope are free text written by different agents, so equality of
    both almost never holds; the caller reads these and decides whether one applies.
    """
    ignored = _words(program)
    wanted = _words(subject, test_scope) - ignored
    scored = []
    for row in rows:
        shared = wanted & (_words(row["subject"], row["test_scope"], row["blocker_key"]) - ignored)
        same = row["subject"] == subject or row["test_scope"] == test_scope
        if same or (shared and len(shared) >= min(2, len(wanted))):
            scored.append((not same, -len(shared), row["blocker_key"], row, sorted(shared)))
    scored.sort(key=lambda item: item[:3])
    return [{**_brief_item(row), "shared_words": shared} for *_, row, shared in scored]


def _store(args: argparse.Namespace) -> BlockerStore:
    # Core opens its own path: resolve it here first, for the shared root, the name check and the second-tree warning.
    resolve_storage(args.program, family=args.family, lane=args.lane, root_override=args.root)
    return BlockerStore(args.program, family=args.family, lane=args.lane, root_override=default_root(args.root))


def _no_lane(store: BlockerStore) -> dict[str, str]:
    """A warning when the program lane doesn't exist, so a typo isn't read as "nothing blocks this"."""
    lane_root = store.root.parent
    if lane_root.is_dir():
        return {}
    return {"warning": f"no program lane at {lane_root}; check --program, --family and --lane"}


def _as_stored(**values: str | None) -> dict[str, str]:
    """The given values as `record` stores them, so a subject that gets redacted still matches itself."""
    return redact_event_value({field: value.strip() for field, value in values.items() if value is not None})


def _open_rows(store: BlockerStore, *, run_id: str | None = None) -> list[dict[str, Any]]:
    """Every subject and scope still waiting on a blocker key; every read of open blockers goes through here.

    The key names the prerequisite, so resolving it frees everything that waited
    on it. A superseded event retires only the subject and scope it names. With
    ``run_id``, the rows are that run's own, even if a later run recorded the same blocker again.
    """
    waiting: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    for row in store.query(limit=sys.maxsize):
        places, place = waiting.setdefault(row["blocker_key"], {}), (row["subject"], row["test_scope"])
        if row["lifecycle"] == "resolved":
            places.clear()
        elif row["lifecycle"] == "superseded":
            places.pop(place, None)
        elif run_id is None or row.get("run_id") == run_id:
            places[place] = row
    return [row for places in waiting.values() for row in places.values()]


def _matching(rows: list[dict[str, Any]], where: dict[str, str]) -> list[dict[str, Any]]:
    return [row for row in rows if all(row[field] == value for field, value in where.items())]


def _limit(args: argparse.Namespace) -> int:
    if args.limit < 0:
        raise ValueError("limit must be non-negative")
    return args.limit


def _brief_item(row: dict[str, Any]) -> dict[str, Any]:
    return {key: row.get(key) for key in (
        "blocker_id", "blocker_key", "blocker_type", "subject", "test_scope", "reason",
        "unblock_condition", "account_refs", "capability", "fixture", "attempt_ref", "artifact_ref",
    )}


def run(args: argparse.Namespace) -> dict[str, Any]:
    store = _store(args)
    result = _run(args, store)
    return result if args.command == "record" else {**result, **_no_lane(store)}


def _run(args: argparse.Namespace, store: BlockerStore) -> dict[str, Any]:
    if args.command == "record":
        details = _details(args.details_json)
        remediation_evidence = str(args.remediation_evidence or "").strip()
        if args.state == "open" and not remediation_evidence:
            raise ValueError("--remediation-evidence is required for open blockers after feasible authorized remediation is exhausted")
        if remediation_evidence:
            details["remediation_evidence"] = remediation_evidence
        return store.record(
            producer=args.producer, run_id=args.run_id, subject=args.subject, test_scope=args.test_scope,
            blocker_key=args.blocker_key, blocker_type=args.blocker_type, reason=args.reason, state=args.state,
            unblock_condition=args.unblock_condition, account_refs=args.account_ref, capability=args.capability,
            fixture=args.fixture, attempt_ref=args.attempt_ref, artifact_ref=args.artifact_ref,
            details=details, model_id=args.model_id,
        )
    if args.command == "check":
        open_rows = _open_rows(store)
        place = _as_stored(subject=args.subject, test_scope=args.test_scope)
        if args.blocker_key:
            blockers, related = _matching(open_rows, _as_stored(blocker_key=args.blocker_key)), []
        else:
            blockers = _matching(open_rows, place)
            related = related_blockers([row for row in open_rows if row not in blockers], program=args.program, **place)
        if blockers:
            next_action = ("If the prerequisite remains outside this agent's authority after that assessment, do not repeat "
                           "the already-failed dead end; preserve the stated unblock condition and continue other runnable work.")
        elif related:
            next_action = (f"No blocker has this exact subject and scope, but {len(related)} open one(s) share its subject, "
                           "its scope or words with it. "
                           "Read related_blockers: if one names the same prerequisite, treat it as known; otherwise continue normal work.")
        else:
            next_action = ("No known external blocker matches this scope. Continue normal work; record one only after feasible "
                           "authorized remediation is exhausted and the remaining action is outside the agent's authority.")
        return {
            "known_blocker": bool(blockers),
            "blockers": [_brief_item(row) for row in blockers],
            "related_blockers": related,
            "open_blockers_total": len(open_rows),
            "remediation_first": (
                "First determine whether this agent can now clear the prerequisite through normal authorized work, "
                "including permitted signup/free-trial enrollment, owned-account or fixture creation, feature setup, "
                "or bounded login recovery. If it can, perform that work and freshly verify the flow; a known blocker is not permission to stop."
            ),
            "next_action": next_action,
        }
    if args.command == "list":
        rows = _open_rows(store)
        wanted = args.text.casefold().split()
        rows = [row for row in rows
                if (not args.blocker_id or row["blocker_id"] == args.blocker_id)
                and all(word in json.dumps(row, ensure_ascii=False).casefold() for word in wanted)]
        return {"open_blocker_count": len(rows), "open_blockers": [{**_brief_item(row), "run_id": row.get("run_id"),
                                                                    "timestamp": row["timestamp"]} for row in rows]}
    if args.command == "brief":
        run_id = _as_stored(run_id=args.run_id)["run_id"]
        if not run_id:
            raise ValueError("run_id is required")
        rows = _open_rows(store, run_id=run_id)
        blockers = [_brief_item(row) for row in rows[:_limit(args)]]
        result = {"run_id": run_id, "open_blocker_count": len(rows), "open_blockers": blockers}
        result["what_happened"] = (
            "The run completed with no externally blocked work."
            if not rows else f"The run completed with {len(rows)} external blocker(s) left open."
            + (f" Showing {len(blockers)}; raise --limit for the rest." if len(blockers) < len(rows) else "")
        )
        result["next_to_push"] = [row["unblock_condition"] for row in blockers]
        return result
    where = _as_stored(subject=args.subject, test_scope=args.test_scope, blocker_key=args.blocker_key)
    if args.intent == "active":
        return {"events": _matching(_open_rows(store), where)[:_limit(args)]}
    # Core stops at the first N, which are the oldest; the newest are the ones that still matter.
    events = store.query(where=where, limit=sys.maxsize)
    shown = events[max(0, len(events) - _limit(args)):]
    return {"events": shown, **({"older_not_shown": len(events) - len(shown)} if len(shown) < len(events) else {})}


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        print(json.dumps(run(args), sort_keys=True))
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    run_cli(main)
