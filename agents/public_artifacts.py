#!/usr/bin/env python3
"""Record public test artifacts we own (posts, pages, files, repos) so they can be reused and cleaned up."""

from __future__ import annotations

import argparse
import inspect
import json
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.cli_parser import AgentParser, accept_json, options_anywhere  # noqa: E402
from agents.storage_resolver import default_root, resolve_storage  # noqa: E402
from bounty_core import PublicArtifactStore  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = AgentParser(description=__doc__)
    parser.add_argument("--root", help="Shared storage base override (test/local use)")
    parser.add_argument("--family", default="web_bounty")
    parser.add_argument("--lane", default="web")
    subparsers = parser.add_subparsers(dest="command", required=True)

    record = subparsers.add_parser("record", help="Append a non-secret owned-artifact lifecycle event")
    record.add_argument("--program", required=True)
    record.add_argument("--event", required=True, choices=("created", "updated", "visibility_changed", "cleanup_pending", "deleted", "cleanup_verified"))
    record.add_argument("--producer", default="public-artifacts")
    record.add_argument("--model-id", help="Optional model identifier for AI-review attribution")
    record.add_argument("--account-ref", required=True, help="Owned account alias or approved non-secret email/username")
    record.add_argument("--artifact-kind", required=True)
    record.add_argument("--url", required=True)
    record.add_argument("--artifact-id")
    record.add_argument("--object-id")
    record.add_argument("--visibility", default="unknown", choices=("private", "unlisted", "community", "public", "unknown"))
    record.add_argument("--purpose")
    record.add_argument("--cleanup-method", help="How cleanup was done; required for a direct (hard) deleted event")
    record.add_argument("--cleanup-verified", action="store_true")
    record.add_argument(
        "--previous-url",
        help="With --event updated: the artifact's recorded URL when a rename moved it to --url",
    )


    current = subparsers.add_parser("current", help="List currently reusable owned artifacts")
    current.add_argument("--program", required=True)
    current.add_argument("--include-cleaned", action="store_true")
    current.add_argument("--limit", type=int, default=100, help="Keep the most recently updated N; older_not_shown counts the rest.")
    options_anywhere(parser)
    accept_json(parser)
    return parser


def _store(args: argparse.Namespace) -> PublicArtifactStore:
    # Core opens its own path: resolve it here first, for the shared root, the name check and the second-tree warning.
    resolve_storage(args.program, family=args.family, lane=args.lane, root_override=args.root)
    return PublicArtifactStore(args.program, family=args.family, lane=args.lane, root_override=default_root(args.root))


def _validate_canonical_url(url: str) -> None:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("--url must be an absolute http(s) artifact URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("--url must be a canonical URL without credentials, query parameters, or a fragment")


def _latest_artifact(store: PublicArtifactStore, artifact_id: str | None) -> dict[str, Any] | None:
    if not artifact_id:
        return None
    return next((row for row in store.current(include_cleaned=True, limit=10_000) if row["artifact_id"] == artifact_id), None)


def _validate_cleanup_event(store: PublicArtifactStore, args: argparse.Namespace) -> None:
    """Soft cleanup goes private -> cleanup_pending -> deleted; a hard delete may
    record ``deleted`` directly at the artifact's recorded visibility."""
    if args.event not in {"cleanup_pending", "deleted", "cleanup_verified"}:
        return
    if not args.artifact_id:
        raise ValueError("artifact_id is required for lifecycle events after creation")
    latest = _latest_artifact(store, args.artifact_id)
    if args.event == "cleanup_pending":
        if args.visibility != "private":
            raise ValueError("cleanup_pending requires --visibility private; make the artifact private before cleanup")
        if latest is None or latest["visibility"] != "private":
            raise ValueError("cleanup_pending requires the artifact's prior recorded visibility to be private")
        return
    if args.event == "deleted" and latest is not None and latest["event"] == "cleanup_pending":
        if args.visibility != "private":
            raise ValueError("deleted after cleanup_pending requires --visibility private")
        return
    if args.event == "deleted":
        if latest is None or latest["event"] in {"deleted", "cleanup_verified"}:
            raise ValueError("deleted requires a live recorded artifact")
        if not args.cleanup_method:
            raise ValueError(
                "a direct deleted event (hard delete) requires --cleanup-method; for soft cleanup make the "
                "artifact private and record cleanup_pending first"
            )
    elif latest is None or latest["event"] != "deleted":
        raise ValueError("cleanup_verified requires a prior deleted event for the same artifact")
    if args.visibility != latest["visibility"]:
        raise ValueError(
            f"{args.event} must repeat the artifact's recorded visibility ({latest['visibility']}); "
            "do not change visibility only to record a deletion"
        )


def _previous_url_kwargs(args: argparse.Namespace) -> dict[str, str]:
    if not args.previous_url:
        return {}
    if args.event != "updated":
        raise ValueError("--previous-url is only valid with --event updated")
    _validate_canonical_url(args.previous_url)
    if "previous_url" not in inspect.signature(PublicArtifactStore.record).parameters:
        raise ValueError("--previous-url needs a bounty-core release with URL-move support; record the move after the pin bump")
    return {"previous_url": args.previous_url}


def run(args: argparse.Namespace) -> dict[str, Any]:
    store = _store(args)
    if args.command == "record":
        _validate_canonical_url(args.url)
        _validate_cleanup_event(store, args)
        moved = _previous_url_kwargs(args)
        return store.record(
            event=args.event,
            producer=args.producer,
            account_ref=args.account_ref,
            artifact_kind=args.artifact_kind,
            url=args.url,
            artifact_id=args.artifact_id,
            object_id=args.object_id,
            visibility=args.visibility,
            purpose=args.purpose,
            cleanup_method=args.cleanup_method,
            cleanup_verified=args.cleanup_verified,
            details={},
            model_id=args.model_id,
            **moved,
        )
    if args.command == "current":
        if args.limit < 0:
            raise ValueError("--limit must be non-negative")
        rows = store.current(include_cleaned=args.include_cleaned, limit=sys.maxsize)
        rows.sort(key=lambda row: row["timestamp"])
        older = max(0, len(rows) - args.limit)
        return {"artifacts": rows[older:], "returned_count": len(rows) - older, "older_not_shown": older}
    raise ValueError(f"unsupported command: {args.command}")


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        print(json.dumps(run(args), sort_keys=True))
    except ValueError as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
