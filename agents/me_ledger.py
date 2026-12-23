#!/usr/bin/env python3
"""Check whether a finding is already in the ledger (dedupe), add a verified one, and mark files covered."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents import duplicate_risk
from agents.agent_session import current_agent_session
from agents.cli_parser import AgentParser, accept_json, run_cli
from agents.coverage_store import CoverageStore, is_reviewed_coverage_entry
from agents.coverage import register_commands
from agents.finding_visibility import is_confirmed_finding, stored_submission, visible_for_default_work
from agents.ledger import ledger_add, ledger_check, ledger_get, ledger_list, ledger_path, update_team_finding
from agents.ledger_tombstones import skip_message, tombstone_guard
from agents.map_store import finding_headline
from agents.snapshot_identity import _normalize_version_label, get_snapshot_identity
from agents.storage_resolver import default_root, resolve_storage
from agents.web_finding_identity import finding_web_route, is_legacy_web_label, web_route
from bounty_core.finding import normalize_severity

DEFAULT_AGENT = os.environ.get("ME_AGENT") or "codex"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _default_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _normalize_program(program: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(program or "").strip())
    if not cleaned:
        raise ValueError("program is required")
    return cleaned


def _normalize_relpath(value: str) -> str:
    relpath = str(value or "").strip().replace("\\", "/")
    while relpath.startswith("./"):
        relpath = relpath[2:]
    return relpath


def _normalize_class_name(value: str) -> str:
    text = str(value or "").strip().lower().replace("_", "-")
    while "--" in text:
        text = text.replace("--", "-")
    if not text:
        raise ValueError("class name is required")
    return text


def _slugify_filename(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "").strip()) or "unknown"


def _safe_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _root_override(args: argparse.Namespace) -> str | Path | None:
    return getattr(args, "root_override", None)


def _ghost_root(
    program: str,
    lane: str = "apk",
    family: str = "binaries",
    *,
    root_override: str | Path | None = None,
) -> Path:
    layout = resolve_storage(
        _normalize_program(program),
        family=family,
        lane=lane,
        root_override=root_override,
        create=False,  # only readers come through here; a read never creates a program tree
    )
    return layout.ledgers_root


def _coverage_root(
    program: str,
    lane: str = "apk",
    family: str = "binaries",
    *,
    root_override: str | Path | None = None,
) -> Path:
    return _ghost_root(program, lane=lane, family=family, root_override=root_override)


def _coverage_path(
    program: str,
    lane: str = "apk",
    family: str = "binaries",
    *,
    root_override: str | Path | None = None,
) -> Path:
    return _coverage_root(program, lane=lane, family=family, root_override=root_override) / "coverage.json"


def _shared_brain_index_path(
    program: str,
    lane: str = "apk",
    family: str = "binaries",
    *,
    root_override: str | Path | None = None,
) -> Path:
    return _ghost_root(program, lane=lane, family=family, root_override=root_override) / "shared_brain" / "index.json"


def _default_coverage(program: str) -> dict[str, Any]:
    return {
        "version": 1,
        "program": _normalize_program(program),
        "created_at": _utc_now(),
        "updated_at": _utc_now(),
        "snapshots": {},
    }


def _read_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.exists():
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path} can't be read ({exc}); repair or restore it, then run this again") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path} isn't a JSON object; repair or restore it, then run this again")
    return data


def next_fid(findings: list[dict[str, Any]], prefix: str = "D") -> str:
    normalized_prefix = (prefix or "D").strip().upper() or "D"
    max_value = 0
    for finding in findings:
        fid = str(finding.get("fid", "")).strip().upper()
        if not fid.startswith(normalized_prefix):
            continue
        suffix = fid[len(normalized_prefix) :]
        if suffix.isdigit():
            max_value = max(max_value, int(suffix))
    return f"{normalized_prefix}{max_value + 1:02d}"


def _load_shared_brain_candidates(
    program: str,
    lane: str = "apk",
    family: str = "binaries",
    *,
    root_override: str | Path | None = None,
) -> dict[str, list[str]]:
    path = _shared_brain_index_path(
        program,
        lane=lane,
        family=family,
        root_override=root_override,
    )
    payload = _read_json(path, {})
    files = payload.get("files", {})
    if not isinstance(files, dict):
        return {}

    classes: dict[str, set[str]] = {}
    for relpath, metadata in files.items():
        if not isinstance(metadata, dict):
            continue
        normalized_path = _normalize_relpath(str(relpath))
        if not normalized_path:
            continue

        signals = metadata.get("signals", {})
        if not isinstance(signals, dict):
            continue

        hinted_classes: set[str] = set()

        class_scores = signals.get("class_scores", {})
        if isinstance(class_scores, dict):
            for class_name, score in class_scores.items():
                if _safe_int(score) > 0:
                    hinted_classes.add(_normalize_class_name(str(class_name)))

        sinks = signals.get("sinks", [])
        if isinstance(sinks, list):
            for sink in sinks:
                if not isinstance(sink, dict):
                    continue
                class_hints = sink.get("class_hints", [])
                if not isinstance(class_hints, list):
                    continue
                for class_name in class_hints:
                    text = str(class_name or "").strip()
                    if text:
                        hinted_classes.add(_normalize_class_name(text))

        for class_name in hinted_classes:
            classes.setdefault(class_name, set()).add(normalized_path)

    return {class_name: sorted(paths) for class_name, paths in sorted(classes.items())}


def _load_coverage_payload(
    program: str,
    lane: str = "apk",
    family: str = "binaries",
    *,
    root_override: str | Path | None = None,
) -> dict[str, Any]:
    return _read_json(
        _coverage_path(program, lane=lane, family=family, root_override=root_override),
        _default_coverage(program),
    )


def _examined_files(payload: dict[str, Any], class_name: str, snapshot_id: str | None = None) -> set[str]:
    snapshots = payload.get("snapshots", {})
    if not isinstance(snapshots, dict):
        return set()

    if snapshot_id:
        snapshot_items = [(snapshot_id, snapshots.get(snapshot_id))]
    else:
        snapshot_items = list(snapshots.items())

    examined: set[str] = set()
    normalized_class = _normalize_class_name(class_name)
    for _, snapshot_payload in snapshot_items:
        if not isinstance(snapshot_payload, dict):
            continue
        classes = snapshot_payload.get("classes", {})
        if not isinstance(classes, dict):
            continue
        class_bucket = classes.get(normalized_class, {})
        if not isinstance(class_bucket, dict):
            continue
        files = class_bucket.get("files", {})
        if not isinstance(files, dict):
            continue
        for relpath, entry in files.items():
            # Historical finding imports auto-marked coverage without a static review.
            if not is_reviewed_coverage_entry(entry):
                continue
            normalized = _normalize_relpath(str(relpath))
            if normalized:
                examined.add(normalized)
    return examined


def _recorded_target_root(
    program: str,
    lane: str = "apk",
    family: str = "binaries",
    *,
    root_override: str | Path | None = None,
) -> Path | None:
    """Return the program's recorded local target tree, or None when it has none."""
    index_path = _shared_brain_index_path(
        program,
        lane=lane,
        family=family,
        root_override=root_override,
    )
    payload = _read_json(index_path, {})
    # Test the raw value: Path("") is "." (the cwd), which made an absent root look recorded.
    recorded = str(payload.get("target_root") or "").strip()
    if recorded:
        return Path(recorded).expanduser().resolve(strict=False)

    explicit = str(os.environ.get("SNAPSHOT_TARGET_ROOT") or "").strip()
    if explicit:
        return Path(explicit).expanduser().resolve(strict=False)
    return None


def _resolve_target_root(
    program: str,
    lane: str = "apk",
    family: str = "binaries",
    *,
    root_override: str | Path | None = None,
) -> Path:
    recorded = _recorded_target_root(program, lane=lane, family=family, root_override=root_override)
    return recorded if recorded is not None else Path.cwd().resolve(strict=False)


def _resolve_snapshot(
    program: str,
    version_label: str | None,
    *,
    lane: str = "apk",
    family: str = "binaries",
    root_override: str | Path | None = None,
) -> dict[str, Any]:
    """Identify the target snapshot from its recorded tree; never from the cwd.

    Hashing an unrecorded cwd hangs from a large directory (every file under ~ is
    read) and from a checkout it stamps that repository's commit. A program with
    no local target tree, such as any web lane, gets a version-label identity.
    """
    target_root = _recorded_target_root(program, lane=lane, family=family, root_override=root_override)
    if target_root is None:
        return {
            "version_label": _normalize_version_label(version_label),
            "git_head": None,
            "manifest_hash": None,
            "snapshot_id": "",
        }
    return get_snapshot_identity(target_root, version_label=version_label)


def _no_ledger(args: argparse.Namespace) -> dict[str, str]:
    """A warning when this lane has no ledger, so an empty answer isn't read as "nothing was ever found"."""
    path = ledger_path(args.program, lane=args.lane, family=args.family, root_override=_root_override(args))
    if path.exists():
        return {}
    return {"warning": f"no findings ledger at {path}; nothing is recorded in this lane, so check "
                       "--program, --family and --lane before reading this as no prior findings"}


def cmd_check(args: argparse.Namespace) -> int:
    root_override = _root_override(args)
    exists, fid = ledger_check(
        args.program,
        _normalize_relpath(args.file),
        _normalize_class_name(args.class_name),
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    if not exists or not fid:
        print(json.dumps({"exists": False, **_no_ledger(args)}))
        return 0

    finding = ledger_get(
        args.program,
        fid,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    if args.snapshot:
        sightings = []
        if isinstance(finding, dict):
            sightings = finding.get("sightings", [])
        if not any(
            str(item.get("snapshot_id") or "") == str(args.snapshot)
            for item in sightings
            if isinstance(item, dict)
        ):
            print(json.dumps({"exists": False}))
            return 0

    print(
        json.dumps(
            {
                "exists": True,
                "fid": fid,
                "finding": finding,
            },
            indent=2,
        )
    )
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    """Return one explicitly named finding, including closed findings."""
    fid = str(args.fid).strip()
    if not fid:
        raise ValueError("finding fid is required")
    finding = ledger_get(
        args.program,
        fid,
        lane=args.lane,
        family=args.family,
        root_override=_root_override(args),
    )
    print(json.dumps({"exists": finding is not None, "fid": fid, "finding": finding, **({} if finding else _no_ledger(args))}, indent=2))
    return 0


VERIFICATION_REQUIRED_MESSAGE = (
    "[me_ledger] add refused: pass --verification with a pointer to an independent "
    "verifier's 'reproduced, boundary crossed' verdict (e.g. attempt:<run-id>:<attempt-id>). "
    "Get one from a fresh verifier first; the hunter's own conclusion does not count."
)


def _keep_recorded(stored: dict[str, Any], finding: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """What a repeated add may still write to a finding that's already recorded, and what it left alone.

    Someone may have corrected the severity, review tier or status since. An add
    says "I saw this too", so it only fills gaps; ``--edit-finding`` changes a value.
    """
    write, kept = {}, []
    for key, value in finding.items():
        recorded = stored.get(key)
        blank = recorded in (None, "") or (key == "severity" and recorded == "UNKNOWN")
        if blank or recorded == value or key in ("type", "class_name", "file", *duplicate_risk.FIELDS):
            write[key] = value
        elif key not in ("agent", "agent_session", "review_tier", "status"):
            kept.append(f"{key} stays {recorded} (you passed {value})")
    # The sighting takes its state from these; without them Core repeats the finding's own.
    return {k: v for k, v in write.items() if k not in ("review_tier", "status")}, kept


def cmd_add(args: argparse.Namespace) -> int:
    verification = str(getattr(args, "verification", "") or "").strip()
    if not verification:
        print(VERIFICATION_REQUIRED_MESSAGE, file=sys.stderr)
        return 2
    root_override = _root_override(args)
    snapshot = _resolve_snapshot(
        args.program,
        args.version_label,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    finding = {
        "type": args.type,
        "class_name": _normalize_class_name(args.class_name),
        "file": _normalize_relpath(args.file),
        "severity": normalize_severity(args.severity),
        "review_tier": "PENDING_REVIEW",
        "status": "active",
        "agent": args.agent,
        "fid_prefix": args.fid_prefix,
        "verification": verification,
    }
    # The writing agent (Herdr pane, CLI session), so Bounty Board can attach to it from the report.
    writer = current_agent_session()
    if writer:
        finding["agent_session"] = writer
    for extra_attr, extra_key in (
        ("scoring_authority", "scoring_authority"),
        ("severity_rationale", "severity_rationale"),
        ("program_constraint", "program_constraint"),
    ):
        extra_value = str(getattr(args, extra_attr, "") or "").strip()
        if extra_value:
            finding[extra_key] = extra_value
    try:
        finding.update(duplicate_risk.fields(getattr(args, "duplicate_risk", ""), getattr(args, "duplicate_risk_reason", "")))
    except ValueError as exc:
        print(f"[me_ledger] {exc}", file=sys.stderr)
        return 2
    guard = tombstone_guard(args.program, family=args.family, lane=args.lane, root_override=root_override)
    tombstoned = guard.match(finding) if guard else None
    if tombstoned:
        print(f"[me_ledger] {skip_message(tombstoned, 'me_ledger add')}", file=sys.stderr)
        return 1
    known, known_fid = ledger_check(args.program, finding["file"], finding["class_name"], finding_type=finding["type"],
                                    lane=args.lane, family=args.family, root_override=root_override)
    record, kept = finding, []
    if known:
        stored = ledger_get(args.program, str(known_fid), lane=args.lane, family=args.family, root_override=root_override)
        record, kept = _keep_recorded(stored or {}, finding)
    is_new_fid, fid = ledger_add(
        args.program,
        record,
        str(snapshot.get("snapshot_id") or ""),
        str(snapshot.get("version_label") or ""),
        _default_run_id(),
        args.agent,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    if is_new_fid:
        # The ledger owns the FID; this follow-up creates only its evidence
        # packet and navigation, never a competing generated report.
        update_team_finding(
            args.program, {"fid": fid}, family=args.family, lane=args.lane,
            root_override=root_override, write_report=False, refresh=True,
        )
    entry = ledger_get(
        args.program,
        str(fid or ""),
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    receipt = {
        "added": bool(is_new_fid),
        "duplicate": not bool(is_new_fid),
        "snapshot_id": snapshot.get("snapshot_id"),
        "version_label": snapshot.get("version_label"),
        "finding": entry,
    }
    if kept:
        receipt["not_changed"] = (f"{fid} was already recorded, so its {'; '.join(kept)}. To change it: "
                                  f"bbh agents/manual_hunter.py {args.program} --lane {args.lane} "
                                  f"--edit-finding {fid} --patch-file <json>")
    # First and last, because agents read this 57-line receipt through `head` or `tail`; in the JSON, because some parse it.
    opens = finding_headline(args.program, {**finding, "fid": fid}, family=args.family, lane=args.lane,
                             root=root_override, added=bool(is_new_fid))
    missing = duplicate_risk.reminder(entry or {**finding, "fid": fid}, program=args.program, lane=args.lane) if is_new_fid else ""
    if missing:
        receipt["duplicate_risk_missing"] = missing
    if opens:
        receipt = {"opens": opens, **receipt, "next": opens}
    print(json.dumps(receipt, indent=2))
    return 0


def cmd_cover(args: argparse.Namespace) -> int:
    root_override = _root_override(args)
    class_name = _normalize_class_name(args.class_name)
    snapshot = _resolve_snapshot(
        args.program,
        args.version_label,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    target_root = _resolve_target_root(
        args.program,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    store = CoverageStore(
        args.program,
        target_root,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    snapshot_id = str(snapshot.get("snapshot_id") or "")
    stored = store.mark_examined(
        vuln_class=class_name,
        files=[_normalize_relpath(args.file)],
        method=args.agent,
        status="done",
        run_id=_default_run_id(),
        snapshot_id=snapshot_id,
        version_label=str(snapshot.get("version_label") or ""),
    )
    if not stored:
        raise ValueError(
            f"nothing recorded: {_normalize_relpath(args.file)!r} is not in this lane's shared-brain index "
            f"({_shared_brain_index_path(args.program, lane=args.lane, family=args.family, root_override=root_override)}); "
            "pass the file's indexed relative path. A URL or live surface goes to bbh agents/coverage.py"
        )
    candidates = _load_shared_brain_candidates(
        args.program,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    ).get(class_name, [])
    uncovered = len(store.get_unexplored(class_name, candidates, snapshot_id=snapshot_id))

    print(
        json.dumps(
            {
                "covered": True,
                "program": _normalize_program(args.program),
                "class_name": class_name,
                "file": _normalize_relpath(args.file),
                "remaining_unexplored": uncovered,
                "coverage_path": str(store.path),
            },
            indent=2,
        )
    )
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    root_override = _root_override(args)
    findings = visible_for_default_work(
        ledger_list(
            args.program,
            snapshot_id=args.snapshot,
            version_label=args.version_label,
            lane=args.lane,
            family=args.family,
            root_override=root_override,
        ),
        include_closed=bool(getattr(args, "include_closed", False)),
    )

    print(
        json.dumps(
            {
                "program": _normalize_program(args.program),
                "ledger_path": str(
                    ledger_path(args.program, lane=args.lane, family=args.family, root_override=root_override)
                ),
                "findings": findings,
                **({} if findings else _no_ledger(args)),
            },
            indent=2,
        )
    )
    return 0


def cmd_prior_work(args: argparse.Namespace) -> int:
    """Answer an exact file/class prior-proof question without exposing reports."""
    file_name = _normalize_relpath(args.file)
    if not file_name:
        raise ValueError("file is required")
    class_name = _normalize_class_name(args.class_name)
    confirmed = submitted = duplicate = False
    web_lookup = args.family == "web_bounty" and args.lane in {"web", "api"} and bool(web_route(file_name))
    requested_route = web_route(file_name) if web_lookup else ""
    incomplete = False
    for finding in ledger_list(
        args.program,
        lane=args.lane,
        family=args.family,
        root_override=_root_override(args),
    ):
        stored_class = str(finding.get("class_name") or "").strip()
        if not stored_class or _normalize_class_name(stored_class) != class_name:
            continue
        stored_file = _normalize_relpath(finding.get("file"))
        if web_lookup:
            route = finding_web_route(finding)
            if is_legacy_web_label(finding) and not route:
                incomplete = True
            if route != requested_route:
                continue
        elif stored_file != file_name:
            continue
        submission = stored_submission(finding)
        confirmed |= is_confirmed_finding(finding)
        submitted |= submission["state"] == "submitted"
        duplicate |= submission.get("result") == "duplicate"
    response = {
        "program": _normalize_program(args.program),
        "file": file_name,
        "class_name": class_name,
        "known_prior_work": confirmed or submitted or duplicate,
        "confirmed": confirmed,
        "submitted": submitted,
        "duplicate": duplicate,
    }
    if incomplete and not response["known_prior_work"]:
        response["identity_incomplete"] = True
        response["warning"] = "Some same-class web findings lack an unambiguous route; this miss is not definitive."
    if not response["known_prior_work"]:
        response.update(_no_ledger(args))
    print(json.dumps(response, indent=2))
    return 0


def cmd_unexplored(args: argparse.Namespace) -> int:
    root_override = _root_override(args)
    all_candidates = _load_shared_brain_candidates(
        args.program,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    )
    if args.class_name:
        requested = _normalize_class_name(args.class_name)
        class_names = [requested]
    else:
        class_names = sorted(all_candidates)

    classes: dict[str, dict[str, Any]] = {}
    for class_name in class_names:
        candidates = all_candidates.get(class_name, [])
        coverage = _load_coverage_payload(
            args.program,
            lane=args.lane,
            family=args.family,
            root_override=root_override,
        )
        snapshot = _resolve_snapshot(
            args.program,
            args.version_label,
            lane=args.lane,
            family=args.family,
            root_override=root_override,
        )
        examined = sorted(_examined_files(coverage, class_name, snapshot_id=str(snapshot.get("snapshot_id") or "")))
        unexplored = [candidate for candidate in candidates if candidate not in set(examined)]
        classes[class_name] = {
            "candidate_count": len(candidates),
            "examined_count": len(examined),
            "unexplored_count": len(unexplored),
            "unexplored": unexplored,
            "coverage_path": str(
                _coverage_path(args.program, lane=args.lane, family=args.family, root_override=root_override)
            ),
        }

    response: dict[str, Any] = {
        "program": _normalize_program(args.program),
        "shared_brain_path": str(
            _shared_brain_index_path(args.program, lane=args.lane, family=args.family, root_override=root_override)
        ),
        "classes": classes,
    }
    if not _shared_brain_index_path(
        args.program,
        lane=args.lane,
        family=args.family,
        root_override=root_override,
    ).exists():
        response["warning"] = "shared_brain index not found; no candidate surfaces available"

    print(json.dumps(response, indent=2))
    return 0


def _add_common_arguments(
    parser: argparse.ArgumentParser,
    *,
    include_file: bool = True,
    include_class: bool = True,
    include_root: bool = True,
) -> None:
    parser.add_argument("--program", required=True)
    # No default: a default lane silently read another lane's (often empty) ledger, so recorded findings looked new.
    parser.add_argument("--family", required=True, help="Storage family, e.g. binaries or web_bounty.")
    parser.add_argument("--lane", required=True, help="Storage lane, e.g. apk, exe, mac, web, api.")
    if include_root:
        parser.add_argument("--root", dest="root_override", help="Explicit local canonical root override.")
    if include_file:
        parser.add_argument("--file", required=True)
    if include_class:
        parser.add_argument("--class", "--class-name", dest="class_name", required=True)


def build_parser() -> argparse.ArgumentParser:
    parser = AgentParser(description="Ghost ledger coordination")
    subparsers = parser.add_subparsers(dest="command")

    check_parser = subparsers.add_parser("check", help="Check if a finding already exists")
    _add_common_arguments(check_parser)
    check_parser.add_argument("--snapshot")
    check_parser.set_defaults(func=cmd_check)

    get_parser = subparsers.add_parser("get", help="Look up one finding by FID, including closed findings")
    _add_common_arguments(get_parser, include_file=False, include_class=False)
    get_parser.add_argument("--fid", required=True)
    get_parser.set_defaults(func=cmd_get)

    add_parser = subparsers.add_parser("add", help="Add a finding to the ledger")
    _add_common_arguments(add_parser)
    add_parser.add_argument("--type", required=True)
    add_parser.add_argument("--severity", required=True)
    add_parser.add_argument(
        "--scoring-authority",
        default="",
        help="Severity authority used for this rating (program rule, platform rubric, or CVSS).",
    )
    add_parser.add_argument(
        "--severity-rationale",
        default="",
        help="One evidence-based line naming the demonstrated impact behind the rating.",
    )
    add_parser.add_argument(
        "--program-constraint",
        default="",
        help="Scope rule or cap that changed or capped the rating, if any.",
    )
    add_parser.add_argument(
        "--duplicate-risk",
        default="",
        help="How likely someone already reported it: LOW, MEDIUM, HIGH or UNKNOWN (no data).",
    )
    add_parser.add_argument(
        "--duplicate-risk-reason",
        default="",
        help="One line on why, such as what you had to get past.",
    )
    add_parser.add_argument(
        "--verification",
        default="",
        help="Required: pointer to the independent verifier's 'reproduced, boundary crossed' verdict.",
    )
    add_parser.add_argument("--agent", default=DEFAULT_AGENT)
    add_parser.add_argument("--fid-prefix", default="D")
    add_parser.add_argument("--version", dest="version_label")
    add_parser.set_defaults(func=cmd_add)

    cover_parser = subparsers.add_parser("cover", help="Mark a file/class surface as explored")
    _add_common_arguments(cover_parser)
    cover_parser.add_argument("--agent", default=DEFAULT_AGENT)
    cover_parser.add_argument("--version", dest="version_label")
    cover_parser.set_defaults(func=cmd_cover)

    register_commands(subparsers, legacy=True)

    list_parser = subparsers.add_parser("list", help="List current findings")
    _add_common_arguments(list_parser, include_file=False, include_class=False)
    list_parser.add_argument("--snapshot")
    list_parser.add_argument("--version", dest="version_label")
    list_parser.add_argument("--include-closed", action="store_true", help="Include confirmed, submitted, and dropped findings.")
    list_parser.set_defaults(func=cmd_list)

    prior_parser = subparsers.add_parser("prior-work", help="Ask if this exact file/class has confirmed or submitted work")
    _add_common_arguments(prior_parser)
    prior_parser.set_defaults(func=cmd_prior_work)

    unexplored_parser = subparsers.add_parser("unexplored", help="List unexplored surfaces by class")
    _add_common_arguments(unexplored_parser, include_file=False, include_class=False)
    unexplored_parser.add_argument("--class", "--class-name", dest="class_name")
    unexplored_parser.add_argument("--version", dest="version_label")
    unexplored_parser.set_defaults(func=cmd_unexplored)

    accept_json(parser)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not hasattr(args, "func"):
        parser.print_help(sys.stderr)
        return 1
    try:
        args.root_override = default_root(args.root_override)
        # Core's ledger resolves its own path, so refuse "." and ".." and name a second tree here.
        resolve_storage(args.program, family=args.family, lane=args.lane, root_override=args.root_override)
        return int(args.func(args) or 0)
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    run_cli(main)
