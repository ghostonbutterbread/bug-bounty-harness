"""Python API for the Attempts log of payloads and outcomes; from a shell use scripts/read_attempts.py or append_attempt.py.

Attempts are deliberate, append-only observations. Bounty Core owns their
product-neutral envelope, redaction, persistence, and bounded read mechanics;
BBH callers retain vulnerability-specific fields in the open ``details`` payload
or at the top level during the compatibility migration.
"""

from __future__ import annotations

if __name__ == "__main__":
    raise SystemExit(
        "agents.attempts is a Python library, not a CLI. From a shell, record an Attempt with "
        "bbh scripts/append_attempt.py --help and read past ones with bbh scripts/read_attempts.py --help. For Python use, "
        "see docs/attempt-recording-contract.md in the selected BBH checkout "
        "(locate it with bbh --print-command docs/attempt-recording-contract.md)."
    )

import fcntl
import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Iterator, Mapping
from uuid import uuid4


def _core_import_guidance(exc: ImportError) -> str:
    """Explain a Bounty Core mismatch with the interpreter and module it used."""
    from importlib.util import find_spec

    try:
        # Locate without executing: a stale package may fail in its own __init__.
        spec = find_spec("bounty_core")
    except (ImportError, ValueError):
        spec = None
    core_location = (spec.origin or "namespace package") if spec else "not installed"
    return (
        f"agents.attempts cannot load the Bounty Core it requires ({exc}); "
        f"interpreter: {sys.executable}; bounty_core: {core_location}. "
        "This usually means a system Python, another checkout's .venv, or a "
        "PYTHONPATH pointing at a stale bounty-core clone. Record Attempts "
        "through the selected checkout instead: bbh scripts/append_attempt.py "
        "--help. If that fails the same way, re-sync that checkout to its "
        "requirements.txt pin: (cd \"$(bbh --root)\" && ./setup.sh "
        "--install-python-deps). Do not add another bounty-core checkout to "
        "PYTHONPATH."
    )


try:
    from agents.storage_resolver import WEB_FAMILY, resolve_storage
    from bounty_core.evidence import (
        REQUIRED_EVENT_FIELDS,
        append_event,
        read_events,
        redact_event_value,
        utc_timestamp,
        validate_event,
    )
    from bounty_core.provenance import AI_REVIEWED_BY_FIELD, merge_ai_reviewers
except ImportError as exc:
    if not (exc.name or "").startswith("bounty_core"):
        raise
    raise type(exc)(_core_import_guidance(exc), name=exc.name, path=exc.path) from exc

# Legacy names remain stable while BBH consumers migrate to the generic Core API.
REQUIRED_ATTEMPT_FIELDS = ("timestamp", "tool", "target", "outcome", "stop_reason")


def new_attempt_run_id() -> str:
    """Return a filesystem-safe identifier for one coherent attempt run."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"run-{stamp}-{uuid4().hex[:12]}"


def resolve_attempts_path(
    program: str,
    *,
    run_id: str,
    family: str = WEB_FAMILY,
    lane: str,
    root_override: str | Path | None = None,
    create: bool = True,
) -> Path:
    """Return the generic run-owned Attempts stream for a resolved storage lane.

    Payload family, vulnerability class, target, and parameter remain event
    fields; the canonical filename is never class-specific. ``lane`` has no
    default: a default filed attempts where nobody looked for them. ``create=False``
    resolves without scaffolding the lane layout (which also rewrites its
    ``context/target_profile.json``); the writer creates the run directory.
    """
    normalized_run_id = str(run_id).strip()
    if (
        not normalized_run_id
        or normalized_run_id in {".", ".."}
        or "/" in normalized_run_id
        or "\\" in normalized_run_id
    ):
        raise ValueError("run_id must be a non-empty path-safe identifier")
    layout = resolve_storage(
        program,
        family=family,
        lane=lane,
        root_override=root_override,
        create=create,
    )
    return layout.lane_root / "attempts" / "_runs" / normalized_run_id / "attempts.jsonl"


def append_attempt(
    path: str | Path,
    attempt: Mapping[str, Any],
    *,
    agent_id: str | None = None,
    model_id: str | None = None,
) -> dict[str, Any]:
    """Append a BBH attempt through Bounty Core's canonical evidence writer.

    Preserve the pre-Core BBH required-field contract while Core normalizes the
    equivalent generic event envelope for shared readers.
    """
    missing = [field for field in REQUIRED_ATTEMPT_FIELDS
               if attempt.get(field) is None or not str(attempt[field]).strip()]
    if missing:
        raise ValueError(f"attempt missing required fields: {', '.join(missing)}")
    event = dict(attempt)
    reviewers = merge_ai_reviewers(
        event.get(AI_REVIEWED_BY_FIELD),
        agent_id=agent_id or event.get("agent_id") or event.get("tool"),
        model_id=model_id or event.get("model_id"),
    )
    if reviewers:
        event[AI_REVIEWED_BY_FIELD] = reviewers
    event_path = Path(path)
    if event_path.name == "attempts.jsonl" and event_path.parent.parent.name == "_runs":
        event.setdefault("run_id", event_path.parent.name)
    _end_last_line(event_path)
    return append_event(event_path, event)


def _end_last_line(path: Path) -> None:
    """End a hand-written last line, which would otherwise swallow the next row and hide both.

    Takes the same lock as the Core writer. A row is one write under that lock, so an
    unterminated line seen here is never another writer's row in progress.
    """
    if not path.is_file():
        return
    with path.open("ab+") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        if handle.seek(0, os.SEEK_END):
            handle.seek(-1, os.SEEK_END)
            if handle.read(1) != b"\n":
                handle.write(b"\n")


def redacted_fields(sent: Any, stored: Any, *, path: str = "") -> dict[str, str]:
    """Dotted path to stored value for every field the writer redacted, given what was sent."""
    if isinstance(sent, Mapping) and isinstance(stored, Mapping):
        pairs = [(f"{path}.{key}" if path else str(key), value, stored[str(key)])
                 for key, value in sent.items() if str(key) in stored]
    elif isinstance(sent, (list, tuple)) and isinstance(stored, list):
        pairs = [(f"{path}[{index}]", value, kept) for index, (value, kept) in enumerate(zip(sent, stored))]
    else:
        return {path: stored} if "REDACTED" in str(stored) and sent != stored else {}
    found: dict[str, str] = {}
    for child, value, kept in pairs:
        found.update(redacted_fields(value, kept, path=child))
    return found


def read_attempts(
    path: str | Path,
    *,
    where: Mapping[str, Any] | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:
    """Return bounded canonical attempts filtered by generic top-level fields."""
    return read_events(path, where=where, limit=limit)




def read_attempt_bucket(
    program: str,
    *,
    lane: str,
    family: str = WEB_FAMILY,
    root_override: str | Path | None = None,
    where: Mapping[str, Any] | None = None,
    limit: int = 100,
    run_limit: int = 100,
) -> list[dict[str, Any]]:
    """Read a bounded, newest-first view across one lane's Attempts run streams.

    ``run_limit`` takes the most recently written runs. ``lane`` has no default: a
    default silently read another lane's (often empty) history.

    The run JSONL files remain canonical. This is a read-time bucket query, not
    a second writable index or source of truth. Callers that need a specific
    run may continue to use :func:`read_attempts` with its exact path.
    """
    if limit < 1 or run_limit < 1:
        return []
    layout = resolve_storage(
        program,
        family=family,
        lane=lane,
        root_override=root_override,
        create=False,
    )
    runs_root = layout.lane_root / "attempts" / "_runs"
    if not runs_root.is_dir():
        return []

    events: list[dict[str, Any]] = []
    run_files = sorted(runs_root.glob("*/attempts.jsonl"), key=lambda path: path.stat().st_mtime, reverse=True)
    for run_file in run_files[:run_limit]:
        # The Core reader stops at the first ``limit`` matches, the oldest ones. Read them all, last
        # appended first, so the sort below keeps the newest even when timestamps tie.
        events.extend(reversed(read_attempts(run_file, where=where, limit=sys.maxsize)))

    events.sort(key=lambda event: str(event.get("timestamp", "")), reverse=True)
    return events[:limit]


def iter_lane_attempts(lane_root: str | Path, *, having: str | None = None) -> Iterator[dict[str, Any]]:
    """Yield every valid Attempt in every run stream under one lane root, with no cap.

    ``having`` keeps only events that carry that top-level field with a value,
    checked as text first so lines without it are never parsed as JSON. Like
    :func:`read_attempts`, a damaged or invalid line (including undecodable
    bytes) is skipped, not fatal.
    """
    runs_root = Path(lane_root) / "attempts" / "_runs"
    if not runs_root.is_dir():
        return
    needle = f'"{having}"' if having else ""
    for run_file in sorted(runs_root.glob("*/attempts.jsonl")):
        if not run_file.is_file():
            continue
        with run_file.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if needle and needle not in line:
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        continue
                    event = validate_event(event)
                except ValueError:  # JSONDecodeError is a ValueError
                    continue
                if having and event.get(having) in (None, "", [], {}):
                    continue
                yield event


def redact_attempt_value(value: Any, *, key: str = "") -> Any:
    """Preserve the historic BBH redaction helper name."""
    return redact_event_value(value, key=key)


__all__ = [
    "REQUIRED_ATTEMPT_FIELDS",
    "REQUIRED_EVENT_FIELDS",
    "append_attempt",
    "iter_lane_attempts",
    "new_attempt_run_id",
    "read_attempts",
    "read_attempt_bucket",
    "redact_attempt_value",
    "redacted_fields",
    "resolve_attempts_path",
    "utc_timestamp",
]
