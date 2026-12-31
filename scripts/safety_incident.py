#!/usr/bin/env python3
"""Validate the selected target profile before forwarding to Bounty Core, and retry failed alerts.

    bbh scripts/safety_incident.py retry            # send every alert that never arrived
    bbh scripts/safety_incident.py retry --dry-run  # list them

Recording an incident also retries: its own alert a few times, then older ones that failed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

from bounty_core.safety_incidents import SafetyIncidentStore, main as provider_main
from bounty_core.storage import normalize_family, normalize_lane, normalize_program, resolve_storage

WEBHOOK_ENV = "DISCORD_SAFETY_WEBHOOK_URL"
_WEBHOOK_FILE = Path(".config/bounty-core/safety-webhook-url")
_WEBHOOK_PATTERN = re.compile(r"https://discord\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+\Z")
_MAX_WEBHOOK_BYTES = 4096
RETRY_WAITS = (2, 8, 20)  # seconds before each extra try
_ID = re.compile(r"SI-[0-9a-f]{32}\Z")


def _load_webhook_file() -> str | None:
    """Read only a regular, owner-private file; never include its data in errors."""
    try:
        path = Path.home() / _WEBHOOK_FILE
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_size > _MAX_WEBHOOK_BYTES):
                return None
            raw = os.read(fd, _MAX_WEBHOOK_BYTES + 1)
            if len(raw) > _MAX_WEBHOOK_BYTES:
                return None
            url = raw.decode("utf-8").removesuffix("\n")
            return url if _WEBHOOK_PATTERN.fullmatch(url) else None
        finally:
            os.close(fd)
    except (OSError, UnicodeError, RuntimeError):
        return None


def _use_webhook() -> bool:
    """An explicit environment setting (even empty) wins over the saved file."""
    if WEBHOOK_ENV not in os.environ:
        url = _load_webhook_file()
        if url is None:
            print("safety incident webhook unavailable or insecure; notification not configured", file=sys.stderr)
            return False
        os.environ[WEBHOOK_ENV] = url
    return bool(os.environ[WEBHOOK_ENV])


def _rows(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue  # a line cut off by a crash; the writer keeps the ones around it whole
        if isinstance(row, dict):
            rows.append(row)
    return rows


def undelivered(shared: Path) -> tuple[list[tuple[Path, dict]], int]:
    """Incidents whose alert failed and never went through later, and how many lanes couldn't be read.

    One recorded with --no-notify has no attempt at all, so it isn't counted as failed.
    """
    found, seen, unreadable = [], set(), 0
    for events in sorted(shared.glob("*/*/*/safety_incidents/events.jsonl")):
        try:
            receipts = events.with_name("notifications.jsonl")
            states: dict[str, set] = {}
            for row in _rows(receipts) if receipts.exists() else []:
                states.setdefault(row.get("incident_id"), set()).add(row.get("state"))
            for row in _rows(events):
                tried = states.get(row.get("incident_id"))
                if "category" not in row or not _ID.match(str(row.get("incident_id"))):
                    continue  # a status update, not the incident itself
                if tried and "sent" not in tried and row["incident_id"] not in seen:
                    seen.add(row["incident_id"])  # a program saved under two names holds the same incident twice
                    found.append((events, row))
        except OSError as exc:
            unreadable += 1
            print(f"could not read {events}: {type(exc).__name__}", file=sys.stderr)
    return found, unreadable


def send(event: dict, shared: Path, waits: tuple = RETRY_WAITS) -> str:
    """Try one alert until it arrives. A timeout may have arrived, so that one isn't repeated here."""
    store = SafetyIncidentStore(event["program"], family=event["family"], lane=event["lane"], root_override=shared)
    state = "not-tried"
    for wait in (0, *waits):
        time.sleep(wait)
        state = store.notify(event["incident_id"])["state"]
        if state in ("sent", "delivery-unknown", "not-configured", "invalid-configuration"):
            break
    return state


def retry_failed(shared: Path, *, dry_run: bool = False, quiet: bool = False) -> int:
    pending, unreadable = undelivered(shared)
    if dry_run:
        for _, event in pending:
            print(f"{event['timestamp'][:16]}  {event['program']}/{event['lane']}  {event.get('severity')}  {event['incident_id']}")
        print(f"{len(pending)} alerts never arrived")
        return 1 if unreadable else 0
    if not pending:
        if not quiet:
            print("no failed safety alerts to retry")
        return 1 if unreadable else 0
    if not _use_webhook():
        print(f"{len(pending)} safety alerts still haven't arrived", file=sys.stderr)
        return 1
    failed = []
    for number, (_, event) in enumerate(pending):
        if number:
            time.sleep(1.5)  # the channel's own rate limit
        try:
            state = send(event, shared, waits=RETRY_WAITS[:1])
        except (OSError, ValueError) as exc:
            state = type(exc).__name__
        if state != "sent":
            failed.append(f"{event['incident_id']} ({state})")
    print(f"safety alerts: {len(pending) - len(failed)} of {len(pending)} that had failed were delivered", file=sys.stderr)
    if failed:
        print("still not delivered, tell Ryushe in chat: " + ", ".join(failed), file=sys.stderr)
    return 1 if failed or unreadable else 0


def _record_with_retries(command: list[str], shared: Path) -> int:
    """Record, then keep at the alert until it arrives, and pick up older ones that failed."""
    code = provider_main(command)
    if code == 2:
        return code  # nothing was recorded
    pending, _ = undelivered(shared)
    run_id = next((command[i + 1] for i, word in enumerate(command[:-1]) if word == "--run-id"), None)
    mine = [event for _, event in pending if event.get("run_id") == run_id]
    if code and mine:
        state = send(mine[-1], shared, waits=RETRY_WAITS[1:])
        print(f"alert for {mine[-1]['incident_id']} after more tries: {state}", file=sys.stderr)
        if state != "sent":
            print("the incident is saved but Ryushe hasn't been alerted: tell them in chat", file=sys.stderr)
            return code
        code = 0
    if code == 0:
        retry_failed(shared, quiet=True)  # the channel works right now
    return code


def _shared_root() -> Path:
    repo = str(Path(__file__).resolve().parents[1])
    if repo not in sys.path:
        sys.path.append(repo)
    from agents.scope_seed_files import shared_root

    return shared_root()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["retry"]:
        retry = argparse.ArgumentParser(prog="safety_incident.py retry", description="Resend safety alerts that never arrived.")
        retry.add_argument("--dry-run", action="store_true", help="List them without sending.")
        return retry_failed(_shared_root(), dry_run=retry.parse_args(argv[1:]).dry_run)
    parser = argparse.ArgumentParser(
        description="Record or notify an agent-reported safety incident in the verified target lane",
        epilog="Pass record with incident fields or notify with an incident ID; --no-notify disables delivery for record.",
    )
    parser.add_argument("--program", required=True)
    parser.add_argument("--family", default="web_bounty")
    parser.add_argument("--lane", required=True)
    parser.add_argument("--profile", required=True, help="absolute path to context/target_profile.json")
    parser.add_argument("--root", help="optional explicit shared base; must match profile")
    args, remaining = parser.parse_known_args(argv)
    try:
        profile_path = Path(args.profile)
        if not profile_path.is_absolute() or profile_path.name != "target_profile.json":
            raise ValueError("profile path must be absolute and name target_profile.json")
        profile_path = profile_path.resolve(strict=True)
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        if not isinstance(profile, dict):
            raise ValueError("invalid profile")
        program = normalize_program(args.program)
        family = normalize_family(args.family)
        lane = normalize_lane(args.lane)
        if (profile.get("program"), profile.get("family"), profile.get("lane")) != (program, family, lane):
            raise ValueError("profile identity mismatch")
        canonical_value = profile.get("canonical_root")
        if not isinstance(canonical_value, str) or not Path(canonical_value).is_absolute():
            raise ValueError("invalid canonical root")
        canonical_root = Path(canonical_value).resolve(strict=False)
        if profile_path != canonical_root / "context" / "target_profile.json":
            raise ValueError("profile location mismatch")
        base_value = profile.get("base_root")
        if not isinstance(base_value, str) or not Path(base_value).is_absolute():
            raise ValueError("invalid profile base root")
        base_root = Path(base_value).resolve(strict=False)
        layout = resolve_storage(program, family=family, lane=lane, root_override=base_root)
        if layout.base_root != base_root or layout.lane_root != canonical_root:
            raise ValueError("canonical root mismatch")
        if args.root is not None:
            if not Path(args.root).is_absolute():
                raise ValueError("explicit root must be absolute")
            explicit = resolve_storage(program, family=family, lane=lane, root_override=args.root)
            if explicit.lane_root != canonical_root:
                raise ValueError("explicit root mismatch")
    except (OSError, ValueError, TypeError, IndexError):
        print("safety incident profile unavailable or inconsistent; no record or delivery attempted", file=sys.stderr)
        return 2
    # Only this CLI opts in. An explicit environment setting (even empty) wins;
    # --no-notify does not need to open a credential at all.
    command = ["--program", program, "--family", family, "--lane", lane, "--root", str(base_root), *remaining]
    if "--no-notify" in remaining:
        return provider_main(command)
    _use_webhook()
    if {"record", "report"} & set(remaining[:1]):
        return _record_with_retries(command, base_root)
    return provider_main(command)


if __name__ == "__main__":
    raise SystemExit(main())
