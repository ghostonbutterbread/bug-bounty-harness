#!/usr/bin/env python3
"""Record deliberate Attempts through BBH's canonical writer.

Run it through the selected checkout so the runtime interpreter and Bounty Core
are the ones that checkout pins::

    bbh scripts/append_attempt.py --program <program> --lane <lane> \\
        --run-id <run-id> --timestamp-now <<'JSON'
    {"tool": "...", "target": "...", "outcome": "...", "stop_reason": "..."}
    JSON

A JSON array of such objects records every attempt from one turn in a single
call; all of them are checked before any is written.

Redaction, attempt-ID assignment, and locked appends stay in
``agents.attempts.append_attempt``. This adapter selects the stream, reads one
JSON object or an array of them, and rejects shell-input mistakes (non-string required fields, a
conflicting ``run_id``, path-like names) before anything is written.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from agents.attempts import (
        REQUIRED_ATTEMPT_FIELDS,
        append_attempt,
        redacted_fields,
        resolve_attempts_path,
        utc_timestamp,
    )
    from agents.controls import BYPASS_KINDS, CLOSED_STATUSES, CONTROL_FILE, VERDICTS, ControlStore, class_label
    from agents.map_store import BEHAVIORS_DIR, MapStore, slugify
    from agents.storage_resolver import DEFAULT_LANES, infer_family_from_lane, resolve_storage
    from bounty_core.evidence import validate_event
except ImportError as exc:  # agents.attempts carries the actionable guidance.
    raise SystemExit(f"append_attempt: {exc}") from None

PROG = "bbh scripts/append_attempt.py"
# Run IDs become a path component and are echoed in the receipt: keep them to a
# charset the writer's redaction never rewrites, so stored row, path and output agree.
RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
NO_INPUT = "no attempt JSON; pass --json or a quoted heredoc (<<'JSON' ... JSON)"
# Agents seldom re-read a skill mid-run, but they read this receipt. When an
# attempt's stop_reason or outcome names a signal or a block, the receipt leads
# with the skill to load next. The skill name comes first in each hint and
# `next` is the receipt's first key, because agents often truncate the output.
BLOCKED = re.compile(r"\b(blocked|blocker|denied|rejected|defended|forbidden|filtered|challenge|captcha|waf|403|429)\b",
                     re.I)
BLOCKED_HINT = "blocked: load blocker-first-analysis before changing payloads; " \
    "status/challenge: http-status-live-policy; WAF: waf-live-policy + waf; "
# The card step itself, not a pointer to it: what to add to the attempt so this command logs the control.
LOG_CONTROL = (
    "a control that stopped this test (filter, sanitizer, encoder, validator, CSP, a WAF rule matching your payload, "
    "an owned-pair authz check) gets a control card, whatever the class (if unsure, log it anyway). This attempt "
    "is already recorded, so log its control with bbh "
    "agents/controls.py add --program <program> --url <url> --stops \"<what it blocked>\" --class <vuln class> "
    "--bypass immediate|chain|unknown --run-id <run>; on later attempts add \"control\": \"<short name>\", \"verdict\": \"<"
    + "|".join(VERDICTS) + ">\", \"bypass\": \"immediate|chain|unknown\" (a chain adds \"next\": \"<what the next hop "
    "needs>\"; add \"unsure\": true if you can't tell it's a security control) and this command logs it. A CAPTCHA, "
    "challenge page, 429 or dead session that only stops you working is a blocker, not a control")
_SIGNAL = r"(?:confirmed|executed|exploited|bypassed|leaked|exfiltrated|vulnerable)\b"
SIGNAL = re.compile(r"\b" + _SIGNAL, re.I)
# "not executed", "no script executed", "could not be confirmed": the negation, up to three words, then
# the verdict. It stops at punctuation and at and/but, so "not filtered and executed" stays a signal.
NEGATED_SIGNAL = re.compile(
    r"(?:\b(?:not|no|never|none|nothing|without|neither|nor|cannot)|n't)"
    r"(?:-|(?:\s+(?!(?:and|but|yet|so|then|still)\b)[\w'-]+){0,3}\s+)" + _SIGNAL, re.I)
NEXT_STEPS = (
    (SIGNAL,
     "signal: load impact-escalation after capturing the finding; "
     "if not yet validated, keep varying it (hypothesis-live-testing)"),
    (BLOCKED, BLOCKED_HINT + LOG_CONTROL),
)
CANARY = re.compile(r"\b(canary|marker)\b", re.I)
EXECUTABLE_PAYLOAD = re.compile(
    r"(?i)(\bon[a-z]{3,}\s*=|<\s*script|javascript:|data:text/html|srcdoc|alert\s*\(|callback\s*=)")
CANARY_HINT = ("canary-only: follow with a context-fit executable payload on this path in this "
               "pass; a marker locates context, not execution (xss core, injection-testing-policy)")

# The writer wipes these by field name, so a harmless label ("absent") is lost along with real values.
REDACTED_FIX = (
    "stored as REDACTED whatever the value was, because the field or axis name contains authorization, cookie, token, "
    "secret, password, nonce, state, csrf or api_key, so a grid or --where cannot tell these rows apart. For a label "
    "such as absent or other-user, use another name next time: axes {\"tok\": \"absent\", \"jar\": \"none\", "
    "\"xsrf\": \"malformed\"}, or auth_as instead of auth_state. Labels only: never rename a field to keep a real value")


class UsageError(Exception):
    """A caller-correctable problem; reported without a traceback."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Append one Attempt (a JSON object), or every Attempt from one turn (a JSON array of "
            "objects, all checked before any is written), through agents.attempts.append_attempt. "
            "The object must carry nonempty string timestamp, tool, target, outcome and "
            "stop_reason; add Core fields such as vuln_class, payload, payload_family, "
            "input_location, variable_changed and comparison_to when known. A sighting of a control "
            "adds control_id (its card, which must exist in the lane) and verdict "
            f"({', '.join(VERDICTS)}); or name the control instead: \"control\": \"<short name>\" with its verdict, "
            "\"bypass\" (immediate, chain or unknown), \"next\" (a chain hop: what the next hop needs) and "
            "\"unsure\": true, and this command joins or files its card."
        ),
        epilog=(
            "Destination: --program/--lane/--run-id resolve the run-owned stream "
            "<lane>/attempts/_runs/<run-id>/attempts.jsonl in an existing program lane; "
            "--path appends to an exact stream handed over by a packet. Prints the stored "
            "attempt_id, run_id and absolute path as JSON; an array prints one entry per attempt. "
            "When a stop_reason or outcome names a signal or a block, the receipt starts with 'next': the skill to load next."
        ),
    )
    destination = parser.add_argument_group("destination")
    destination.add_argument("--program", help="program slug of an initialized program")
    destination.add_argument("--lane", help="selected lane, for example web or api")
    destination.add_argument(
        "--run-id", help="current run ID: letters, digits, '.', '_', '-' (reuse it for the whole run)"
    )
    destination.add_argument("--family", help="storage family; inferred for default lanes (web/api/apk/exe/mac)")
    destination.add_argument("--root", help="explicit shared base (defaults to the resolver's ~/Shared)")
    destination.add_argument("--path", help="exact attempts.jsonl stream instead of program/lane/run")
    attempt = parser.add_argument_group("attempt")
    attempt.add_argument(
        "--json", dest="attempt_json",
        help="attempt JSON object, or an array of them; read from stdin when omitted",
    )
    attempt.add_argument(
        "--timestamp-now",
        action="store_true",
        help="set timestamp to the current UTC time on each attempt; rejected if one already has one",
    )
    attempt.add_argument("--agent-id", help="optional ai_reviewed_by agent attribution")
    attempt.add_argument("--model-id", help="optional ai_reviewed_by model attribution")
    return parser


def _absent(value: object) -> bool:
    return value is None or (isinstance(value, str) and not value.strip())


def _check_run_id(value: str, source: str) -> str:
    if not RUN_ID.fullmatch(value):
        raise UsageError(
            f"{source} must use only letters, digits, '.', '_' or '-' and start with a letter or digit; "
            "never put secrets in a run ID"
        )
    return value


def check_destination(args: argparse.Namespace) -> str | None:
    """Validate destination options before any storage access; return the stream's run ID.

    In --path mode this also normalizes ``args.path`` to an absolute path.
    """
    resolver_options = {
        "--program": args.program,
        "--lane": args.lane,
        "--run-id": args.run_id,
        "--family": args.family,
        "--root": args.root,
    }
    if args.path is not None:
        conflicting = [flag for flag, value in resolver_options.items() if value is not None]
        if conflicting:
            raise UsageError(f"--path cannot be combined with {', '.join(conflicting)}")
        if not args.path.strip():
            raise UsageError("--path must name an attempts.jsonl file")
        args.path = os.path.abspath(Path(args.path).expanduser())
        path = Path(args.path)
        if path.name == "attempts.jsonl" and path.parent.parent.name == "_runs":
            return _check_run_id(path.parent.name, "the --path run directory")
        return None
    missing = [flag for flag in ("--program", "--lane", "--run-id") if resolver_options[flag] is None]
    if missing:
        raise UsageError(f"missing {', '.join(missing)} (or pass --path with an exact attempts.jsonl stream)")
    for flag in ("--program", "--lane"):
        value = resolver_options[flag].strip()
        if value in {"", ".", ".."} or "/" in value or "\\" in value:
            raise UsageError(f"{flag} must be a plain name, not empty, '.', '..' or a path")
    return _check_run_id(args.run_id, "--run-id")


def read_attempts(args: argparse.Namespace) -> tuple[list[dict], bool]:
    """Return the attempts to record and whether the input was an array."""
    if args.attempt_json is not None:
        text = args.attempt_json
    elif sys.stdin is None or sys.stdin.isatty():
        raise UsageError(NO_INPUT)
    else:
        text = sys.stdin.read()
    if not text.strip():
        raise UsageError(NO_INPUT)
    try:
        attempt = json.loads(text)
    except json.JSONDecodeError as exc:
        raise UsageError(f"attempt is not valid JSON: {exc}") from None
    if isinstance(attempt, dict):
        return [attempt], False
    if isinstance(attempt, list) and attempt and all(isinstance(item, dict) for item in attempt):
        return attempt, True
    raise UsageError("attempt must be a JSON object or a nonempty array of objects")


def check_attempt(attempt: dict, args: argparse.Namespace, stream_run_id: str | None) -> None:
    if args.timestamp_now:
        if not _absent(attempt.get("timestamp")):
            raise UsageError("--timestamp-now conflicts with the attempt's own timestamp; supply only one")
        attempt["timestamp"] = utc_timestamp()
    invalid = [
        field for field in REQUIRED_ATTEMPT_FIELDS
        if not (isinstance(attempt.get(field), str) and attempt[field].strip())
    ]
    if invalid:
        raise UsageError(f"attempt missing required fields: {', '.join(invalid)}")
    try:
        validate_event(attempt)  # the writer's own envelope check, so a batch fails before any write
    except ValueError as exc:
        raise UsageError(str(exc)) from None
    check_sighting(attempt)
    if _absent(attempt.get("run_id")):
        attempt.pop("run_id", None)  # the writer fills it from the run stream
    elif stream_run_id is not None and attempt["run_id"] != stream_run_id:
        raise UsageError(
            f"attempt run_id does not match the destination run {stream_run_id!r}; "
            "omit run_id from the JSON or make them equal"
        )


def check_sighting(attempt: dict) -> None:
    """A sighting names its control card and a 30-second triage verdict; normalize both, or refuse.

    Only an attempt that names a ``control_id`` (an existing card) or a ``control`` (a short name this
    command matches or files a card for) is a sighting. A ``verdict`` without either is an ordinary
    open-world field (other workflows use the name) and is left as sent.
    """
    if not _absent(attempt.get("control")):
        check_control_fields(attempt)
    elif "control_id" not in attempt or _absent(attempt["control_id"]):
        attempt.pop("control_id", None)
        attempt.pop("control", None)
        return
    else:
        if "control" in attempt:  # an empty name beside an explicit card ID: drop the naming fields with it
            for field in ("control", "bypass", "next", "unsure"):
                attempt.pop(field, None)
        control_id = attempt["control_id"]
        if not isinstance(control_id, str) or not slugify(control_id, fallback=""):
            raise UsageError("control_id must be a control card ID (bbh agents/controls.py match finds it)")
        attempt["control_id"] = slugify(control_id, fallback="")
    verdict = attempt.get("verdict")
    if not isinstance(verdict, str) or verdict.strip().lower() not in VERDICTS:
        raise UsageError(f"a sighting (control or control_id) needs its verdict: one of {', '.join(VERDICTS)}")
    attempt["verdict"] = verdict.strip().lower()


def check_control_fields(attempt: dict) -> None:
    """``control`` names the control in a few words; ``bypass``, ``next`` and ``unsure`` describe it."""
    if not isinstance(attempt["control"], str) or not slugify(attempt["control"], fallback=""):
        raise UsageError("control must be the control's short name, e.g. \"help search sanitizer\"")
    if not _absent(attempt.get("control_id")):
        raise UsageError("give control (a name to match or file) or control_id (an existing card), not both")
    attempt.pop("control_id", None)
    bypass = attempt.get("bypass", "unknown")
    if not isinstance(bypass, str) or bypass.strip().lower() not in BYPASS_KINDS:
        raise UsageError(f"bypass must be one of {', '.join(BYPASS_KINDS)}: immediate means getting past it is the"
                         " bug, chain means it is one hop of a longer chain")
    if not isinstance(attempt.get("unsure", False), bool):
        raise UsageError("unsure must be true or false")
    if not isinstance(attempt.get("next", ""), str):
        raise UsageError("next must be a short description of what the next hop needs")
    if "//" not in attempt["target"] or not urlsplit(attempt["target"]).hostname:
        raise UsageError("control needs the attempt's target to be a full URL, so the card knows where it acted;"
                         " or log it with bbh agents/controls.py add --url <url>")


def check_controls(attempts: list[dict], path: Path) -> None:
    """Every control_id names a card in the stream's lane, so a typo does not file sightings nowhere.

    An exact --path outside a lane's attempts/_runs/<run>/ layout has no MapStore to check against.
    """
    named = sorted({attempt["control_id"] for attempt in attempts if attempt.get("control_id")})
    if not named or not (path.name == "attempts.jsonl" and path.parent.parent.name == "_runs"
                         and path.parents[2].name == "attempts"):
        return
    behaviors = path.parents[3] / "recon" / "maps" / BEHAVIORS_DIR
    missing = [control_id for control_id in named if not (behaviors / control_id / CONTROL_FILE).is_file()]
    if missing:
        raise UsageError(f"control_id {', '.join(missing)} names no control card in this lane; find it with "
                         "bbh agents/controls.py match, or send \"control\": \"<short name>\" instead to log it")


def control_store(path: Path, args: argparse.Namespace) -> ControlStore:
    """The control cards of the lane this stream belongs to."""
    if args.path is None:
        family = args.family or infer_family_from_lane(args.lane)
        program, lane, root = args.program, args.lane, args.root
    elif path.name == "attempts.jsonl" and path.parent.parent.name == "_runs" and path.parents[2].name == "attempts":
        lane_root = path.parents[3]
        program, lane, family = lane_root.parent.name, lane_root.name, lane_root.parents[1].name
        root = str(lane_root.parents[2])
    else:
        raise UsageError("control needs a lane stream (<lane>/attempts/_runs/<run>/attempts.jsonl) to find its"
                         " cards; log it with bbh agents/controls.py add, then send control_id")
    store = MapStore(program, family=family, lane=lane, root=root, create=True)
    store.init()
    return ControlStore(store)


# Words in controls.py's errors and the attempt fields an agent actually sent.
FIELD_NAMES = {"--url": "target", "--stops": "stop_reason", "--name": "control", "--next-control": "next_control",
               "--next": "next", "--bypass": "bypass", "invalid bypass": "invalid bypass"}


def _control_values(attempt: dict) -> dict:
    try:
        vuln_class = class_label(attempt["vuln_class"]) if attempt.get("vuln_class") else None
    except ValueError:
        vuln_class = None  # an attempt's own class label need not be a card class
    return {"url": attempt["target"], "stops": attempt["stop_reason"], "name": attempt["control"].strip(),
            "bypass": str(attempt.get("bypass", "unknown")).strip().lower(), "next_hop": attempt.get("next") or None,
            "vuln_class": vuln_class}


def check_named_controls(attempts: list[dict], controls: ControlStore) -> None:
    """Every named control would log cleanly; checked for the whole batch before anything is written."""
    for number, attempt in enumerate(attempts, 1):
        if _absent(attempt.get("control")):
            continue
        try:
            controls.check_add(**_control_values(attempt))
        except ValueError as exc:
            message = str(exc)
            for flag, field in FIELD_NAMES.items():
                message = message.replace(flag, field)
            where = f"attempt {number} of {len(attempts)}: " if len(attempts) > 1 else ""
            raise UsageError(f"{where}control {attempt['control']!r}: {message}; nothing was written") from None


def resolve_controls(attempts: list[dict], controls: ControlStore, args: argparse.Namespace,
                     run_id: str | None) -> list[dict]:
    """Join or file the card each named ``control`` stands for, and put its ``control_id`` on the attempt.

    Every attempt that names a control logs it, so a later attempt in a batch can fill what an earlier
    one left unknown. The receipt has one entry per card.
    """
    logged: dict[str, dict] = {}
    for attempt in attempts:
        if _absent(attempt.get("control")):
            attempt.pop("control", None)
            continue
        values, unsure = _control_values(attempt), attempt.get("unsure") is True
        for field in ("control", "bypass", "next", "unsure"):
            attempt.pop(field, None)
        result = controls.add(**values, unsure=unsure, agent=args.agent_id or "ghost", run_id=run_id,
                              model_id=args.model_id)
        entry = logged.setdefault(result["id"], {"control_id": result["id"], "filed": result["filed"]})
        if not result["filed"] and not entry["filed"]:
            entry["matched"] = result["reasons"]
        if result["kept"]:
            entry.setdefault("kept", {}).update(result["kept"])
        if result.get("similar"):
            entry["maybe_same_as"] = [item["id"] for item in result["similar"]]
        if result["status"] in CLOSED_STATUSES:
            entry["status"] = result["status"]
            entry["note"] = (f"this card is {result['status']}; if the control is back, reopen it: bbh agents/controls.py"
                             f" record --name {result['id']} --status open --reason \"<what changed>\"")
        attempt["control_id"] = result["id"]
    return list(logged.values())


def resolve_destination(args: argparse.Namespace) -> Path:
    if args.path is not None:
        return Path(args.path)
    family = args.family or infer_family_from_lane(args.lane)
    layout = resolve_storage(args.program, family=family, lane=args.lane, root_override=args.root)
    if not layout.lane_root.is_dir():
        # Writing here would otherwise create a whole program tree for a typo.
        if layout.lane in DEFAULT_LANES.get(layout.family, set()):
            remedy = (
                f"initialize it with bbh scripts/program_init.py {layout.program} --lane {layout.lane} "
                "(plus --platform or --skip-scope)"
            )
        else:
            remedy = (
                "custom lanes are created by the tool that owns them, not by this command; "
                "use the lane or exact --path from your packet"
            )
        raise UsageError(
            f"program lane not found: {layout.lane_root}; check --program/--lane/--family/--root or {remedy}"
        )
    # create=False: write only under attempts/; never rescaffold the lane or
    # rewrite its context/target_profile.json.
    return resolve_attempts_path(
        args.program, run_id=args.run_id, family=family, lane=args.lane, root_override=args.root, create=False
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    stored: list[dict] = []
    try:
        stream_run_id = check_destination(args)
        attempts, batch = read_attempts(args)
        for number, attempt in enumerate(attempts, 1):
            try:
                check_attempt(attempt, args, stream_run_id)
            except UsageError as exc:
                if not batch:
                    raise
                raise UsageError(f"attempt {number} of {len(attempts)}: {exc}; nothing was written") from None
        path = resolve_destination(args)
        check_controls(attempts, path)
        logged: list[dict] = []
        if any(not _absent(attempt.get("control")) for attempt in attempts):
            controls = control_store(path, args)
            check_named_controls(attempts, controls)
            logged = resolve_controls(attempts, controls, args, stream_run_id or args.run_id)
        for attempt in attempts:
            stored.append(append_attempt(path, attempt, agent_id=args.agent_id, model_id=args.model_id))
    except (UsageError, ValueError, OSError) as exc:
        if stored:
            # Part of a batch is on disk: say so and keep its receipts, so a retry
            # resends only the rest and Coverage can still point at what landed.
            print(f"append_attempt: attempt {len(stored) + 1} of {len(attempts)} failed after "
                  f"{len(stored)} were written: {exc}; resend only the unwritten attempts", file=sys.stderr)
            print(json.dumps({"attempts": _receipts(stored), "path": str(path), "incomplete": True}))
            return 1
        if isinstance(exc, OSError):
            print(f"append_attempt: could not write the attempt: {exc}", file=sys.stderr)
            return 1
        message = str(exc)
        print(f"append_attempt: {message}", file=sys.stderr)
        if "attempt missing required fields" in message:
            print(
                f"append_attempt: required nonempty string fields: {', '.join(REQUIRED_ATTEMPT_FIELDS)}; "
                "use --timestamp-now for the current UTC timestamp",
                file=sys.stderr,
            )
        return 2
    receipts = _receipts(stored)
    hints = next_steps(attempts)
    body = {"next": hints} if hints else {}
    body.update({"attempts": receipts, "path": str(path)} if batch else {**receipts[0], "path": str(path)})
    if logged:
        body["controls"] = logged
    redacted: dict[str, str] = {}
    for attempt, row in zip(attempts, stored):
        redacted.update(redacted_fields(attempt, row))
    if redacted:
        body["redacted"] = list(redacted)
        if any(value == "REDACTED" or field == "variable_changed" for field, value in redacted.items()):
            body["redacted_fix"] = REDACTED_FIX
    print(json.dumps(body))
    return 0


def _receipts(stored: list[dict]) -> list[dict]:
    return [{"attempt_id": row["attempt_id"], "run_id": row.get("run_id")} for row in stored]


def _canary_only(attempt: dict) -> bool:
    """An attempt whose only payload was an inert marker, with no execution vector recorded."""
    marker = " ".join(str(attempt.get(key, "")) for key in ("tool", "payload_family"))
    if not CANARY.search(marker):
        return False
    sent = " ".join(str(attempt.get(key, "")) for key in
                    ("payload", "payload_sent", "payload_sample", "outcome", "stop_reason"))
    if EXECUTABLE_PAYLOAD.search(sent):
        return False
    return not SIGNAL.search(_verdict(attempt))


def _verdict(attempt: dict) -> str:
    """What the attempt says happened, without negated signals ("not executed" is not a signal)."""
    return NEGATED_SIGNAL.sub(" ", f"{attempt.get('stop_reason', '')} ; {attempt.get('outcome', '')}")


def next_steps(attempts: list[dict]) -> list[str]:
    """Return the routing hints the recorded verdicts call for, deduplicated in order.

    A blocked attempt already on a control card gets the short hint: the card step is done.
    """
    hints: list[str] = []
    logged: list[str] = []  # cards the blocked attempts were logged on, in order
    for attempt in attempts:
        verdict = _verdict(attempt)
        for pattern, hint in NEXT_STEPS:
            if not pattern.search(verdict):
                continue
            if pattern is BLOCKED and attempt.get("control_id"):
                if attempt["control_id"] not in logged:
                    logged.append(attempt["control_id"])
                hint = BLOCKED_HINT + "logged on control card"
            if hint not in hints:
                hints.append(hint)
        if _canary_only(attempt) and CANARY_HINT not in hints:
            hints.append(CANARY_HINT)
    if logged:
        index = hints.index(BLOCKED_HINT + "logged on control card")
        hints[index] += ("s " if len(logged) > 1 else " ") + ", ".join(logged)
    return hints


if __name__ == "__main__":
    raise SystemExit(main())
