"""The duplicate-risk fields on a finding: how likely someone has already reported it.

``duplicate_risk`` is one of LEVELS, and ``duplicate_risk_reason`` is one line saying
why. A missing or empty level means nobody has assessed it yet; UNKNOWN means someone
did and had no data to go on. Bounty Board shows both next to the severity, and
AI Policies ``impact-fit-policy`` (*Write the risk down*) says how to judge it.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

LEVELS = ("LOW", "MEDIUM", "HIGH", "UNKNOWN")
FIELDS = ("duplicate_risk", "duplicate_risk_reason")
_LEADING_LEVEL = re.compile(r"^\W*(low|medium|high|unknown)\b(?P<rest>.*)$", re.IGNORECASE | re.DOTALL)
_SECOND_LEVEL = re.compile(r"^\s*(?:[-/|,]|to|or)\s*(?:low|medium|high|unknown)\b", re.IGNORECASE)


def _text(value: Any) -> str:
    return " ".join(str(value or "").split())


def parse_line(value: Any) -> tuple[str, str]:
    """Split a note's ``Duplicate risk:`` value, such as ``HIGH - on the first page tried``.

    Raises ValueError when it doesn't start with one level, so a typo is never stored
    as if someone had assessed the risk.
    """
    text = _text(value)
    match = _LEADING_LEVEL.match(text)
    if not match or _SECOND_LEVEL.match(match.group("rest")):
        raise ValueError(f"duplicate risk {text!r} must start with one of {', '.join(LEVELS)}")
    reason = match.group("rest").lstrip(" \t-–—:;,.*_")
    if reason.startswith("(") and reason.endswith(")"):
        reason = reason[1:-1].strip()
    return match.group(1).upper(), reason


def fields(level: Any, reason: Any = "") -> dict[str, str]:
    """The ledger fields for a stated level, or nothing when none was given."""
    if not _text(level):
        if _text(reason):
            raise ValueError("a duplicate risk reason needs a duplicate risk level")
        return {}
    parsed, inline = parse_line(level)
    return {"duplicate_risk": parsed, "duplicate_risk_reason": _text(reason) or inline}


def validate_patch(patch: Mapping[str, Any]) -> None:
    """Refuse a level Bounty Board couldn't show. An empty string clears it."""
    level = patch.get("duplicate_risk")
    if level and level not in LEVELS:
        raise ValueError(f"duplicate_risk {level!r} is not valid; use one of {', '.join(LEVELS)} "
                         "and put why in duplicate_risk_reason")


def reminder(finding: Mapping[str, Any], *, program: str, lane: str) -> str:
    """What's still missing from a finding's duplicate risk, with the command that fixes it."""
    level = _text(finding.get("duplicate_risk")).upper()
    if level and (_text(finding.get("duplicate_risk_reason")) or level != "LOW"):
        return ""
    fid = _text(finding.get("fid")) or "<FID>"
    problem = (f"{fid} is LOW duplicate risk with no reason" if level
               else f"{fid} has no duplicate risk, so Bounty Board can't show whether it's worth Ryushe's time")
    return (f"{problem}. Judge it with impact-fit-policy (Write the risk down), then run: "
            f"bbh agents/manual_hunter.py {program} --lane {lane} "
            f"--set-duplicate-risk {fid} <LOW|MEDIUM|HIGH|UNKNOWN> \"<why, in one line>\"")
