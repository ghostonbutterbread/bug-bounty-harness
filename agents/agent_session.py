"""Which agent session is writing a ledger finding (``agent_session``).

Bounty Board reads this field to show, on a report, the agent that added its
finding and to attach to that agent's running session through Herdr. It comes
only from this process's environment, which a command run by an agent inherits
from the agent's shell: the Herdr session and pane, and the coding CLI's own
session id. Nothing is executed and no secret is read. Outside an agent (no
Herdr pane and no CLI session id) nothing is recorded.
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone
from typing import Mapping

# Single-line, bounded values only: the field is shown in the Board and compared with Herdr's.
_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@/+-]{0,255}")


def _env(environ: Mapping[str, str], name: str) -> str | None:
    value = (environ.get(name) or "").strip()
    return value if _VALUE.fullmatch(value) else None


def current_agent_session(environ: Mapping[str, str] | None = None) -> dict[str, str] | None:
    """``{"cli", "id", "herdr_session", "pane_id", "recorded_at"}`` (keys present only when known), or None."""
    env = os.environ if environ is None else environ
    record: dict[str, str] = {}
    claude_session = _env(env, "CLAUDE_CODE_SESSION_ID")
    if claude_session:
        record["cli"] = "claude"
        record["id"] = claude_session
    pane = _env(env, "HERDR_PANE_ID")
    if pane:
        record["pane_id"] = pane
        herdr_session = _env(env, "HERDR_SESSION")
        if herdr_session:
            record["herdr_session"] = herdr_session
    if "id" not in record and "pane_id" not in record:
        return None
    record["recorded_at"] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return record
