#!/usr/bin/env python3
"""Queue a question that needs a live browser or request, for another agent to claim and answer.

Agents file a need when a static/offline pass is blocked on missing live
evidence (a source or writer, a DOM state/control, a route trigger, a chunk
surface, ...).  A coordinator can leave the need queued for a later run or
assign a looker to claim it.  Claims are randomized, short-lived leases; only
a SHA-256 hash of the token is stored and raw tokens are returned only by the
claim command.  Fulfillment receipts reference canonical surface-node and
DOM-control ids without writing either runtime map or the derived Surface
Index.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import secrets
import sqlite3
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bounty_core.evidence import redact_event_value  # noqa: E402
from bounty_core.storage import resolve_storage  # noqa: E402

from agents.live_map import read_jsonl  # noqa: E402
from agents.storage_resolver import resolve as resolve_lane_storage  # noqa: E402
from agents.surface_index.schema import normalize_path  # noqa: E402

SCHEMA_VERSION = 1

STATUS_QUEUED = "queued"
STATUS_CLAIMED = "claimed"
STATUS_BLOCKED = "blocked"
STATUS_PARTIAL = "partial"
STATUS_FULFILLED = "fulfilled"
STATUS_UNREACHABLE = "unreachable"
STATUS_CONSUMED = "consumed"
STATUS_CANCELLED = "cancelled"
STATUS_STALE = "stale"

VALID_STATUSES = (
    STATUS_QUEUED,
    STATUS_CLAIMED,
    STATUS_BLOCKED,
    STATUS_PARTIAL,
    STATUS_FULFILLED,
    STATUS_UNREACHABLE,
    STATUS_CONSUMED,
    STATUS_CANCELLED,
    STATUS_STALE,
)
ACTIVE_DEDUPE_STATUSES = (
    STATUS_QUEUED,
    STATUS_CLAIMED,
    STATUS_BLOCKED,
    STATUS_PARTIAL,
    STATUS_FULFILLED,
)
REOPENABLE_STATUSES = (
    STATUS_FULFILLED,
    STATUS_CONSUMED,
    STATUS_PARTIAL,
    STATUS_BLOCKED,
    STATUS_UNREACHABLE,
)
OUTCOME_STATUSES = (STATUS_FULFILLED, STATUS_PARTIAL, STATUS_BLOCKED, STATUS_UNREACHABLE)
VALID_PRIORITIES = ("high", "normal", "low")
VALID_EVENT_TYPES = {
    "created",
    "requested",
    "claimed",
    "renewed",
    "expired",
    "fulfilled",
    "partial",
    "blocked",
    "unreachable",
    "consumed",
    "reopened",
    "cancelled",
    "stale",
}
TERMINAL_STATUSES = (STATUS_CANCELLED, STATUS_STALE)

DEFAULT_TTL_SECONDS = 1800

DDL = (
    """
    CREATE TABLE IF NOT EXISTS needs (
        need_id TEXT PRIMARY KEY,
        dedupe_key TEXT NOT NULL,
        kind TEXT NOT NULL,
        title TEXT NOT NULL,
        question TEXT NOT NULL,
        done_when TEXT NOT NULL,
        subject TEXT,
        target_json TEXT NOT NULL DEFAULT '{}',
        target_host TEXT,
        clues_json TEXT NOT NULL DEFAULT '[]',
        evidence_refs_json TEXT NOT NULL DEFAULT '[]',
        wake_when TEXT,
        priority TEXT NOT NULL DEFAULT 'normal',
        status TEXT NOT NULL,
        revision INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL,
        created_run_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        claim_agent_id TEXT,
        claim_run_id TEXT,
        claim_token_hash TEXT,
        claim_expires_at TEXT,
        claim_claimed_at TEXT,
        claim_renewed_at TEXT,
        receipt_json TEXT,
        block_reason TEXT,
        blocker_key TEXT,
        block_wake_when TEXT,
        terminal_reason TEXT,
        closed_at TEXT,
        closed_by TEXT,
        closed_run_id TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_live_needs_status ON needs(status)",
    "CREATE INDEX IF NOT EXISTS idx_live_needs_kind ON needs(kind)",
    "CREATE INDEX IF NOT EXISTS idx_live_needs_host ON needs(target_host)",
    "CREATE INDEX IF NOT EXISTS idx_live_needs_created_by ON needs(created_by)",
    (
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_live_needs_active_dedupe "
        "ON needs(dedupe_key) WHERE status IN ('queued','claimed','blocked','partial','fulfilled')"
    ),
    """
    CREATE TABLE IF NOT EXISTS requesters (
        need_id TEXT NOT NULL REFERENCES needs(need_id) ON DELETE CASCADE,
        agent_id TEXT NOT NULL,
        run_id TEXT NOT NULL,
        evidence_refs_json TEXT NOT NULL DEFAULT '[]',
        requested_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (need_id, agent_id, run_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_live_need_requesters_agent ON requesters(agent_id)",
    """
    CREATE TABLE IF NOT EXISTS events (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        need_id TEXT NOT NULL REFERENCES needs(need_id) ON DELETE CASCADE,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        run_id TEXT,
        timestamp TEXT NOT NULL,
        payload_json TEXT NOT NULL DEFAULT '{}'
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_live_need_events_need ON events(need_id, event_id)",
)


def _utc_now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _utc_now() -> str:
    return _format_utc(_utc_now_dt())


def _parse_utc(value: str | None) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_expired(expires_at: str | None, now: str) -> bool:
    if not expires_at:
        return True
    expiry = _parse_utc(expires_at)
    current = _parse_utc(now)
    if expiry is None or current is None:
        return str(expires_at) <= str(now)
    return expiry <= current


def _required(value: Any, name: str) -> str:
    normalized = str(value or "").strip()
    if not normalized:
        raise ValueError(f"{name} is required")
    return normalized


def _optional(value: Any) -> str | None:
    normalized = str(value or "").strip()
    return normalized or None


# Contract fields with "state" in the name are business context, not secrets.
_SAFE_STATE_KEYS = frozenset({"auth_state", "state_key", "state_path"})


def _redact_value(value: Any, *, key: str = "") -> Any:
    if key.lower() in _SAFE_STATE_KEYS:
        # Preserve the business state label while still scrubbing inline secrets.
        return _redact_value(value, key="")
    if isinstance(value, Mapping):
        return {
            str(item_key): _redact_value(item_value, key=str(item_key))
            for item_key, item_value in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_redact_value(item) for item in value]
    return redact_event_value(value, key=key)


def _clean_text(value: Any, name: str, *, required: bool = True) -> str | None:
    text = _required(value, name) if required else _optional(value)
    if text is None:
        return None
    return str(_redact_value(text))


def _choice(value: Any, name: str, allowed: Iterable[str]) -> str:
    normalized = _required(value, name).lower()
    choices = tuple(allowed)
    if normalized not in choices:
        raise ValueError(f"invalid {name}: {value!r}; use one of: {', '.join(choices)}")
    return normalized


def _string_list(values: Iterable[Any] | str | None, name: str) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            raise ValueError(f"{name} items must be strings")
        cleaned = str(_redact_value(value.strip()))
        if not cleaned:
            raise ValueError(f"{name} items must be non-empty")
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _merge_unique(existing: Iterable[str], added: Iterable[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for value in (*existing, *added):
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


def _canonical_json(value: Any, name: str = "value") -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as error:
        raise ValueError(f"{name} must be JSON-serializable: {error}") from error


def _load_json(value: str | None, default: Any) -> Any:
    if value is None or value == "":
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


def _normalize_target(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError("target must be a JSON object")
    try:
        plain = json.loads(json.dumps(dict(value), sort_keys=True))
    except (TypeError, ValueError) as error:
        raise ValueError(f"target must be JSON-serializable: {error}") from error
    return dict(plain)


def _normalize_clues(value: Any) -> list[Any] | dict[str, Any]:
    if value is None:
        return []
    if not isinstance(value, (list, dict)):
        raise ValueError("clues must be a JSON array or object")
    try:
        return json.loads(json.dumps(value, sort_keys=True))
    except (TypeError, ValueError) as error:
        raise ValueError(f"clues must be JSON-serializable: {error}") from error


def _target_host(target: Mapping[str, Any]) -> str | None:
    host = target.get("host")
    if isinstance(host, str) and host.strip():
        return host.strip().lower()
    url = target.get("url")
    if isinstance(url, str) and url.strip():
        parsed = urlparse(url.strip())
        if parsed.hostname:
            return parsed.hostname.lower()
    return None


def _canonical_target_for_key(value: Any, *, key: str = "") -> Any:
    if isinstance(value, Mapping):
        return {
            str(item_key): _canonical_target_for_key(item_value, key=str(item_key))
            for item_key, item_value in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_canonical_target_for_key(item) for item in value]
    if isinstance(value, str):
        cleaned = value.strip()
        if key.lower() == "host":
            return cleaned.lower()
        if key.lower() == "route" and cleaned.startswith("/"):
            return normalize_path(cleaned)
        if key.lower() in {"url", "chunk"}:
            parsed = urlparse(cleaned)
            if key.lower() == "chunk":
                parsed = parsed._replace(fragment="")
            if parsed.scheme and parsed.netloc:
                return parsed._replace(
                    scheme=parsed.scheme.lower(),
                    netloc=parsed.netloc.lower(),
                ).geturl()
        return cleaned
    return value


def derive_dedupe_key(
    kind: str,
    target: Mapping[str, Any] | None,
    subject: str | None,
    question: str | None,
) -> str:
    """Return a stable SHA-256 key for a logical live need.

    A target that names the exact chunk or UI state already says what is
    missing, so two agents wording the question differently share one need.
    """
    names_missing_thing = any((target or {}).get(key) for key in ("chunk", "state_key"))
    normalized_question = "" if names_missing_thing else " ".join(str(question or "").split())
    normalized_subject = " ".join(str(subject or "").split())
    payload = {
        "kind": str(kind or "").strip().lower(),
        "target": _canonical_target_for_key(dict(target or {})),
        "subject": normalized_subject,
        "question": normalized_question,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _token_hash_matches(row: Mapping[str, Any], token: str) -> bool:
    stored = str(row["claim_token_hash"] or "")
    if not stored or not token:
        return False
    return hmac.compare_digest(stored, _token_hash(token))


def _claim_owner_matches(row: Mapping[str, Any], token: str, agent_id: str, run_id: str) -> bool:
    return (
        str(row["claim_agent_id"] or "") == agent_id
        and str(row["claim_run_id"] or "") == run_id
        and _token_hash_matches(row, token)
    )


def _validate_ttl(value: Any) -> int:
    try:
        ttl = int(value)
    except (TypeError, ValueError) as error:
        raise ValueError("ttl_seconds must be a positive integer") from error
    if ttl <= 0:
        raise ValueError("ttl_seconds must be a positive integer")
    return ttl


def _normalize_status_filter(values: Any) -> list[str]:
    if values is None:
        return []
    if isinstance(values, str):
        raw_values: list[Any] = [values]
    else:
        raw_values = list(values)
    result: list[str] = []
    for raw in raw_values:
        if not isinstance(raw, str):
            raise ValueError("status filters must be strings")
        for part in raw.split(","):
            status = part.strip().lower()
            if not status:
                continue
            if status not in VALID_STATUSES:
                raise ValueError(
                    f"invalid status: {status!r}; use one of: {', '.join(VALID_STATUSES)}"
                )
            if status not in result:
                result.append(status)
    return result


def _new_need_id() -> str:
    return f"LN-{secrets.token_hex(6)}"


def _table_exists(conn: sqlite3.Connection, table: str = "needs") -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    ).fetchone()
    return row is not None


class LiveNeedStore:
    """Transactional lane-local live-needs queue."""

    def __init__(
        self,
        program: str,
        family: str = "web_bounty",
        lane: str = "web",
        root_override: str | Path | None = None,
    ) -> None:
        if root_override is None:
            self.layout = resolve_lane_storage(program, family=family, lane=lane, create=False)
        else:
            self.layout = resolve_storage(
                program,
                family=family,
                lane=lane,
                root_override=root_override,
                create=False,
            )
        self.program = self.layout.program
        self.family = self.layout.family
        self.lane = self.layout.lane
        self.root = self.layout.lane_root / "live_needs"
        self.db_path = self.root / "live_needs.sqlite"
        self.path = self.db_path
        # live_map always writes the runtime map under the program's web lane.
        self.app_map = self.layout.lane_root.parent / "web" / "recon" / "maps" / "_app"

    def _unknown_captures(self, surface_nodes: list[str], dom_controls: list[str]) -> list[str]:
        """Return the receipt IDs that were never captured into this program's live map."""
        unknown: list[str] = []
        for ids, filename in ((surface_nodes, "surface-nodes.jsonl"), (dom_controls, "dom-controls.jsonl")):
            if ids:
                known = {str(row.get("id")) for row in read_jsonl(self.app_map / filename)}
                unknown.extend(value for value in ids if value not in known)
        return unknown

    # -- connections -----------------------------------------------------

    def _connect(self, *, initialize: bool) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        if initialize:
            conn.execute("PRAGMA journal_mode=WAL")
            self._ensure_schema(conn)
        return conn

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if version >= SCHEMA_VERSION:
            return
        conn.execute("BEGIN IMMEDIATE")
        try:
            version = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if version < SCHEMA_VERSION:
                for statement in DDL:
                    conn.execute(statement)
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    @contextmanager
    def _write(self):
        conn = self._connect(initialize=True)
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            else:
                if conn.in_transaction:
                    conn.execute("COMMIT")
        finally:
            conn.close()

    @contextmanager
    def _read(self):
        if not self.db_path.exists():
            yield None
            return
        conn = sqlite3.connect(str(self.db_path), timeout=30, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("BEGIN")
        try:
            yield conn
        finally:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            conn.close()

    # -- row helpers -----------------------------------------------------

    def _fetch(self, conn: sqlite3.Connection, need_id: str) -> sqlite3.Row | None:
        return conn.execute("SELECT * FROM needs WHERE need_id = ?", (need_id,)).fetchone()

    def _append_event(
        self,
        conn: sqlite3.Connection,
        need_id: str,
        event_type: str,
        *,
        actor: str,
        run_id: str | None,
        timestamp: str,
        payload: Mapping[str, Any] | None = None,
    ) -> None:
        if event_type not in VALID_EVENT_TYPES:
            raise ValueError(f"invalid event_type: {event_type!r}")
        cleaned_payload = _redact_value(dict(payload or {}))
        conn.execute(
            """
            INSERT INTO events (need_id, event_type, actor, run_id, timestamp, payload_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                need_id,
                event_type,
                _required(actor, "actor"),
                _optional(run_id),
                timestamp,
                _canonical_json(cleaned_payload, "event payload"),
            ),
        )

    def _claim_view(self, row: Mapping[str, Any], now: str) -> dict[str, Any] | None:
        keys = (
            "claim_agent_id",
            "claim_run_id",
            "claim_token_hash",
            "claim_expires_at",
            "claim_claimed_at",
            "claim_renewed_at",
        )
        if not any(row[key] for key in keys):
            return None
        status = row["status"]
        active_lease = bool(row["claim_token_hash"] and row["claim_expires_at"])
        expired = bool(
            status == STATUS_CLAIMED
            and active_lease
            and _is_expired(row["claim_expires_at"], now)
        )
        active = bool(
            status == STATUS_CLAIMED
            and active_lease
            and not expired
        )
        return {
            "agent_id": row["claim_agent_id"],
            "run_id": row["claim_run_id"],
            "claimed_at": row["claim_claimed_at"],
            "renewed_at": row["claim_renewed_at"],
            "expires_at": row["claim_expires_at"],
            "active": active,
            "expired": expired,
            "claim_token": "REDACTED" if row["claim_token_hash"] else None,
        }

    def _need_dict(self, row: Mapping[str, Any], now: str) -> dict[str, Any]:
        receipt = _load_json(row["receipt_json"], None)
        block = None
        if row["block_reason"] or row["blocker_key"] or row["block_wake_when"]:
            block = {
                "reason": row["block_reason"],
                "blocker_key": row["blocker_key"],
                "wake_when": row["block_wake_when"],
            }
        terminal = None
        if row["terminal_reason"] or row["closed_at"]:
            terminal = {
                "reason": row["terminal_reason"],
                "closed_at": row["closed_at"],
                "closed_by": row["closed_by"],
                "closed_run_id": row["closed_run_id"],
            }
        return {
            "need_id": row["need_id"],
            "dedupe_key": row["dedupe_key"],
            "kind": row["kind"],
            "title": row["title"],
            "question": row["question"],
            "done_when": row["done_when"],
            "subject": row["subject"],
            "target": _load_json(row["target_json"], {}),
            "target_host": row["target_host"],
            "clues": _load_json(row["clues_json"], []),
            "evidence_refs": _load_json(row["evidence_refs_json"], []),
            "wake_when": row["wake_when"],
            "priority": row["priority"],
            "status": row["status"],
            "revision": int(row["revision"]),
            "created_by": row["created_by"],
            "created_run_id": row["created_run_id"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "claim": self._claim_view(row, now),
            "block": block,
            "receipt": receipt,
            "terminal": terminal,
        }

    def _requesters(self, conn: sqlite3.Connection, need_id: str) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT agent_id, run_id, evidence_refs_json, requested_at, updated_at
            FROM requesters WHERE need_id = ? ORDER BY rowid ASC
            """,
            (need_id,),
        ).fetchall()
        return [
            {
                "agent_id": row["agent_id"],
                "run_id": row["run_id"],
                "evidence_refs": _load_json(row["evidence_refs_json"], []),
                "requested_at": row["requested_at"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        ]

    def _upsert_requester(
        self,
        conn: sqlite3.Connection,
        need_id: str,
        agent_id: str,
        run_id: str,
        evidence_refs: list[str],
        now: str,
    ) -> list[str]:
        existing = conn.execute(
            "SELECT evidence_refs_json FROM requesters WHERE need_id = ? AND agent_id = ? AND run_id = ?",
            (need_id, agent_id, run_id),
        ).fetchone()
        if existing is None:
            conn.execute(
                """
                INSERT INTO requesters (need_id, agent_id, run_id, evidence_refs_json, requested_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (need_id, agent_id, run_id, _canonical_json(evidence_refs), now, now),
            )
            return list(evidence_refs)
        merged = _merge_unique(_load_json(existing["evidence_refs_json"], []), evidence_refs)
        conn.execute(
            """
            UPDATE requesters SET evidence_refs_json = ?, updated_at = ?
            WHERE need_id = ? AND agent_id = ? AND run_id = ?
            """,
            (_canonical_json(merged), now, need_id, agent_id, run_id),
        )
        return merged

    def _expire_claim(
        self,
        conn: sqlite3.Connection,
        row: Mapping[str, Any],
        now: str,
        *,
        detected_by_agent: str | None = None,
        detected_by_run: str | None = None,
    ) -> None:
        need_id = row["need_id"]
        payload = {
            "previous_agent_id": row["claim_agent_id"],
            "previous_run_id": row["claim_run_id"],
            "expired_at": row["claim_expires_at"],
            "detected_by": {
                "agent_id": detected_by_agent,
                "run_id": detected_by_run,
            },
        }
        conn.execute(
            """
            UPDATE needs SET status = ?, claim_agent_id = NULL, claim_run_id = NULL,
                claim_token_hash = NULL, claim_expires_at = NULL, claim_claimed_at = NULL,
                claim_renewed_at = NULL, updated_at = ?
            WHERE need_id = ?
            """,
            (STATUS_QUEUED, now, need_id),
        )
        self._append_event(
            conn,
            need_id,
            "expired",
            actor="system",
            run_id=None,
            timestamp=now,
            payload=payload,
        )

    # -- operations ------------------------------------------------------

    def create(
        self,
        *,
        kind: str,
        title: str,
        question: str,
        done_when: str,
        created_by: str,
        run_id: str,
        subject: str | None = None,
        target: Mapping[str, Any] | None = None,
        clues: Any = None,
        evidence_refs: Iterable[str] | str | None = None,
        wake_when: str | None = None,
        priority: str = "normal",
        dedupe_key: str | None = None,
    ) -> dict[str, Any]:
        kind_clean = _clean_text(kind, "kind")
        title_clean = _clean_text(title, "title")
        question_clean = _clean_text(question, "question")
        done_when_clean = _clean_text(done_when, "done-when")
        created_by_clean = _required(created_by, "created-by")
        run_id_clean = _required(run_id, "run-id")
        subject_clean = _clean_text(subject, "subject", required=False)
        wake_clean = _clean_text(wake_when, "wake-when", required=False)
        priority_clean = _choice(priority or "normal", "priority", VALID_PRIORITIES)

        target_obj = _redact_value(_normalize_target(target))
        clues_obj = _redact_value(_normalize_clues(clues))
        target_json = _canonical_json(target_obj, "target")
        clues_json = _canonical_json(clues_obj, "clues")
        host = _target_host(target_obj)
        refs = _string_list(evidence_refs, "evidence-ref")

        explicit_dedupe = _optional(dedupe_key)
        dedupe = explicit_dedupe or derive_dedupe_key(
            kind_clean,
            target_obj,
            subject_clean,
            question_clean,
        )
        now = _utc_now()

        with self._write() as conn:
            placeholders = ",".join("?" for _ in ACTIVE_DEDUPE_STATUSES)
            existing = conn.execute(
                f"""
                SELECT * FROM needs
                WHERE dedupe_key = ? AND status IN ({placeholders})
                ORDER BY rowid ASC LIMIT 1
                """,
                (dedupe, *ACTIVE_DEDUPE_STATUSES),
            ).fetchone()
            if existing is not None:
                need_id = existing["need_id"]
                old_refs = _load_json(existing["evidence_refs_json"], [])
                merged_refs = _merge_unique(old_refs, refs)
                added_refs = [ref for ref in refs if ref not in old_refs]
                # VALID_PRIORITIES runs high to low: a repeat can raise a need, never lower it.
                merged_priority = min(existing["priority"], priority_clean, key=VALID_PRIORITIES.index)
                conn.execute(
                    "UPDATE needs SET evidence_refs_json = ?, priority = ?, updated_at = ? WHERE need_id = ?",
                    (_canonical_json(merged_refs), merged_priority, now, need_id),
                )
                self._upsert_requester(conn, need_id, created_by_clean, run_id_clean, refs, now)
                self._append_event(
                    conn,
                    need_id,
                    "requested",
                    actor=created_by_clean,
                    run_id=run_id_clean,
                    timestamp=now,
                    payload={
                        "deduplicated": True,
                        "requester": {"agent_id": created_by_clean, "run_id": run_id_clean},
                        "question": question_clean,
                        "done_when": done_when_clean,
                        "clues": clues_obj,
                        "evidence_refs": merged_refs,
                        "added_evidence_refs": added_refs,
                        "priority": merged_priority,
                        **({"clues": clues_obj} if clues_obj else {}),
                        **({"wake_when": wake_clean} if wake_clean else {}),
                    },
                )
                updated = self._fetch(conn, need_id)
                result = self._need_dict(updated, now)
                result["deduplicated"] = True
                if existing["status"] not in (STATUS_QUEUED, STATUS_CLAIMED):
                    result["note"] = (
                        f"this need already exists and is {existing['status']}, so nobody will pick it up; "
                        "read it with show, then reopen it if you still need the answer"
                    )
                return result

            need_id = _new_need_id()
            while self._fetch(conn, need_id) is not None:
                need_id = _new_need_id()
            conn.execute(
                """
                INSERT INTO needs (
                    need_id, dedupe_key, kind, title, question, done_when, subject,
                    target_json, target_host, clues_json, evidence_refs_json, wake_when,
                    priority, status, revision, created_by, created_run_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    need_id,
                    dedupe,
                    kind_clean,
                    title_clean,
                    question_clean,
                    done_when_clean,
                    subject_clean,
                    target_json,
                    host,
                    clues_json,
                    _canonical_json(refs),
                    wake_clean,
                    priority_clean,
                    STATUS_QUEUED,
                    1,
                    created_by_clean,
                    run_id_clean,
                    now,
                    now,
                ),
            )
            self._upsert_requester(conn, need_id, created_by_clean, run_id_clean, refs, now)
            self._append_event(
                conn,
                need_id,
                "created",
                actor=created_by_clean,
                run_id=run_id_clean,
                timestamp=now,
                payload={
                    "kind": kind_clean,
                    "title": title_clean,
                    "priority": priority_clean,
                    "dedupe_key": dedupe,
                    "target_host": host,
                    "requester": {"agent_id": created_by_clean, "run_id": run_id_clean},
                    "evidence_refs": refs,
                },
            )
            created = self._fetch(conn, need_id)
            result = self._need_dict(created, now)
            result["deduplicated"] = False
            return result

    def list(
        self,
        *,
        statuses: Any = None,
        status: Any = None,
        kind: str | None = None,
        host: str | None = None,
        claimable: bool = False,
        run_id: str | None = None,
        created_by: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        status_filter = _normalize_status_filter(statuses if statuses is not None else status)
        kind_filter = _optional(kind)
        host_filter = _optional(host)
        host_filter = host_filter.lower() if host_filter else None
        run_filter = _optional(run_id)
        creator_filter = _optional(created_by)
        try:
            offset_value = int(offset)
            limit_value = int(limit)
        except (TypeError, ValueError) as error:
            raise ValueError("offset and limit must be integers") from error
        if offset_value < 0:
            raise ValueError("offset must be non-negative")
        if limit_value < 1:
            raise ValueError("limit must be at least 1")

        now = _utc_now()
        with self._read() as conn:
            if conn is None or not _table_exists(conn):
                return {
                    "total": 0,
                    "returned": 0,
                    "offset": offset_value,
                    "next_offset": None,
                    "needs": [],
                }

            where: list[str] = []
            params: list[Any] = []
            if status_filter:
                placeholders = ",".join("?" for _ in status_filter)
                where.append(f"n.status IN ({placeholders})")
                params.extend(status_filter)
            if kind_filter:
                where.append("LOWER(n.kind) = LOWER(?)")
                params.append(kind_filter)
            if host_filter:
                where.append("n.target_host = ?")
                params.append(host_filter)
            if claimable:
                where.append(
                    "(n.status = ? OR (n.status = ? AND n.claim_expires_at IS NOT NULL AND n.claim_expires_at <= ?))"
                )
                params.extend([STATUS_QUEUED, STATUS_CLAIMED, now])
            if run_filter:
                where.append(
                    "(n.created_run_id = ? OR n.claim_run_id = ? OR EXISTS ("
                    "SELECT 1 FROM requesters r WHERE r.need_id = n.need_id AND r.run_id = ?"
                    "))"
                )
                params.extend([run_filter, run_filter, run_filter])
            if creator_filter:
                where.append("n.created_by = ?")
                params.append(creator_filter)
            where_sql = (" WHERE " + " AND ".join(where)) if where else ""

            total = int(
                conn.execute(f"SELECT COUNT(*) FROM needs n{where_sql}", params).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT n.* FROM needs n{where_sql}
                ORDER BY CASE n.priority
                    WHEN 'high' THEN 0 WHEN 'normal' THEN 1 WHEN 'low' THEN 2 ELSE 3 END ASC,
                    n.created_at ASC, n.rowid ASC
                LIMIT ? OFFSET ?
                """,
                [*params, limit_value, offset_value],
            ).fetchall()

        needs = [self._need_dict(row, now) for row in rows]
        returned = len(needs)
        next_offset = offset_value + returned if offset_value + returned < total else None
        return {
            "total": total,
            "returned": returned,
            "offset": offset_value,
            "next_offset": next_offset,
            "needs": needs,
        }

    def show(self, need_id: str) -> dict[str, Any]:
        need_id_clean = _required(need_id, "need-id")
        now = _utc_now()
        with self._read() as conn:
            if conn is None or not _table_exists(conn):
                raise ValueError(f"need not found: {need_id_clean}")
            row = self._fetch(conn, need_id_clean)
            if row is None:
                raise ValueError(f"need not found: {need_id_clean}")
            public = self._need_dict(row, now)
            requesters = self._requesters(conn, need_id_clean)
            event_rows = conn.execute(
                """
                SELECT event_id, need_id, event_type, actor, run_id, timestamp, payload_json
                FROM events WHERE need_id = ? ORDER BY event_id ASC
                """,
                (need_id_clean,),
            ).fetchall()
        events = [
            {
                "event_id": event["event_id"],
                "need_id": event["need_id"],
                "event_type": event["event_type"],
                "actor": event["actor"],
                "run_id": event["run_id"],
                "timestamp": event["timestamp"],
                "payload": _load_json(event["payload_json"], {}),
            }
            for event in event_rows
        ]
        return {
            "need_id": need_id_clean,
            "need": public,
            "requesters": requesters,
            "claim": public["claim"],
            "receipt": public["receipt"],
            "result": public["receipt"],
            "events": events,
        }

    def claim(
        self,
        need_id: str,
        *,
        agent_id: str,
        run_id: str,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> dict[str, Any]:
        need_id_clean = _required(need_id, "need-id")
        agent_clean = _required(agent_id, "agent-id")
        run_clean = _required(run_id, "run-id")
        ttl = _validate_ttl(ttl_seconds)
        token = "lnt_" + secrets.token_urlsafe(32)
        token_hash = _token_hash(token)
        now_dt = _utc_now_dt()
        now = _format_utc(now_dt)
        expires_at = _format_utc(now_dt + timedelta(seconds=ttl))
        error: str | None = None
        takeover = False
        result: dict[str, Any] | None = None

        with self._write() as conn:
            row = self._fetch(conn, need_id_clean)
            if row is None:
                error = f"need not found: {need_id_clean}"
            elif row["status"] == STATUS_CLAIMED:
                if _is_expired(row["claim_expires_at"], now):
                    takeover = True
                    self._expire_claim(
                        conn,
                        row,
                        now,
                        detected_by_agent=agent_clean,
                        detected_by_run=run_clean,
                    )
                else:
                    error = (
                        f"need {need_id_clean} is already claimed by {row['claim_agent_id']} "
                        f"(run {row['claim_run_id']}) until {row['claim_expires_at']}"
                    )
            elif row["status"] != STATUS_QUEUED:
                error = f"need {need_id_clean} is not claimable in status '{row['status']}'"

            if error is None:
                conn.execute(
                    """
                    UPDATE needs SET status = ?, claim_agent_id = ?, claim_run_id = ?,
                        claim_token_hash = ?, claim_expires_at = ?, claim_claimed_at = ?,
                        claim_renewed_at = NULL, updated_at = ?
                    WHERE need_id = ?
                    """,
                    (
                        STATUS_CLAIMED,
                        agent_clean,
                        run_clean,
                        token_hash,
                        expires_at,
                        now,
                        now,
                        need_id_clean,
                    ),
                )
                self._append_event(
                    conn,
                    need_id_clean,
                    "claimed",
                    actor=agent_clean,
                    run_id=run_clean,
                    timestamp=now,
                    payload={
                        "expires_at": expires_at,
                        "ttl_seconds": ttl,
                        "takeover": takeover,
                        "previous_claim_expired": takeover,
                    },
                )
                updated = self._fetch(conn, need_id_clean)
                public = self._need_dict(updated, now)
                result = {
                    "need_id": need_id_clean,
                    "status": STATUS_CLAIMED,
                    "claim_token": token,
                    "owner": {"agent_id": agent_clean, "run_id": run_clean},
                    "agent_id": agent_clean,
                    "run_id": run_clean,
                    "claimed_at": now,
                    "expires_at": expires_at,
                    "takeover": takeover,
                    "claim": public["claim"],
                    "need": public,
                }

        if error is not None:
            raise ValueError(error)
        assert result is not None
        return result

    def renew(
        self,
        need_id: str,
        *,
        claim_token: str,
        agent_id: str,
        run_id: str,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> dict[str, Any]:
        need_id_clean = _required(need_id, "need-id")
        token_clean = _required(claim_token, "claim-token")
        agent_clean = _required(agent_id, "agent-id")
        run_clean = _required(run_id, "run-id")
        ttl = _validate_ttl(ttl_seconds)
        now_dt = _utc_now_dt()
        now = _format_utc(now_dt)
        expires_at = _format_utc(now_dt + timedelta(seconds=ttl))
        error: str | None = None
        result: dict[str, Any] | None = None

        with self._write() as conn:
            row = self._fetch(conn, need_id_clean)
            if row is None:
                error = f"need not found: {need_id_clean}"
            elif row["status"] != STATUS_CLAIMED or not _claim_owner_matches(
                row, token_clean, agent_clean, run_clean
            ):
                error = f"invalid or stale claim token for need {need_id_clean}"
            elif _is_expired(row["claim_expires_at"], now):
                self._expire_claim(
                    conn,
                    row,
                    now,
                    detected_by_agent=agent_clean,
                    detected_by_run=run_clean,
                )
                error = f"claim lease expired for need {need_id_clean}; need returned to queue"
            else:
                previous_expiry = row["claim_expires_at"]
                conn.execute(
                    """
                    UPDATE needs SET claim_expires_at = ?, claim_renewed_at = ?, updated_at = ?
                    WHERE need_id = ?
                    """,
                    (expires_at, now, now, need_id_clean),
                )
                self._append_event(
                    conn,
                    need_id_clean,
                    "renewed",
                    actor=agent_clean,
                    run_id=run_clean,
                    timestamp=now,
                    payload={
                        "expires_at": expires_at,
                        "previous_expires_at": previous_expiry,
                        "ttl_seconds": ttl,
                    },
                )
                updated = self._fetch(conn, need_id_clean)
                public = self._need_dict(updated, now)
                result = {
                    "need_id": need_id_clean,
                    "status": STATUS_CLAIMED,
                    "agent_id": agent_clean,
                    "run_id": run_clean,
                    "owner": {"agent_id": agent_clean, "run_id": run_clean},
                    "renewed_at": now,
                    "expires_at": expires_at,
                    "claim": public["claim"],
                    "need": public,
                }

        if error is not None:
            raise ValueError(error)
        assert result is not None
        return result

    def fulfill(
        self,
        need_id: str,
        *,
        claim_token: str,
        outcome: str,
        surface_nodes: Iterable[str] | str | None = None,
        dom_controls: Iterable[str] | str | None = None,
        refs: Iterable[str] | str | None = None,
        matched_assertions: Iterable[str] | str | None = None,
        gaps: Iterable[str] | str | None = None,
        reason: str | None = None,
        observed_build: str | None = None,
        auth_state: str | None = None,
        wake_when: str | None = None,
    ) -> dict[str, Any]:
        need_id_clean = _required(need_id, "need-id")
        token_clean = _required(claim_token, "claim-token")
        outcome_clean = _choice(outcome, "outcome", OUTCOME_STATUSES)
        surface_node_list = _string_list(surface_nodes, "surface-node")
        dom_control_list = _string_list(dom_controls, "dom-control")
        ref_list = _string_list(refs, "ref")
        assertion_list = _string_list(matched_assertions, "matched-assertion")
        gap_list = _string_list(gaps, "gap")
        reason_clean = _clean_text(reason, "reason", required=False)
        build_clean = _clean_text(observed_build, "observed-build", required=False)
        auth_clean = _clean_text(auth_state, "auth-state", required=False)
        wake_clean = _clean_text(wake_when, "wake-when", required=False)

        unknown = self._unknown_captures(surface_node_list, dom_control_list)
        if unknown:
            raise ValueError(
                f"not in the live map: {', '.join(unknown)}; capture the state with "
                "agents/dom_surface.py and pass the IDs it returns"
            )

        has_result_ref = bool(surface_node_list or dom_control_list or ref_list)
        now = _utc_now()
        error: str | None = None
        receipt: dict[str, Any] | None = None
        result: dict[str, Any] | None = None

        with self._write() as conn:
            row = self._fetch(conn, need_id_clean)
            if row is None:
                error = f"need not found: {need_id_clean}"
            elif row["status"] != STATUS_CLAIMED:
                error = f"invalid or stale claim token: need {need_id_clean} is {row['status']}"
            elif not _token_hash_matches(row, token_clean):
                error = f"invalid or stale claim token for need {need_id_clean}"
            elif _is_expired(row["claim_expires_at"], now):
                self._expire_claim(conn, row, now)
                error = f"claim lease expired for need {need_id_clean}; need returned to queue"

            if error is None:
                if outcome_clean == STATUS_FULFILLED:
                    if not has_result_ref:
                        error = (
                            "fulfilled needs require at least one result reference "
                            "(--surface-node, --dom-control, or --ref)"
                        )
                    elif not assertion_list:
                        error = "fulfilled needs require at least one --matched-assertion"
                elif outcome_clean == STATUS_BLOCKED:
                    if not (reason_clean or gap_list or wake_clean):
                        error = "blocked needs require --reason, --gap, or --wake-when"
                else:
                    if not (gap_list or has_result_ref):
                        error = (
                            f"{outcome_clean} needs require at least one --gap, --ref, "
                            "--surface-node, or --dom-control"
                        )

            if error is None:
                receipt_payload = {
                    "outcome": outcome_clean,
                    "surface_nodes": surface_node_list,
                    "dom_controls": dom_control_list,
                    "refs": ref_list,
                    "matched_assertions": assertion_list,
                    "gaps": gap_list,
                    "reason": reason_clean,
                    "observed_build": build_clean,
                    "auth_state": auth_clean,
                    "wake_when": wake_clean,
                    "agent_id": row["claim_agent_id"],
                    "run_id": row["claim_run_id"],
                    "completed_at": now,
                }
                receipt = _redact_value(receipt_payload)
                if outcome_clean == STATUS_BLOCKED:
                    block_reason = reason_clean or (
                        gap_list[0] if gap_list else wake_clean
                    )
                    block_wake = wake_clean
                else:
                    block_reason = None
                    block_wake = None
                conn.execute(
                    """
                    UPDATE needs SET status = ?, receipt_json = ?, updated_at = ?,
                        claim_token_hash = NULL, block_reason = ?, blocker_key = NULL,
                        block_wake_when = ?
                    WHERE need_id = ?
                    """,
                    (
                        outcome_clean,
                        _canonical_json(receipt, "receipt"),
                        now,
                        block_reason,
                        block_wake,
                        need_id_clean,
                    ),
                )
                self._append_event(
                    conn,
                    need_id_clean,
                    outcome_clean,
                    actor=row["claim_agent_id"],
                    run_id=row["claim_run_id"],
                    timestamp=now,
                    payload=receipt,
                )
                updated = self._fetch(conn, need_id_clean)
                public = self._need_dict(updated, now)
                result = {
                    "need_id": need_id_clean,
                    "status": outcome_clean,
                    "receipt": receipt,
                    "result": receipt,
                    "need": public,
                }

        if error is not None:
            raise ValueError(error)
        assert result is not None
        return result

    def consume(
        self,
        need_id: str,
        *,
        actor: str,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        need_id_clean = _required(need_id, "need-id")
        actor_clean = _required(actor, "actor")
        run_clean = _optional(run_id)
        now = _utc_now()
        error: str | None = None
        result: dict[str, Any] | None = None

        with self._write() as conn:
            row = self._fetch(conn, need_id_clean)
            if row is None:
                error = f"need not found: {need_id_clean}"
            elif row["status"] != STATUS_FULFILLED:
                error = (
                    f"need {need_id_clean} must be fulfilled before consume "
                    f"(status={row['status']})"
                )
            else:
                conn.execute(
                    """
                    UPDATE needs SET status = ?, closed_at = ?, closed_by = ?,
                        closed_run_id = ?, updated_at = ?
                    WHERE need_id = ?
                    """,
                    (STATUS_CONSUMED, now, actor_clean, run_clean, now, need_id_clean),
                )
                self._append_event(
                    conn,
                    need_id_clean,
                    "consumed",
                    actor=actor_clean,
                    run_id=run_clean,
                    timestamp=now,
                    payload={"previous_status": STATUS_FULFILLED},
                )
                updated = self._fetch(conn, need_id_clean)
                public = self._need_dict(updated, now)
                result = {
                    "need_id": need_id_clean,
                    "status": STATUS_CONSUMED,
                    "receipt": public["receipt"],
                    "result": public["receipt"],
                    "need": public,
                }

        if error is not None:
            raise ValueError(error)
        assert result is not None
        return result

    def reopen(
        self,
        need_id: str,
        *,
        reason: str,
        actor: str,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        need_id_clean = _required(need_id, "need-id")
        reason_clean = _clean_text(reason, "reason")
        actor_clean = _required(actor, "actor")
        run_clean = _optional(run_id)
        now = _utc_now()
        error: str | None = None
        result: dict[str, Any] | None = None

        with self._write() as conn:
            row = self._fetch(conn, need_id_clean)
            if row is None:
                error = f"need not found: {need_id_clean}"
            elif row["status"] not in REOPENABLE_STATUSES:
                error = f"cannot reopen need {need_id_clean} from status '{row['status']}'"
            else:
                placeholders = ",".join("?" for _ in ACTIVE_DEDUPE_STATUSES)
                active = conn.execute(
                    f"""
                    SELECT need_id FROM needs
                    WHERE dedupe_key = ? AND need_id <> ? AND status IN ({placeholders})
                    ORDER BY rowid ASC LIMIT 1
                    """,
                    (row["dedupe_key"], need_id_clean, *ACTIVE_DEDUPE_STATUSES),
                ).fetchone()
                if active is not None:
                    error = (
                        f"cannot reopen need {need_id_clean}: active need "
                        f"{active['need_id']} already uses dedupe key"
                    )
            if error is None and row["status"] in REOPENABLE_STATUSES:
                previous_status = row["status"]
                previous_receipt = _load_json(row["receipt_json"], None)
                previous_claim = self._claim_view(row, now)
                new_revision = int(row["revision"]) + 1
                conn.execute(
                    """
                    UPDATE needs SET status = ?, revision = ?, updated_at = ?,
                        claim_agent_id = NULL, claim_run_id = NULL, claim_token_hash = NULL,
                        claim_expires_at = NULL, claim_claimed_at = NULL, claim_renewed_at = NULL,
                        receipt_json = NULL, block_reason = NULL, blocker_key = NULL,
                        block_wake_when = NULL, terminal_reason = NULL, closed_at = NULL,
                        closed_by = NULL, closed_run_id = NULL
                    WHERE need_id = ?
                    """,
                    (STATUS_QUEUED, new_revision, now, need_id_clean),
                )
                self._append_event(
                    conn,
                    need_id_clean,
                    "reopened",
                    actor=actor_clean,
                    run_id=run_clean,
                    timestamp=now,
                    payload={
                        "reason": reason_clean,
                        "previous_status": previous_status,
                        "previous_receipt": previous_receipt,
                        "previous_result": previous_receipt,
                        "previous_claim": previous_claim,
                        "revision": new_revision,
                    },
                )
                updated = self._fetch(conn, need_id_clean)
                public = self._need_dict(updated, now)
                result = {
                    "need_id": need_id_clean,
                    "status": STATUS_QUEUED,
                    "revision": new_revision,
                    "need": public,
                }

        if error is not None:
            raise ValueError(error)
        assert result is not None
        return result

    def block(
        self,
        need_id: str,
        *,
        reason: str,
        actor: str,
        run_id: str | None = None,
        blocker_key: str | None = None,
        wake_when: str | None = None,
        claim_token: str | None = None,
    ) -> dict[str, Any]:
        need_id_clean = _required(need_id, "need-id")
        reason_clean = _clean_text(reason, "reason")
        actor_clean = _required(actor, "actor")
        run_clean = _optional(run_id)
        blocker_key_clean = _clean_text(blocker_key, "blocker-key", required=False)
        wake_clean = _clean_text(wake_when, "wake-when", required=False)
        token_clean = _optional(claim_token)
        now = _utc_now()
        error: str | None = None
        result: dict[str, Any] | None = None

        with self._write() as conn:
            row = self._fetch(conn, need_id_clean)
            if row is None:
                error = f"need not found: {need_id_clean}"
            elif row["status"] not in (STATUS_QUEUED, STATUS_CLAIMED):
                error = f"need {need_id_clean} cannot be blocked from status '{row['status']}'"
            else:
                previous_status = row["status"]
                previous_claim = self._claim_view(row, now)
                expired_during = False
                if row["status"] == STATUS_CLAIMED:
                    if _is_expired(row["claim_expires_at"], now):
                        expired_during = True
                        self._expire_claim(
                            conn,
                            row,
                            now,
                            detected_by_agent=actor_clean,
                            detected_by_run=run_clean,
                        )
                        row = self._fetch(conn, need_id_clean)
                    elif not token_clean:
                        error = (
                            f"claim token is required to block claimed need {need_id_clean}"
                        )
                    elif not _token_hash_matches(row, token_clean):
                        error = f"invalid or stale claim token for need {need_id_clean}"

                if error is None:
                    effective_wake = wake_clean if wake_clean is not None else _optional(row["wake_when"])
                    conn.execute(
                        """
                        UPDATE needs SET status = ?, block_reason = ?, blocker_key = ?,
                            block_wake_when = ?, claim_token_hash = NULL, updated_at = ?
                        WHERE need_id = ?
                        """,
                        (
                            STATUS_BLOCKED,
                            reason_clean,
                            blocker_key_clean,
                            effective_wake,
                            now,
                            need_id_clean,
                        ),
                    )
                    self._append_event(
                        conn,
                        need_id_clean,
                        "blocked",
                        actor=actor_clean,
                        run_id=run_clean,
                        timestamp=now,
                        payload={
                            "reason": reason_clean,
                            "blocker_key": blocker_key_clean,
                            "wake_when": effective_wake,
                            "previous_status": previous_status,
                            "claim_expired": expired_during,
                            "previous_claim": previous_claim,
                        },
                    )
                    updated = self._fetch(conn, need_id_clean)
                    public = self._need_dict(updated, now)
                    result = {
                        "need_id": need_id_clean,
                        "status": STATUS_BLOCKED,
                        "need": public,
                    }

        if error is not None:
            raise ValueError(error)
        assert result is not None
        return result

    def cancel(
        self,
        need_id: str,
        *,
        reason: str,
        actor: str,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        return self._terminal(
            need_id,
            target_status=STATUS_CANCELLED,
            event_type="cancelled",
            reason=reason,
            actor=actor,
            run_id=run_id,
        )

    def stale(
        self,
        need_id: str,
        *,
        reason: str,
        actor: str,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        return self._terminal(
            need_id,
            target_status=STATUS_STALE,
            event_type="stale",
            reason=reason,
            actor=actor,
            run_id=run_id,
        )

    def _terminal(
        self,
        need_id: str,
        *,
        target_status: str,
        event_type: str,
        reason: str,
        actor: str,
        run_id: str | None,
    ) -> dict[str, Any]:
        need_id_clean = _required(need_id, "need-id")
        reason_clean = _clean_text(reason, "reason")
        actor_clean = _required(actor, "actor")
        run_clean = _optional(run_id)
        now = _utc_now()
        error: str | None = None
        result: dict[str, Any] | None = None

        with self._write() as conn:
            row = self._fetch(conn, need_id_clean)
            if row is None:
                error = f"need not found: {need_id_clean}"
            elif row["status"] in TERMINAL_STATUSES:
                error = f"need {need_id_clean} is already terminal (status={row['status']})"
            else:
                previous_status = row["status"]
                previous_claim = self._claim_view(row, now)
                conn.execute(
                    """
                    UPDATE needs SET status = ?, terminal_reason = ?, closed_at = ?,
                        closed_by = ?, closed_run_id = ?, claim_token_hash = NULL,
                        claim_expires_at = NULL, updated_at = ?
                    WHERE need_id = ?
                    """,
                    (
                        target_status,
                        reason_clean,
                        now,
                        actor_clean,
                        run_clean,
                        now,
                        need_id_clean,
                    ),
                )
                self._append_event(
                    conn,
                    need_id_clean,
                    event_type,
                    actor=actor_clean,
                    run_id=run_clean,
                    timestamp=now,
                    payload={
                        "reason": reason_clean,
                        "previous_status": previous_status,
                        "previous_claim": previous_claim,
                    },
                )
                updated = self._fetch(conn, need_id_clean)
                public = self._need_dict(updated, now)
                result = {
                    "need_id": need_id_clean,
                    "status": target_status,
                    "reason": reason_clean,
                    "receipt": public["receipt"],
                    "result": public["receipt"],
                    "need": public,
                }

        if error is not None:
            raise ValueError(error)
        assert result is not None
        return result


# -- CLI -----------------------------------------------------------------


def _parse_json_argument(value: str, flag: str, allowed: type | tuple[type, ...]):
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError as error:
        raise ValueError(f"{flag} must be valid JSON: {error.msg}") from error
    if not isinstance(parsed, allowed):
        if allowed is dict:
            expected = "a JSON object"
        else:
            expected = "a JSON array or object"
        raise ValueError(f"{flag} must be {expected}")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", help="Shared storage base override (test/local use)")
    parser.add_argument("--family", default="web_bounty")
    parser.add_argument("--lane", default="web")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create = subparsers.add_parser("create", help="File or join a live-evidence need")
    create.add_argument("--program", required=True)
    create.add_argument("--kind", required=True)
    create.add_argument("--title", required=True)
    create.add_argument("--question", required=True)
    create.add_argument("--done-when", dest="done_when", required=True)
    create.add_argument("--subject")
    create.add_argument("--target-json", default="{}")
    create.add_argument("--clues-json", default="[]")
    create.add_argument("--evidence-ref", action="append", default=[])
    create.add_argument("--wake-when", dest="wake_when")
    create.add_argument("--priority", choices=VALID_PRIORITIES, default="normal")
    create.add_argument("--created-by", dest="created_by", required=True)
    create.add_argument("--run-id", dest="run_id", required=True)
    create.add_argument("--dedupe-key", dest="dedupe_key")

    list_cmd = subparsers.add_parser("list", help="List needs with pagination and filters")
    list_cmd.add_argument("--program", required=True)
    list_cmd.add_argument("--status", action="append", default=[])
    list_cmd.add_argument("--kind")
    list_cmd.add_argument("--host")
    list_cmd.add_argument("--claimable", action="store_true")
    list_cmd.add_argument("--run-id", dest="run_id")
    list_cmd.add_argument("--created-by", dest="created_by")
    list_cmd.add_argument("--offset", type=int, default=0)
    list_cmd.add_argument("--limit", type=int, default=50)

    show = subparsers.add_parser("show", help="Show a need with requesters, receipt, and events")
    show.add_argument("--program", required=True)
    show.add_argument("--need-id", dest="need_id", required=True)

    claim = subparsers.add_parser("claim", help="Claim a queued or lease-expired need")
    claim.add_argument("--program", required=True)
    claim.add_argument("--need-id", dest="need_id", required=True)
    claim.add_argument("--agent-id", dest="agent_id", required=True)
    claim.add_argument("--run-id", dest="run_id", required=True)
    claim.add_argument("--ttl-seconds", dest="ttl_seconds", type=int, default=DEFAULT_TTL_SECONDS)

    renew = subparsers.add_parser("renew", help="Renew a held claim lease")
    renew.add_argument("--program", required=True)
    renew.add_argument("--need-id", dest="need_id", required=True)
    renew.add_argument("--claim-token", dest="claim_token", required=True)
    renew.add_argument("--agent-id", dest="agent_id", required=True)
    renew.add_argument("--run-id", dest="run_id", required=True)
    renew.add_argument("--ttl-seconds", dest="ttl_seconds", type=int, default=DEFAULT_TTL_SECONDS)

    fulfill = subparsers.add_parser("fulfill", help="Record a claimed need's outcome and receipt")
    fulfill.add_argument("--program", required=True)
    fulfill.add_argument("--need-id", dest="need_id", required=True)
    fulfill.add_argument("--claim-token", dest="claim_token", required=True)
    fulfill.add_argument("--outcome", choices=OUTCOME_STATUSES, required=True)
    fulfill.add_argument("--surface-node", action="append", default=[])
    fulfill.add_argument("--dom-control", action="append", default=[])
    fulfill.add_argument("--ref", action="append", default=[])
    fulfill.add_argument("--matched-assertion", action="append", default=[])
    fulfill.add_argument("--gap", action="append", default=[])
    fulfill.add_argument("--reason")
    fulfill.add_argument("--observed-build", dest="observed_build")
    fulfill.add_argument("--auth-state", dest="auth_state")
    fulfill.add_argument("--wake-when", dest="wake_when")

    consume = subparsers.add_parser("consume", help="Consume a fulfilled need without deleting it")
    consume.add_argument("--program", required=True)
    consume.add_argument("--need-id", dest="need_id", required=True)
    consume.add_argument("--actor", required=True)
    consume.add_argument("--run-id", dest="run_id")

    reopen = subparsers.add_parser("reopen", help="Reopen a closed or partial need as queued")
    reopen.add_argument("--program", required=True)
    reopen.add_argument("--need-id", dest="need_id", required=True)
    reopen.add_argument("--reason", required=True)
    reopen.add_argument("--actor", required=True)
    reopen.add_argument("--run-id", dest="run_id")

    block = subparsers.add_parser("block", help="Mark a queued/claimed need blocked")
    block.add_argument("--program", required=True)
    block.add_argument("--need-id", dest="need_id", required=True)
    block.add_argument("--reason", required=True)
    block.add_argument("--blocker-key", dest="blocker_key")
    block.add_argument("--wake-when", dest="wake_when")
    block.add_argument("--claim-token", dest="claim_token")
    block.add_argument("--actor", required=True)
    block.add_argument("--run-id", dest="run_id")

    cancel = subparsers.add_parser("cancel", help="Mark a need cancelled (terminal)")
    cancel.add_argument("--program", required=True)
    cancel.add_argument("--need-id", dest="need_id", required=True)
    cancel.add_argument("--reason", required=True)
    cancel.add_argument("--actor", required=True)
    cancel.add_argument("--run-id", dest="run_id")

    stale = subparsers.add_parser("stale", help="Mark a need stale (terminal)")
    stale.add_argument("--program", required=True)
    stale.add_argument("--need-id", dest="need_id", required=True)
    stale.add_argument("--reason", required=True)
    stale.add_argument("--actor", required=True)
    stale.add_argument("--run-id", dest="run_id")

    return parser


def _store(args: argparse.Namespace) -> LiveNeedStore:
    return LiveNeedStore(
        args.program,
        family=args.family,
        lane=args.lane,
        root_override=args.root,
    )


def run(args: argparse.Namespace) -> dict[str, Any]:
    store = _store(args)
    if args.command == "create":
        target = _parse_json_argument(args.target_json, "--target-json", dict)
        clues = _parse_json_argument(args.clues_json, "--clues-json", (list, dict))
        return store.create(
            kind=args.kind,
            title=args.title,
            question=args.question,
            done_when=args.done_when,
            created_by=args.created_by,
            run_id=args.run_id,
            subject=args.subject,
            target=target,
            clues=clues,
            evidence_refs=args.evidence_ref,
            wake_when=args.wake_when,
            priority=args.priority,
            dedupe_key=args.dedupe_key,
        )
    if args.command == "list":
        return store.list(
            statuses=args.status,
            kind=args.kind,
            host=args.host,
            claimable=args.claimable,
            run_id=args.run_id,
            created_by=args.created_by,
            offset=args.offset,
            limit=args.limit,
        )
    if args.command == "show":
        return store.show(args.need_id)
    if args.command == "claim":
        return store.claim(
            args.need_id,
            agent_id=args.agent_id,
            run_id=args.run_id,
            ttl_seconds=args.ttl_seconds,
        )
    if args.command == "renew":
        return store.renew(
            args.need_id,
            claim_token=args.claim_token,
            agent_id=args.agent_id,
            run_id=args.run_id,
            ttl_seconds=args.ttl_seconds,
        )
    if args.command == "fulfill":
        return store.fulfill(
            args.need_id,
            claim_token=args.claim_token,
            outcome=args.outcome,
            surface_nodes=args.surface_node,
            dom_controls=args.dom_control,
            refs=args.ref,
            matched_assertions=args.matched_assertion,
            gaps=args.gap,
            reason=args.reason,
            observed_build=args.observed_build,
            auth_state=args.auth_state,
            wake_when=args.wake_when,
        )
    if args.command == "consume":
        return store.consume(args.need_id, actor=args.actor, run_id=args.run_id)
    if args.command == "reopen":
        return store.reopen(
            args.need_id,
            reason=args.reason,
            actor=args.actor,
            run_id=args.run_id,
        )
    if args.command == "block":
        return store.block(
            args.need_id,
            reason=args.reason,
            actor=args.actor,
            run_id=args.run_id,
            blocker_key=args.blocker_key,
            wake_when=args.wake_when,
            claim_token=args.claim_token,
        )
    if args.command == "cancel":
        return store.cancel(
            args.need_id,
            reason=args.reason,
            actor=args.actor,
            run_id=args.run_id,
        )
    if args.command == "stale":
        return store.stale(
            args.need_id,
            reason=args.reason,
            actor=args.actor,
            run_id=args.run_id,
        )
    raise ValueError(f"unknown command: {args.command}")


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        payload = run(args)
    except (ValueError, sqlite3.Error) as error:
        parser.error(str(error))
    print(json.dumps(payload, sort_keys=True))


if __name__ == "__main__":
    main()
