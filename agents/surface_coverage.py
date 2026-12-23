"""Evidence-linked live-surface/class coverage, distinct from static file coverage.

This index records the *denominator* that Attempts and MapStore cannot supply:
which mapped surfaces have an explicitly relevant vulnerability-class question.
It never interprets an Attempt or finding as automatic completion.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agents.storage_resolver import resolve_storage
from agents.coverage_evidence import verify_references
from agents.gadget_chain import class_filter_value
from agents.map_store import MAP_DIRNAME
from agents.vuln_classes import _class_key

STATES = {"no_assessment", "in_progress", "blocked", "bounded_review"}
# Read old lane-local SQLite rows without rewriting history or changing XSS pressure.
LEGACY_STATUSES = {"untested": "no_assessment", "exhausted": "bounded_review"}
# A decision made on another mapped version is stale, whatever status is stored (``a`` assessments, ``s`` surfaces).
REVIEW_STATUS_SQL = """CASE WHEN a.status NOT IN ('untested','no_assessment') AND a.assessed_fingerprint != ''
                                 AND a.assessed_fingerprint !=
                                     CASE WHEN s.fingerprint != '' THEN s.fingerprint
                                          ELSE '@mapper-run:' || s.run_id END THEN 'stale'
                            WHEN a.status = 'untested' THEN 'no_assessment'
                            WHEN a.status = 'exhausted' THEN 'bounded_review'
                            ELSE a.status END"""
# A browser rule only holds for the engine it was tested in; another client may ship an older one.
_BROWSER_RULE = re.compile(
    r"\b(?:csp(?!\.\w|-report)|content-security-policy|strict-dynamic|trusted types|samesite|corb|orb|"
    r"sandbox(?:ed)? iframe|iframe sandbox|same-origin policy)\b", re.IGNORECASE)
_RULE_ABSENT = re.compile(r"\b(?:no|without|neither|lacks?|missing)[\s-]+(?:(?:an?|any|enforced|script-src)\s+)*csp\b", re.IGNORECASE)
_BROWSER_VERSION = re.compile(
    r"\b(?:chrome|chromium|edge|firefox|safari|webkit|webview|electron)\b[\s/]*v?\d{2,}", re.IGNORECASE)


def is_browser_rule(boundary: str) -> bool:
    """True when the closure rests on something the browser enforces, such as CSP or a sandboxed iframe."""
    return bool(_BROWSER_RULE.search(_RULE_ABSENT.sub("", boundary or "")))


def _review_status(status: str) -> str:
    return LEGACY_STATUSES.get(status, status)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# Secret-shaped values: a header or key followed by its value, or a token shape.
# Security vocabulary on its own ("authorization code", "cookie banner") is not
# a secret and stays recordable in free text.
_SECRET_VALUE_PATTERNS = (
    re.compile(r"(?P<keep>\b(?:set-cookie|cookie)\s*[:=]\s*)(?P<secret>[^\s;]+(?:;\s*[^\s;]+=[^\s;]+)*)", re.I),
    re.compile(r"(?P<keep>\bauthorization(?:\s+header)?\s*[:=]?\s*(?:bearer|basic|token|digest)\s+)(?P<secret>\S+)", re.I),
    re.compile(r"(?P<keep>\bauthorization\s*[:=]\s*)(?P<secret>(?!(?:bearer|basic|token|digest)\b)\S+)", re.I),
    re.compile(r"(?P<keep>\bbearer\s+)(?P<secret>(?=\S*[\d._~+/=-])[A-Za-z0-9._~+/=-]{8,})", re.I),
    re.compile(r"(?P<keep>(?<![A-Za-z0-9])[\w-]*(?:token|secret|passw(?:or)?d|api[_-]?key|session[_-]?id|sessionid"
               r"|credential|signature)[\w-]*[\"']?\s*[:=]\s*[\"']?)(?P<secret>[^\s\"',;&]+)", re.I),
    # Query values that act as credentials, and credentials embedded in a URL.
    re.compile(r"(?P<keep>[?&](?:code|state|nonce|ticket|sid|sig|csrf[\w-]*|xsrf[\w-]*|session[\w-]*)=)"
               r"(?P<secret>[^&\s#]+)", re.I),
    re.compile(r"(?P<keep>\b[a-z][a-z0-9+.-]*://)(?P<secret>[^\s/@:]+:[^\s/@]+)(?=@)", re.I),
    re.compile(r"(?P<keep>)(?P<secret>\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*)"),
)
# Identifiers may name a security field ("Cookie header", "Authorization header",
# cookie flag names) but not carry a value: a header line, a name=value pair after
# the cookie word, or a token-shaped credential after bearer/authorization.
_IDENTIFIER_SECRET_PATTERNS = (
    re.compile(r"(?P<keep>\b(?:authorization|set-cookie|cookie)\s*[:=]\s*)(?P<secret>\S+)", re.I),
    re.compile(r"(?P<keep>\b(?:set-)?cookie\s+)(?P<secret>[^\s=;]+=[^\s;]+)", re.I),
    re.compile(r"(?P<keep>\bbearer\s+)(?P<secret>[A-Za-z0-9._~+/=-]{12,})", re.I),
    re.compile(r"(?P<keep>\bauthorization\s+)(?P<secret>(?=\S*\d)[A-Za-z0-9._~+/=-]{16,})", re.I),
    re.compile(r"(?P<keep>\b(?:(?:access|refresh|client)[_-])?(?:token|secret)\s*[:=]\s*)(?P<secret>\S+)", re.I),
    re.compile(r"(?P<keep>\b(?:password|api[_-]?key)\s*[:=]\s*)(?P<secret>\S+)", re.I),
)
_JWT_PATTERN = _SECRET_VALUE_PATTERNS[-1]
# Typed evidence pointers are parsed structurally: their run IDs and map paths are
# names (often of the parameter under test), not secret values.
_POINTER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_MAP_PATH = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*\Z")
_AGENT = re.compile(r"[A-Za-z][A-Za-z0-9._-]*(?::[A-Za-z0-9][A-Za-z0-9._@-]*)?\Z")


def _describe_secret(match: re.Match[str]) -> str:
    """Name what matched without echoing the value itself."""
    keep = match.group("keep").strip()
    if keep.endswith("://"):
        return "credentials embedded in a URL"
    return f"{keep!r} followed by a value" if keep else "a JWT-shaped token"


def _plain(value: Any, label: str, *, required: bool = False) -> str:
    """Validate a stable identifier: no query, fragment, newline, or secret value."""
    text = str(value or "").strip()
    if required and not text:
        raise ValueError(f"{label} is required")
    if any(c in text for c in ("?", "#", "\n", "\r")):
        raise ValueError(f"{label} must be a stable identifier without a query, fragment, or newline; "
                         "keep that detail in a free-text field")
    for pattern in (*_IDENTIFIER_SECRET_PATTERNS, *_SECRET_VALUE_PATTERNS):
        match = pattern.search(text)
        if match:
            raise ValueError(f"{label} contains authentication material ({_describe_secret(match)}); "
                             "name the field without its value, or use an opaque evidence ID")
    return text


def _evidence_ref(value: Any) -> str:
    """Accept attempt:<run-id>:<attempt-id> and map:<maps-relative-path> by shape."""
    text = str(value or "").strip()
    kind, _, rest = text.partition(":")
    if kind == "attempt":
        run_id, separator, attempt_id = rest.partition(":")
        typed = bool(separator) and bool(_POINTER_ID.match(run_id)) and bool(_POINTER_ID.match(attempt_id))
    elif kind == "map":
        typed = bool(_MAP_PATH.match(rest)) and ".." not in rest.split("/")
    else:
        typed = False
    if typed and not _JWT_PATTERN.search(text):
        return text
    return _plain(text, "evidence_ref", required=True)  # legacy opaque reference


def _prose(value: Any, label: str, *, required: bool = False) -> str:
    """Keep free-text reasoning whole; mask only secret-shaped values in place."""
    text = str(value or "").strip()
    if required and not text:
        raise ValueError(f"{label} is required")
    for pattern in _SECRET_VALUE_PATTERNS:
        text = pattern.sub(lambda match: match.group("keep") + "[REDACTED]", text)
    return text


def _bare_host(host: str) -> str:
    """``https://app.example/`` and ``app.example`` are one host; a port or another scheme stays."""
    return re.sub(r"^https?://", "", str(host or "").strip().lower()).rstrip("/")


def _surface_id(identity: dict[str, str]) -> str:
    return "S-" + hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()[:24]


def _add_filters(db: sqlite3.Connection) -> None:
    """Compare stored classes and hosts by meaning; rows keep the spelling they were recorded with."""
    db.create_function("class_of", 1, class_filter_value, deterministic=True)
    db.create_function("host_of", 1, _bare_host, deterministic=True)


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in db.execute(f"PRAGMA table_info({table})")}


_HTTP_METHOD = re.compile(r"^(get|post|put|patch|delete|head|options)\s+", re.I)
_GENERIC_KEY_TOKENS = {"get", "post", "put", "patch", "delete", "head", "options",
                       "http", "https", "ws", "wss", "www"}


def _http_method(surface_key: str) -> str | None:
    match = _HTTP_METHOD.match(surface_key.strip())
    return match.group(1).lower() if match else None


def _key_tokens(surface_key: str, host: str) -> set[str]:
    """Lowercase word set of a surface key, minus method, scheme, and host words."""
    host_words = set(re.findall(r"[a-z0-9]+", host.lower()))
    return set(re.findall(r"[a-z0-9]+", surface_key.lower())) - _GENERIC_KEY_TOKENS - host_words


def _is_subroute(first: str, second: str) -> bool:
    """`/users` and `/users/{id}` are distinct routes, not one route spelled twice."""
    paths = sorted((_HTTP_METHOD.sub("", key.strip()) for key in (first, second)), key=len)
    return paths[1].startswith(paths[0].rstrip("/") + "/")


class SurfaceCoverageStore:
    """One lane-local SQLite index; class semantics remain with specialist agents."""

    def __init__(self, program: str, *, family: str, lane: str, root_override: str | Path | None = None) -> None:
        layout = resolve_storage(program, family=family, lane=lane, root_override=root_override, create=False)
        self.lane_root = layout.lane_root
        self.path = layout.ledgers_root / "surface_coverage.sqlite"
        self._maps_root = layout.recon_root / MAP_DIRNAME
        self._evidence_scope = (layout.program, layout.family, layout.lane, root_override)

    def _connect(self) -> sqlite3.Connection:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        _add_filters(db)
        db.execute("PRAGMA busy_timeout=15000")
        db.executescript("""
            CREATE TABLE IF NOT EXISTS surfaces (
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, host TEXT NOT NULL,
                surface_key TEXT NOT NULL, input_key TEXT NOT NULL, consumer TEXT NOT NULL,
                source_ref TEXT NOT NULL, run_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS assessments (
                surface_id TEXT NOT NULL REFERENCES surfaces(id), class_name TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'no_assessment', pressure TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '', boundary TEXT NOT NULL DEFAULT '',
                axes_json TEXT NOT NULL DEFAULT '[]', evidence_json TEXT NOT NULL DEFAULT '[]',
                reopen_when TEXT NOT NULL DEFAULT '', assessed_fingerprint TEXT NOT NULL DEFAULT '',
                agent TEXT NOT NULL DEFAULT '', assessment_run_id TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL, reviewed_version TEXT NOT NULL DEFAULT '',
                PRIMARY KEY(surface_id, class_name)
            );
            CREATE INDEX IF NOT EXISTS coverage_by_class ON assessments(class_name, status);
            CREATE TABLE IF NOT EXISTS previous_fingerprints (
                surface_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
                PRIMARY KEY(surface_id, fingerprint)
            );
            CREATE TABLE IF NOT EXISTS assessment_history (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT, surface_id TEXT NOT NULL,
                class_name TEXT NOT NULL, status TEXT NOT NULL, pressure TEXT NOT NULL,
                reason TEXT NOT NULL, boundary TEXT NOT NULL, axes_json TEXT NOT NULL,
                evidence_json TEXT NOT NULL, reopen_when TEXT NOT NULL,
                fingerprint TEXT NOT NULL, agent TEXT NOT NULL, run_id TEXT NOT NULL,
                recorded_at TEXT NOT NULL, reviewed_version TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS coverage_history_subject
                ON assessment_history(surface_id, class_name, event_id);
            CREATE TABLE IF NOT EXISTS surface_sources (
                surface_id TEXT NOT NULL REFERENCES surfaces(id),
                source_ref TEXT NOT NULL, run_id TEXT NOT NULL,
                added_at TEXT NOT NULL,
                PRIMARY KEY(surface_id, source_ref, run_id)
            );
        """)
        for table in ("assessments", "assessment_history"):  # Indexes created before reviewed_version.
            if "reviewed_version" not in _columns(db, table):
                try:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN reviewed_version TEXT NOT NULL DEFAULT ''")
                except sqlite3.OperationalError as exc:
                    if "duplicate column" not in str(exc):  # A concurrent writer migrated first.
                        raise
        return db

    def _read_connection(self) -> sqlite3.Connection:
        """Open an existing index without running schema setup or migration."""
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True, timeout=15)
        db.row_factory = sqlite3.Row
        _add_filters(db)
        db.execute("PRAGMA busy_timeout=15000")
        return db

    def discover(self, *, kind: str, host: str, surface_key: str, source_ref: str, run_id: str,
                 class_name: str | None = None, input_key: str = "", consumer: str = "",
                 fingerprint: str = "") -> str:
        return self.discover_many([dict(kind=kind, host=host, surface_key=surface_key,
                                        source_ref=source_ref, run_id=run_id, class_name=class_name,
                                        input_key=input_key, consumer=consumer, fingerprint=fingerprint)])[0]

    def discover_many(self, rows: list[dict[str, Any]]) -> list[str]:
        """Import a mapper batch atomically; invalid later rows roll back earlier ones."""
        ids = []
        seen_ids: set[str] = set()
        with self._connect() as db:
            for line_number, row in enumerate(rows, 1):
                try:
                    identity = {
                        "kind": _plain(row.get("kind"), "kind", required=True),
                        "host": _bare_host(_plain(row.get("host"), "host", required=True)),
                        "surface_key": _plain(row.get("surface_key"), "surface_key", required=True),
                        "input_key": _plain(row.get("input_key"), "input_key"),
                        "consumer": _plain(row.get("consumer"), "consumer"),
                    }
                    source_ref = _plain(row.get("source_ref"), "source_ref", required=True)
                    run_id = _plain(row.get("run_id"), "run_id", required=True)
                    fingerprint = _plain(row.get("fingerprint"), "fingerprint")
                    classes = row.get("class_names", [row.get("class_name")])
                    if not isinstance(classes, list) or any(value is not None and not isinstance(value, str) for value in classes):
                        raise ValueError("class_names must be a list of strings")
                    class_names = [_plain(value or "", "class_name").lower() for value in classes]
                    surface_id = _surface_id(identity)
                    # A surface stored before hosts lost their scheme keeps its ID, and so its reviews.
                    for scheme in ("https://", "http://"):
                        older = {**identity, "host": scheme + identity["host"]}
                        if db.execute("SELECT 1 FROM surfaces WHERE id=?", (_surface_id(older),)).fetchone():
                            identity, surface_id = older, _surface_id(older)
                            break
                    timestamp = _now()
                    previous = db.execute("SELECT fingerprint,source_ref,run_id,first_seen FROM surfaces WHERE id=?",
                                          (surface_id,)).fetchone()
                    if previous and not previous["fingerprint"] and not fingerprint and run_id != previous["run_id"]:
                        old_run = db.execute("""SELECT 1 FROM surface_sources
                                                WHERE surface_id=? AND run_id=?""",
                                             (surface_id, run_id)).fetchone()
                        if old_run:
                            raise ValueError("older mapper run cannot replace current unversioned inventory")
                    if previous:
                        db.execute("""INSERT OR IGNORE INTO surface_sources(surface_id,source_ref,run_id,added_at)
                                      VALUES(?,?,?,?)""",
                                   (surface_id, previous["source_ref"], previous["run_id"], previous["first_seen"]))
                        if not previous["fingerprint"]:
                            # Older unversioned decisions have no mapper baseline; capture it
                            # before replacing the current run, without altering their history.
                            db.execute("""UPDATE assessments SET assessed_fingerprint=?
                                          WHERE surface_id=? AND status NOT IN ('untested','no_assessment')
                                            AND assessed_fingerprint=''""",
                                       ("@mapper-run:" + previous["run_id"], surface_id))
                    if previous and fingerprint and fingerprint != previous["fingerprint"]:
                        seen = db.execute("SELECT 1 FROM previous_fingerprints WHERE surface_id=? AND fingerprint=?",
                                          (surface_id, fingerprint)).fetchone()
                        if seen:
                            raise ValueError("older fingerprint cannot replace current mapped version")
                        if previous["fingerprint"]:
                            db.execute("INSERT OR IGNORE INTO previous_fingerprints(surface_id,fingerprint) VALUES(?,?)",
                                       (surface_id, previous["fingerprint"]))
                    db.execute("""INSERT INTO surfaces(id,kind,host,surface_key,input_key,consumer,source_ref,run_id,fingerprint,first_seen,last_seen)
                                  VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                                  source_ref=excluded.source_ref,run_id=excluded.run_id,
                                  fingerprint=CASE WHEN excluded.fingerprint != '' THEN excluded.fingerprint ELSE surfaces.fingerprint END,
                                  last_seen=excluded.last_seen""",
                               (surface_id, *identity.values(), source_ref, run_id, fingerprint, timestamp, timestamp))
                    db.execute("""INSERT OR IGNORE INTO surface_sources(surface_id,source_ref,run_id,added_at)
                                  VALUES(?,?,?,?)""", (surface_id, source_ref, run_id, timestamp))
                    for class_name in class_names:
                        if class_name:
                            db.execute("""INSERT OR IGNORE INTO assessments(surface_id,class_name,status,updated_at)
                                          VALUES(?,?,?,?)""", (surface_id, class_name, "no_assessment", timestamp))
                    if surface_id not in seen_ids:
                        seen_ids.add(surface_id)
                        ids.append(surface_id)
                except ValueError as exc:
                    raise ValueError(f"inventory line {line_number}: {exc}") from exc
        return ids

    def near_matches(self, surface_ids: list[str], *, per_surface: int = 3,
                     limit: int = 20) -> list[dict[str, Any]]:
        """Warn about likely re-spellings: same host and class, overlapping surface key.

        A heuristic hint for the mapper, never a merge: one key's word set contained
        in the other's (method, scheme and host words ignored), or the same key and
        input under a different kind. Distinct inputs on one key, sub-routes, and
        keys naming different HTTP methods are distinct questions.
        """
        if not surface_ids or not self.path.exists():
            return []
        found: list[dict[str, Any]] = []
        with self._read_connection() as db:
            for surface_id in surface_ids:
                if len(found) >= limit:
                    break
                own = db.execute("SELECT * FROM surfaces WHERE id=?", (surface_id,)).fetchone()
                if own is None:
                    continue
                own_tokens = _key_tokens(own["surface_key"], own["host"])
                candidates = db.execute("""SELECT DISTINCT s.id,s.kind,s.surface_key,s.input_key,s.consumer
                                           FROM surfaces s JOIN assessments a ON a.surface_id=s.id
                                           WHERE host_of(s.host)=host_of(?) AND s.id!=? AND class_of(a.class_name) IN
                                             (SELECT class_of(class_name) FROM assessments WHERE surface_id=?)
                                           ORDER BY s.surface_key,s.id""",
                                        (own["host"], surface_id, surface_id)).fetchall()
                matches = []
                own_method = _http_method(own["surface_key"])
                for other in candidates:
                    other_method = _http_method(other["surface_key"])
                    if own_method and other_method and own_method != other_method:
                        continue  # GET and POST on one path are distinct operations, not a respelling.
                    if other["surface_key"] == own["surface_key"]:
                        near = other["input_key"] == own["input_key"] and other["kind"] != own["kind"]
                    else:
                        other_tokens = _key_tokens(other["surface_key"], own["host"])
                        small, large = sorted((own_tokens, other_tokens), key=len)
                        near = len(small) >= 2 and small <= large and not _is_subroute(
                            own["surface_key"], other["surface_key"])
                    if near:
                        matches.append({"surface_id": other["id"], "kind": other["kind"],
                                        "surface_key": other["surface_key"], "input_key": other["input_key"],
                                        "consumer": other["consumer"]})
                if matches:
                    found.append({"surface_id": surface_id, "matches": matches[:per_surface],
                                  "match_count": len(matches)})
        return found

    def _normalize_ref(self, ref: Any, run_id: str) -> str:
        """Turn provable untyped pointers into typed ones; leave other legacy refs alone."""
        text = str(ref or "").strip()
        if text.startswith(("/", "~")):
            try:
                relative = Path(text).expanduser().resolve(strict=False).relative_to(
                    self._maps_root.resolve(strict=False))
            except ValueError:
                return text
            return "map:" + relative.as_posix()
        if run_id and re.fullmatch(r"A-[A-Za-z0-9._-]+", text) and _POINTER_ID.match(run_id):
            typed = f"attempt:{run_id}:{text}"
            program, family, lane, root = self._evidence_scope
            checked = verify_references(program, family=family, lane=lane,
                                        root_override=str(root) if root is not None else None, refs=[typed])
            if checked[0]["status"] == "resolved":
                return typed
        return text

    def assess(self, surface_id: str, *, class_name: str, status: str, expected_fingerprint: str,
               evidence_refs: list[str],
               reason: str, pressure: str = "", boundary: str = "", axes: list[str] | None = None,
               reopen_when: str = "", agent: str = "", run_id: str = "",
               reviewed_version: str = "") -> dict[str, Any]:
        surface_id = _plain(surface_id, "surface_id", required=True)
        class_name = _plain(class_name, "class_name", required=True).lower()
        expected_fingerprint = _plain(expected_fingerprint, "expected_fingerprint")
        reviewed_version = _plain(reviewed_version, "reviewed_version")
        status = _review_status(status)  # Historical CLI writers remain accepted.
        if status not in STATES - {"no_assessment"}:
            raise ValueError("status must be in_progress, blocked, or bounded_review")
        reason = _prose(reason, "reason", required=True)
        run_id = _plain(run_id, "run_id")
        refs = [_evidence_ref(self._normalize_ref(ref, run_id)) for ref in evidence_refs]
        if not refs:
            raise ValueError("assessment requires at least one evidence reference")
        pressure = _prose(pressure, "pressure")
        boundary = _prose(boundary, "boundary")
        axes = [_prose(axis, "axis", required=True) for axis in (axes or [])]
        reopen_when = _prose(reopen_when, "reopen_when")
        agent = str(agent or "").strip()
        if agent and (not _AGENT.match(agent) or _JWT_PATTERN.search(agent)):
            raise ValueError("agent must be role or role:worker-id (letters, digits, . _ -), "
                             "e.g. bunny-hunter:w7; no spaces or parentheses")
        if status == "blocked" and not reopen_when:
            raise ValueError("blocked assessment requires reopen_when")
        if status == "bounded_review" and (not boundary or not axes):
            raise ValueError("bounded_review assessment requires boundary and axes")
        if status == "bounded_review" and not reopen_when:
            raise ValueError("bounded_review assessment requires reopen_when: name what would bring someone back "
                             "(a new build or browser, a gadget that supplies the missing link, another consumer, "
                             "account or role). If you can't say yet, save in_progress")
        if (status == "bounded_review" and is_browser_rule(boundary)
                and not _BROWSER_VERSION.search(" ".join((boundary, reason, reviewed_version, *axes)))):
            raise ValueError("the boundary is a browser rule, so name the browser and version it held in "
                             "(for example Chrome 159) in boundary or reviewed_version; "
                             "another client may ship an older engine")
        if not self.path.exists():
            raise ValueError(f"surface not discovered: no coverage store at {self.path}; "
                             "check --family/--lane")
        # New typed pointers must resolve *before* changing the assessment/history.
        # Legacy opaque references remain readable and writable for compatibility.
        typed = [ref for ref in refs if ref.startswith(("attempt:", "map:"))]
        if typed:
            program, family, lane, root = self._evidence_scope
            checked = verify_references(program, family=family, lane=lane,
                                        root_override=str(root) if root is not None else None, refs=typed)
            for number, result in enumerate(checked, 1):
                if result["status"] != "resolved":
                    kind = "Attempt" if typed[number - 1].startswith("attempt:") else "MapStore"
                    if result["status"] == "invalid":
                        raise ValueError(f"evidence reference {number} (Attempt) is a row missing timestamp, tool, "
                                         "target, outcome or stop_reason, which every Attempts reader skips; "
                                         "record it again with bbh scripts/append_attempt.py and use that attempt_id")
                    raise ValueError(f"evidence reference {number} ({kind}) is {result['status']}; "
                                     "use the returned attempt_id and exact stream or a retained indexed map path")
        with self._connect() as db:
            row = db.execute("SELECT fingerprint,run_id FROM surfaces WHERE id=?", (surface_id,)).fetchone()
            stored = [found[0] for found in db.execute(
                "SELECT class_name FROM assessments WHERE surface_id=? ORDER BY class_name", (surface_id,))]
            if class_name not in stored:  # access-control answers access_control; an alias is another question
                class_name = next((name for name in stored if _class_key(name) == _class_key(class_name)), None)
            if row is None or class_name is None:
                raise ValueError("surface/class question not discovered"
                                 + (f"; this surface's class questions are: {', '.join(stored)}" if stored else ""))
            current = row["fingerprint"]
            mapper_run = "@mapper-run:" + row["run_id"]
            # Unversioned inventory: brief's assessed_fingerprint for the current run is the same version.
            if expected_fingerprint != current and not (not current and expected_fingerprint == mapper_run):
                raise ValueError(
                    f"--expected-fingerprint {expected_fingerprint!r} does not match the surface's current "
                    f"mapped fingerprint {current!r} (brief field 'fingerprint', not 'assessed_fingerprint'"
                    + (f"; unversioned inventory, current mapper run {row['run_id']!r}" if not current else "")
                    + "); if the surface changed since your review, review the current version first")
            db.execute("""UPDATE assessments SET status=?,pressure=?,reason=?,boundary=?,axes_json=?,
                          evidence_json=?,reopen_when=?,assessed_fingerprint=?,agent=?,assessment_run_id=?,updated_at=?,
                          reviewed_version=?
                          WHERE surface_id=? AND class_name=?""",
                       (status, pressure, reason, boundary, json.dumps(axes), json.dumps(refs), reopen_when,
                        current or mapper_run, agent, run_id, _now(), reviewed_version, surface_id, class_name))
            event = db.execute("""INSERT INTO assessment_history(surface_id,class_name,status,pressure,reason,boundary,
                          axes_json,evidence_json,reopen_when,fingerprint,agent,run_id,recorded_at,reviewed_version)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                       (surface_id, class_name, status, pressure, reason, boundary, json.dumps(axes),
                        json.dumps(refs), reopen_when, current, agent, run_id, _now(), reviewed_version))
            event_id = event.lastrowid
        result = {"surface_id": surface_id, "class_name": class_name, "status": status,
                  "event_id": event_id, "evidence_refs": refs}
        untyped = [ref for ref in refs if not ref.startswith(("attempt:", "map:"))]
        if untyped:
            result["unverified_refs"] = untyped
            result["warning"] = (f"{len(untyped)} untyped evidence ref(s) were stored as legacy IDs that verify "
                                 "cannot resolve; use attempt:<attempt-run-id>:<A-id> or map:<maps-relative-path>")
        return result

    def history(self, surface_id: str | None = None, *, class_name: str | None = None, limit: int = 50,
                event_id: int | None = None) -> list[dict[str, Any]]:
        """Events for one surface/class, or the one event named by event_id."""
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        if event_id is not None and event_id < 1:
            raise ValueError("event_id must be positive")
        if event_id is None and not (surface_id and class_name):
            raise ValueError("--surface-id and --class-name are required unless --event-id is given")
        filters, values = [], []
        if surface_id:
            filters.append("surface_id=?")
            values.append(_plain(surface_id, "surface_id", required=True))
        if class_name:
            filters.append("class_of(class_name)=?")
            values.append(class_filter_value(_plain(class_name, "class_name", required=True)))
        if event_id is not None:
            filters.append("event_id=?")
            values.append(event_id)
        if not self.path.exists():
            return []
        with self._read_connection() as db:
            rows = db.execute("SELECT * FROM assessment_history WHERE " + " AND ".join(filters)
                              + " ORDER BY event_id DESC LIMIT ?", (*values, limit)).fetchall()
            if not rows and event_id is not None and (surface_id or class_name):
                other = db.execute("SELECT surface_id,class_name FROM assessment_history WHERE event_id=?",
                                   (event_id,)).fetchone()
                if other:
                    raise ValueError(f"event {event_id} records {other['surface_id']}/{other['class_name']}, "
                                     "not the given surface/class; omit them to read the event alone")
        return [{"reviewed_version": "", **dict(row), "status": _review_status(row["status"]),
                 "axes": json.loads(row["axes_json"]),
                 "evidence_refs": json.loads(row["evidence_json"])} for row in reversed(rows)]

    def unclassified(self, *, host: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """Mapped surfaces with no vulnerability-class question yet; brief only counts them."""
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        if offset < 0:
            raise ValueError("offset must be nonnegative")
        items, total = [], 0
        if self.path.exists():
            where = " FROM surfaces s WHERE NOT EXISTS (SELECT 1 FROM assessments a WHERE a.surface_id=s.id)"
            values = [_bare_host(_plain(host, "host"))] if host else []
            where += " AND host_of(s.host)=?" if host else ""
            with self._read_connection() as db:
                total = db.execute("SELECT COUNT(*)" + where, values).fetchone()[0]
                items = [dict(row) for row in db.execute(
                    "SELECT s.id AS surface_id,s.kind,s.host,s.surface_key,s.input_key,s.consumer,s.source_ref,s.run_id,"
                    "s.fingerprint" + where + " ORDER BY s.host,s.surface_key,s.input_key,s.id LIMIT ? OFFSET ?",
                    [*values, limit, offset])]
        return {"unclassified_surfaces": total, "items": items, "coverage_path": str(self.path),
                "ledger_exists": self.path.exists(), "offset": offset,
                "next_offset": offset + len(items) if offset + len(items) < total else None}

    def brief(self, *, class_name: str | None = None, host: str | None = None,
              surface_id: str | None = None, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        if not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        if offset < 0:
            raise ValueError("offset must be nonnegative")
        if not self.path.exists():
            result = {"counts": {}, "items": [], "total": 0, "unclassified_surfaces": 0,
                      "mapped_kinds": {}, "coverage_path": str(self.path), "ledger_exists": False,
                      "offset": offset, "next_offset": None}
            return {**result, "surface": None} if surface_id else result
        # Surface-level filters apply to every count; the class filter applies to questions only.
        surface_filters, surface_values = [], []
        if host:
            surface_filters.append("host_of(s.host)=?")
            surface_values.append(_bare_host(_plain(host, "host")))
        if surface_id:
            surface_filters.append("s.id=?")
            surface_values.append(_plain(surface_id, "surface_id"))
        filters, values = list(surface_filters), list(surface_values)
        if class_name:
            filters.append("class_of(a.class_name)=?")
            values.append(class_filter_value(_plain(class_name, "class_name")))
        where = " WHERE " + " AND ".join(filters) if filters else ""
        with self._read_connection() as db:
            reviewed = ("a.reviewed_version" if "reviewed_version" in _columns(db, "assessments")
                        else "'' AS reviewed_version")  # Read older indexes without migrating them.
            questions = """WITH questions AS (SELECT s.*,a.class_name,a.status,a.pressure,a.reason,a.boundary,
                       a.axes_json,a.evidence_json,a.reopen_when,a.assessed_fingerprint,a.agent,
                       a.assessment_run_id,a.updated_at,""" + reviewed + """,
                       """ + REVIEW_STATUS_SQL + """ AS review_status
                       FROM assessments a JOIN surfaces s ON s.id=a.surface_id""" + where + ") "
            counts = {row["review_status"]: row["n"] for row in db.execute(
                questions + "SELECT review_status, COUNT(*) AS n FROM questions GROUP BY review_status", values)}
            rows = db.execute(questions + """SELECT * FROM questions ORDER BY
                              CASE review_status WHEN 'blocked' THEN 0 WHEN 'stale' THEN 1
                              WHEN 'in_progress' THEN 2 WHEN 'no_assessment' THEN 3 ELSE 4 END,
                              host,surface_key,input_key,class_name,id LIMIT ? OFFSET ?""",
                              [*values, limit, offset]).fetchall()
            surface_where = " AND ".join(surface_filters)
            kinds = db.execute("SELECT s.kind, COUNT(*) AS n FROM surfaces s" +
                               (" WHERE " + surface_where if surface_where else "") +
                               " GROUP BY s.kind", surface_values).fetchall()
            unclassified = db.execute("""SELECT COUNT(*) FROM surfaces s WHERE NOT EXISTS
                                      (SELECT 1 FROM assessments a WHERE a.surface_id=s.id)""" +
                                      (" AND " + surface_where if surface_where else ""),
                                      surface_values).fetchone()[0]
            surface = None
            if surface_id:
                found = db.execute("""SELECT id,kind,host,surface_key,input_key,consumer,fingerprint,
                                      run_id,source_ref FROM surfaces WHERE id=?""",
                                   (_plain(surface_id, "surface_id"),)).fetchone()
                if found:
                    surface = {"surface_id": found["id"], **{key: found[key] for key in found.keys()
                                                              if key != "id"}}
            sources_by_id = {}
            has_source_table = db.execute("""SELECT 1 FROM sqlite_master WHERE type='table'
                                             AND name='surface_sources'""").fetchone() is not None
            for row in rows:
                source_rows = db.execute("""SELECT source_ref,run_id FROM surface_sources
                                           WHERE surface_id=? ORDER BY added_at DESC,source_ref
                                           LIMIT 20""", (row["id"],)).fetchall() if has_source_table else []
                source_count = db.execute("SELECT COUNT(*) FROM surface_sources WHERE surface_id=?",
                                          (row["id"],)).fetchone()[0] if has_source_table else 0
                sources_by_id[row["id"]] = (
                    [dict(source) for source in source_rows] if source_count else
                    [{"source_ref": row["source_ref"], "run_id": row["run_id"]}],
                    source_count if source_count else 1,
                )
        items = []
        for row in rows:
            item = dict(row)
            if item["review_status"] == "stale":
                item["prior_status"] = _review_status(item["status"])
            item["status"] = item.pop("review_status")
            item["surface_id"] = item.pop("id")
            item["sources"], item["source_count"] = sources_by_id[item["surface_id"]]
            item["sources_truncated"] = item["source_count"] > len(item["sources"])
            item["axes"] = json.loads(item.pop("axes_json"))
            item["evidence_refs"] = json.loads(item.pop("evidence_json"))
            items.append(item)
        total = sum(counts.values())
        result = {"counts": counts, "items": items, "total": total,
                  "unclassified_surfaces": unclassified,
                  "mapped_kinds": {row["kind"]: row["n"] for row in kinds},
                  "coverage_path": str(self.path), "ledger_exists": True, "offset": offset,
                  "next_offset": offset + len(items) if offset + len(items) < total else None}
        return {**result, "surface": surface} if surface_id else result
