#!/usr/bin/env python3
"""
Import recon URLs, pick the next ones to review, and mark which were reviewed per lane.

Usage:
    bbh agents/url_ingest.py ingest   <program> [--source <file>] [--run-id <id>]
                                                 [--scope-filter auto|off] [--no-repull-scope]
    bbh agents/url_ingest.py status   <program> [--lane <lane>] [--url <url>]
    bbh agents/url_ingest.py mark     <program> --url <url> --lane <lane> --status <status> \
                                                 [--skill <skill>] [--test-family <family>] \
                                                 [--notes <notes>] [--evidence <path>]
    bbh agents/url_ingest.py history  <program> --url <url>
    bbh agents/url_ingest.py next     <program> --lane <lane> [--skill <skill>] \
                                                 [--test-family <family>] [--limit <n>]
    bbh agents/url_ingest.py params   <program> [--lane <lane>] [--param <name>] [--host <host>]
    bbh agents/url_ingest.py search   <program> [--route-hash <hash>] [--param-hash <hash>] \
                                                 [--host <host>] [--limit <n>]
    bbh agents/url_ingest.py brief    <program> [--limit <n>]
    bbh agents/url_ingest.py stats    <program>
    bbh agents/url_ingest.py init     <program>
"""

import sqlite3
import hashlib
import argparse
import json
import sys
import os
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qsl, urlencode
from pathlib import Path
from contextlib import contextmanager

try:
    from scope_puller import UNPARSED_EXCLUSIONS_EXIT
    from scope_validator import ScopeValidator
except ModuleNotFoundError:
    from agents.scope_puller import UNPARSED_EXCLUSIONS_EXIT
    from agents.scope_validator import ScopeValidator

SHARED_BASE = Path(os.environ.get("HARNESS_SHARED_BASE") or Path.home() / "Shared" / "web_bounty").expanduser()

VALID_STATUSES = {"discovered", "surface_reviewed", "deep_reviewed", "validated_signal", "dismissed"}
VALID_LANES = {
    "recon",
    "xss",
    "sqli",
    "ssrf",
    "idor",
    "lfi",
    "access-control",
    "ssti",
    "open-redirect",
    "xxe",
    "race",
    "csrf",
}
DEFAULT_TEST_SKILL = "manual"
DEFAULT_TEST_FAMILY = "general-review"
PULLSCOPE_PLATFORMS = ("hackerone", "bugcrowd", "intigriti")
# After a failed scope pull, later ingests for the same program skip pulling
# for this long (open-scope programs never gain a saved scope). The window is
# read from earlier ``imports`` rows; a scope saved meanwhile is used at once.
SCOPE_PULL_RETRY_AFTER = timedelta(hours=24)
PARAM_PRESETS = {
    "xss": (
        "q",
        "query",
        "search",
        "keyword",
        "title",
        "name",
        "text",
        "message",
        "description",
        "html",
        "content",
        "utm_content",
    ),
    "ssrf": (
        "url",
        "uri",
        "redirect",
        "return",
        "next",
        "callback",
        "continue",
        "target",
        "image",
        "src",
        "link",
        "webhook",
        "domain",
        "host",
        "referrer",
        "loginredirect",
        "signupredirect",
    ),
    "lfi": (
        "file",
        "path",
        "template",
        "theme",
        "page",
        "view",
        "include",
        "include_page_ids",
        "load",
        "download",
        "asset",
        "folder",
        "dir",
    ),
    "opaque-state": (
        "ui",
        "adj",
        "layout",
        "layoutqueryid",
        "searchqueryid",
        "queryid",
        "design",
        "category",
        "filter",
        "type",
    ),
}
LANE_HINT_TERMS = {
    "xss": set(PARAM_PRESETS["xss"]) | {"callback", "jsonp", "redirect", "returnto", "html", "markdown"},
    "ssrf": set(PARAM_PRESETS["ssrf"]) | {"import", "preview", "feed", "avatar_url", "image_url"},
    "open-redirect": {"redirect", "redirect_uri", "return", "returnto", "next", "continue", "callback", "url", "uri"},
    "sqli": {"q", "query", "search", "filter", "sort", "order", "where", "id", "category", "status", "table", "column", "field"},
    "idor": {"id", "uid", "user", "userid", "user_id", "account", "accountid", "tenant", "org", "workspace", "project", "design", "folder", "owner"},
    "access-control": {"role", "scope", "permission", "tenant", "owner", "team", "organization", "org", "entitlement", "plan", "admin"},
    "lfi": set(PARAM_PRESETS["lfi"]) | {"filename", "filepath", "attachment", "locale", "lang"},
}


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------

def _parse_urlish(url: str):
    """Parse URL-ish input, accepting bare domains as HTTPS URLs."""
    value = url.strip()
    parsed = urlparse(value)
    if parsed.scheme and parsed.netloc:
        return parsed
    if not parsed.scheme and not parsed.netloc:
        return urlparse(f"https://{value}")
    return parsed


def normalize_url(url: str) -> str:
    """Return a normalized, lowercase, query-sorted canonical URL."""
    url = url.strip()
    try:
        parsed = _parse_urlish(url)
    except Exception:
        return url.lower()
    scheme = parsed.scheme.lower() if parsed.scheme else "https"
    netloc = (parsed.netloc or "").lower()
    path = parsed.path if parsed.path else ""
    params = sorted(parse_qsl(parsed.query, keep_blank_values=True), key=lambda kv: kv[0])
    query = urlencode(params) if params else ""
    # Normalize path: if only "/" with no params, use "" to avoid "/?" artifact
    if path == "/" and not query:
        path = ""
    normalized = f"{scheme}://{netloc}{path}"
    if query:
        normalized += f"?{query}"
    return normalized


def url_hashes(url: str):
    """Return (url_hash, route_hash, param_hash) for a URL."""
    canonical = normalize_url(url)
    parsed = urlparse(canonical)
    path = parsed.path or "/"
    param_keys = sorted(parse_qsl(parsed.query, keep_blank_values=True), key=lambda kv: kv[0])
    param_keys_str = json.dumps([k for k, _ in param_keys])
    url_hash = hashlib.sha256(canonical.encode()).hexdigest()
    route_hash = hashlib.sha256(path.encode()).hexdigest()
    param_hash = hashlib.sha256(param_keys_str.encode()).hexdigest()
    return url_hash, route_hash, param_hash


def parse_host_from_url(url: str) -> str:
    """Extract host from URL."""
    try:
        return _parse_urlish(url).netloc.lower()
    except Exception:
        return ""


def parse_path_from_url(url: str) -> str:
    """Extract path from URL."""
    try:
        return _parse_urlish(url).path or "/"
    except Exception:
        return "/"


def normalize_param_key(param_key: str | None) -> str:
    """Normalize a parameter key for stable URL-level test tracking."""
    return (param_key or "").strip()


def infer_value_shape(param_key: str, value: str | None = None) -> str:
    """Classify a parameter's likely value shape from name and observed value."""
    key = param_key.lower()
    value = value or ""
    if value.startswith(("http://", "https://")):
        return "url"
    if key in {"url", "uri", "callback", "webhook", "redirect", "redirect_uri", "next", "return", "returnto"}:
        return "url"
    if key.endswith(("_url", "url", "_uri", "uri")):
        return "url"
    if key in {"file", "path", "template", "theme", "download", "attachment", "folder", "dir"}:
        return "path"
    if key in {"debug", "preview", "beta", "admin", "isadmin", "enabled", "disabled"}:
        return "boolean"
    if key == "id" or key.endswith(("id", "_id", "-id")):
        return "object-id"
    if value.lower() in {"true", "false", "0", "1", "yes", "no", "on", "off"}:
        return "boolean"
    if value.isdigit():
        return "number"
    return "unknown"


def infer_lane_hints(param_key: str, value_shape: str | None = None) -> list[str]:
    """Return likely vuln lanes for a parameter name. Hints are prioritization only."""
    key = param_key.lower().replace("-", "_")
    compact = key.replace("_", "")
    hints: set[str] = set()
    for lane, terms in LANE_HINT_TERMS.items():
        if key in terms or compact in terms:
            hints.add(lane)
    if value_shape == "url":
        hints.update({"ssrf", "open-redirect"})
    if value_shape == "path":
        hints.add("lfi")
    return sorted(hints)


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def get_db_path(program: str, *, shared_base: str | Path | None = None) -> Path:
    """Return the path to the SQLite DB for a given program."""
    base = Path(shared_base).expanduser() if shared_base else SHARED_BASE
    db_dir = base / program / "web" / "recon" / "url_index"
    db_dir.mkdir(parents=True, exist_ok=True)
    return db_dir / "url_index.sqlite"


def schema() -> str:
    """Return the SQL to create the URL index schema."""
    return """
    CREATE TABLE IF NOT EXISTS urls (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        canonical_url TEXT NOT NULL,
        url_hash      TEXT NOT NULL UNIQUE,
        route_hash    TEXT NOT NULL,
        param_hash    TEXT NOT NULL,
        host          TEXT,
        path          TEXT,
        param_keys    TEXT,
        source        TEXT,
        first_seen    TIMESTAMP NOT NULL,
        last_seen     TIMESTAMP NOT NULL
    );

    CREATE TABLE IF NOT EXISTS observations (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        url_id        INTEGER NOT NULL,
        lane          TEXT NOT NULL,
        param_key     TEXT NOT NULL DEFAULT '',
        param_location TEXT,
        status        TEXT NOT NULL,
        agent_id      TEXT,
        run_id        TEXT,
        evidence_path TEXT,
        notes         TEXT,
        created_at    TIMESTAMP NOT NULL,
        FOREIGN KEY (url_id) REFERENCES urls(id)
    );

    CREATE TABLE IF NOT EXISTS test_runs (
        id               INTEGER PRIMARY KEY AUTOINCREMENT,
        url_id           INTEGER NOT NULL,
        lane             TEXT NOT NULL,
        param_key        TEXT NOT NULL DEFAULT '',
        param_location   TEXT,
        skill            TEXT NOT NULL,
        test_family      TEXT NOT NULL,
        technique        TEXT,
        status           TEXT NOT NULL,
        depth            TEXT,
        agent_id         TEXT,
        run_id           TEXT,
        evidence_path    TEXT,
        request_variant  TEXT,
        response_summary TEXT,
        notes            TEXT,
        started_at       TIMESTAMP NOT NULL,
        completed_at     TIMESTAMP NOT NULL,
        FOREIGN KEY (url_id) REFERENCES urls(id)
    );

    CREATE TABLE IF NOT EXISTS parameter_observations (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        url_id        INTEGER NOT NULL,
        param_key     TEXT NOT NULL,
        location      TEXT NOT NULL,
        source        TEXT,
        source_ref    TEXT,
        value_shape   TEXT,
        lane_hints    TEXT,
        confidence    TEXT NOT NULL DEFAULT 'observed',
        first_seen    TIMESTAMP NOT NULL,
        last_seen     TIMESTAMP NOT NULL,
        FOREIGN KEY (url_id) REFERENCES urls(id)
    );

    CREATE TABLE IF NOT EXISTS imports (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        source_file   TEXT NOT NULL,
        program       TEXT,
        run_id        TEXT,
        urls_imported INTEGER,
        urls_read     INTEGER,
        urls_accepted INTEGER,
        urls_rejected INTEGER,
        scope_mode    TEXT,
        scope_source  TEXT,
        scope_note    TEXT,
        scoped_temp_path TEXT,
        rejected_temp_path TEXT,
        imported_at   TIMESTAMP NOT NULL
    );

    CREATE UNIQUE INDEX IF NOT EXISTS idx_urls_hash       ON urls(url_hash);
    CREATE INDEX IF NOT EXISTS idx_urls_route_hash        ON urls(route_hash);
    CREATE INDEX IF NOT EXISTS idx_urls_param_hash        ON urls(param_hash);
    CREATE INDEX IF NOT EXISTS idx_urls_host              ON urls(host);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_obs_url_lane_param ON observations(url_id, lane, param_key);
    CREATE INDEX IF NOT EXISTS idx_obs_status             ON observations(status);
    CREATE INDEX IF NOT EXISTS idx_obs_run_id             ON observations(run_id);
    CREATE INDEX IF NOT EXISTS idx_test_runs_url          ON test_runs(url_id);
    CREATE INDEX IF NOT EXISTS idx_test_runs_lane         ON test_runs(lane);
    CREATE INDEX IF NOT EXISTS idx_test_runs_param        ON test_runs(param_key);
    CREATE INDEX IF NOT EXISTS idx_test_runs_skill        ON test_runs(skill);
    CREATE INDEX IF NOT EXISTS idx_test_runs_family       ON test_runs(test_family);
    CREATE INDEX IF NOT EXISTS idx_test_runs_run_id       ON test_runs(run_id);
    CREATE INDEX IF NOT EXISTS idx_test_runs_completed_at ON test_runs(completed_at);
    CREATE INDEX IF NOT EXISTS idx_param_obs_key          ON parameter_observations(param_key);
    CREATE INDEX IF NOT EXISTS idx_param_obs_location     ON parameter_observations(location);
    CREATE INDEX IF NOT EXISTS idx_param_obs_url          ON parameter_observations(url_id);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_param_obs_unique
        ON parameter_observations(url_id, param_key, location, source, source_ref);
    """


@contextmanager
def get_conn(program: str, *, shared_base: str | Path | None = None):
    """Context manager for a DB connection."""
    db_path = get_db_path(program, shared_base=shared_base)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
    finally:
        conn.close()


def init_db(program: str, *, shared_base: str | Path | None = None, quiet: bool = False):
    """Create schema for a program if it doesn't exist."""
    db_path = get_db_path(program, shared_base=shared_base)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema())
    except sqlite3.OperationalError as exc:
        # Existing indexes are created by ``schema()`` too. On a legacy DB an
        # index that references a newer column fails before the migration gets a
        # chance to add that column. Migrate first, then replay the idempotent
        # schema so this caller can repair and use old trackers in one command.
        if "no such column" not in str(exc).lower():
            raise
        _migrate_schema(conn)
        conn.executescript(schema())
    _migrate_schema(conn)
    conn.close()
    if not quiet:
        print(f"✓ Initialized DB at {db_path}")


def _table_columns(conn, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _add_columns(conn, table: str, columns: dict[str, str]) -> None:
    existing = _table_columns(conn, table)
    for name, sql_type in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {sql_type}")


def _migrate_schema(conn) -> None:
    """Add metadata columns and indexes for existing URL index databases."""
    existing = {row[1] for row in conn.execute("PRAGMA table_info(imports)").fetchall()}
    columns = {
        "urls_read": "INTEGER",
        "urls_accepted": "INTEGER",
        "urls_rejected": "INTEGER",
        "scope_mode": "TEXT",
        "scope_source": "TEXT",
        "scope_note": "TEXT",
        "scoped_temp_path": "TEXT",
        "rejected_temp_path": "TEXT",
    }
    for name, sql_type in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE imports ADD COLUMN {name} {sql_type}")

    _add_columns(
        conn,
        "observations",
        {
            "param_key": "TEXT NOT NULL DEFAULT ''",
            "param_location": "TEXT",
        },
    )
    _add_columns(
        conn,
        "test_runs",
        {
            "param_key": "TEXT NOT NULL DEFAULT ''",
            "param_location": "TEXT",
        },
    )
    conn.execute("DROP INDEX IF EXISTS idx_obs_url_lane")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_obs_url_lane_param "
        "ON observations(url_id, lane, param_key)"
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_test_runs_param ON test_runs(param_key)")
    conn.commit()


def _read_url_lines(source_file: str | None) -> tuple[list[str], str]:
    """Read candidate URLs from a file or stdin and return non-empty, non-comment lines."""
    source_label = source_file or "stdin"
    lines: list[str] = []
    if source_file:
        if not os.path.isfile(source_file):
            raise FileNotFoundError(source_file)
        with open(source_file, encoding="utf-8", errors="ignore") as fh:
            raw_lines = fh
            for raw_url in raw_lines:
                raw_url = raw_url.strip()
                if raw_url and not raw_url.startswith("#"):
                    lines.append(raw_url)
    else:
        for raw_url in sys.stdin:
            raw_url = raw_url.strip()
            if raw_url and not raw_url.startswith("#"):
                lines.append(raw_url)
    return lines, source_label


def _scope_temp_path(program: str, run_id: str | None, suffix: str) -> Path:
    safe_program = re.sub(r"[^A-Za-z0-9._-]+", "_", program).strip("._-") or "program"
    safe_run = re.sub(r"[^A-Za-z0-9._-]+", "_", run_id or "manual").strip("._-") or "manual"
    # One file per import: a second import must not overwrite the first one's rejects.
    handle, path = tempfile.mkstemp(prefix=f"url-ingest-{safe_program}-{safe_run}-", suffix=f"-{suffix}.txt")
    os.close(handle)
    return Path(path)


def _write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")


def _try_repull_scope(program: str) -> tuple[bool, str]:
    """Try public scope pulls across known platforms. Returns (success, note)."""
    script = Path(__file__).resolve().parent / "scope_puller.py"
    errors: list[str] = []
    for platform in PULLSCOPE_PLATFORMS:
        try:
            result = subprocess.run(
                # Release checks add up to 15 s per app; this fallback only needs the scope files.
                [sys.executable, str(script), program, "--no-release-check", "--platform", platform],
                capture_output=True,
                text=True,
                timeout=90,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            # A hung or unlaunchable pull is a failed pull: fall back to the
            # next platform and, ultimately, to an unfiltered import.
            errors.append(f"{platform}: {type(exc).__name__}")
            continue
        validator = ScopeValidator(program, strict=False)
        if result.returncode in (0, UNPARSED_EXCLUSIONS_EXIT) and not validator.is_empty():
            note = f"pulled scope via {platform}"
            if result.returncode:
                note += "; some exclusions have no enforceable line, see out-of-scope.json"
            return True, note
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        errors.append(f"{platform}: {detail[-1] if detail else 'no scope entries'}")
    return False, "; ".join(errors)


def _recent_failed_scope_pull(program: str) -> datetime | None:
    """Return when the last failed scope pull ran, if within SCOPE_PULL_RETRY_AFTER.

    Only rows that actually attempted a pull (``no_scope_after_pull``) count,
    so skipped imports never extend the window.
    """
    with get_conn(program) as conn:
        row = conn.execute(
            "SELECT imported_at FROM imports WHERE scope_source = 'no_scope_after_pull' "
            "ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if not row or not row[0]:
        return None
    try:
        when = datetime.fromisoformat(str(row[0]))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc)
    return when if timedelta(0) <= now - when < SCOPE_PULL_RETRY_AFTER else None


def _prepare_scope_staging(
    program: str,
    urls: list[str],
    *,
    run_id: str | None,
    scope_filter: str,
    repull_scope: bool,
) -> dict:
    """Filter URLs through saved/pulled scope and write temp accepted/rejected files."""
    validator = ScopeValidator(program, strict=False)
    scope_source = "saved_scope"
    scope_note = validator.scope_summary()

    if validator.is_empty() and repull_scope:
        last_failure = _recent_failed_scope_pull(program)
        if last_failure is not None:
            # Same unfiltered outcome as a failed pull, without re-running it.
            scope_source = "no_scope_pull_skipped"
            scope_note = (
                f"skipped scope pull: last pull failed at {last_failure.isoformat(timespec='seconds')}; "
                f"retry after {(last_failure + SCOPE_PULL_RETRY_AFTER).isoformat(timespec='seconds')}"
            )
        else:
            pulled, note = _try_repull_scope(program)
            validator = ScopeValidator(program, strict=False)
            scope_source = "pulled_scope" if pulled and not validator.is_empty() else "no_scope_after_pull"
            scope_note = note

    if scope_filter == "off":
        accepted = urls
        rejected: list[str] = []
        mode = "scope_filter_off"
    elif validator.is_empty():
        accepted = urls
        rejected = []
        mode = "no_saved_scope"
        if repull_scope:
            # A pull skipped inside the retry window is labelled as such; the
            # backoff itself keys on scope_source of real failed pulls only.
            mode = scope_source if scope_source == "no_scope_pull_skipped" else "no_scope_after_pull"
    else:
        accepted, rejected = validator.partition(urls)
        mode = "saved_scope" if scope_source == "saved_scope" else "pulled_scope"

    scoped_path = _scope_temp_path(program, run_id, "scoped")
    rejected_path = _scope_temp_path(program, run_id, "rejected")
    _write_lines(scoped_path, accepted)
    _write_lines(rejected_path, rejected)
    return {
        "accepted": accepted,
        "rejected": rejected,
        "scope_mode": mode,
        "scope_source": scope_source,
        "scope_note": scope_note,
        "scoped_temp_path": str(scoped_path),
        "rejected_temp_path": str(rejected_path),
    }


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

def ingest(
    program: str,
    source_file: str = None,
    run_id: str = None,
    *,
    scope_filter: str = "auto",
    repull_scope: bool | None = None,
):
    """
    Ingest URLs from a source file (or stdin) into the DB.
    Deduplicates by url_hash. Scope filtering is on by default ("auto"):
    saved scope filters; with none, try a public scope pull; if that fails,
    ingest unfiltered and record ``no_scope_after_pull`` on the import row.
    A failed pull is not retried for SCOPE_PULL_RETRY_AFTER. By default,
    repull unless filtering is off; explicit True requests a pull even when
    filtering is off. Returns False when the source file could not be read.
    """
    if repull_scope is None:
        repull_scope = scope_filter != "off"
    init_db(program)

    try:
        raw_urls, source_label = _read_url_lines(source_file)
    except FileNotFoundError:
        print(f"ERROR: file not found: {source_file}", file=sys.stderr)
        return False

    staging = _prepare_scope_staging(
        program,
        raw_urls,
        run_id=run_id,
        scope_filter=scope_filter,
        repull_scope=repull_scope,
    )
    urls = staging["accepted"]
    urls_read = len(raw_urls)
    urls_rejected = len(staging["rejected"])
    urls_inserted = 0
    now = datetime.now(timezone.utc).isoformat()

    with get_conn(program) as conn:
        source_for_rows = os.path.basename(source_file) if source_file else "stdin"
        for raw_url in urls:
            canonical = normalize_url(raw_url)
            uh, rh, ph = url_hashes(raw_url)
            host = parse_host_from_url(raw_url)
            path = parse_path_from_url(raw_url)
            parsed = urlparse(canonical)
            param_keys = json.dumps(sorted(k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)))
            inserted = _upsert_url(
                conn, canonical, uh, rh, ph, host, path, param_keys, source_for_rows, now
            )
            url_id = _url_id_by_hash(conn, uh)
            if url_id:
                _record_query_parameter_observations(
                    conn,
                    url_id=url_id,
                    canonical_url=canonical,
                    source=source_for_rows,
                    now=now,
                )
            urls_inserted += int(inserted)

        conn.execute(
            "INSERT INTO imports (source_file, program, run_id, urls_imported, urls_read, "
            "urls_accepted, urls_rejected, scope_mode, scope_source, scope_note, "
            "scoped_temp_path, rejected_temp_path, imported_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                source_label,
                program,
                run_id,
                urls_inserted,
                urls_read,
                len(urls),
                urls_rejected,
                staging["scope_mode"],
                staging["scope_source"],
                staging["scope_note"],
                staging["scoped_temp_path"],
                staging["rejected_temp_path"],
                now,
            ),
        )
        conn.commit()

    print(f"✓ Ingested {urls_inserted} URLs (read {urls_read}, accepted {len(urls)}, rejected {urls_rejected}) from {source_file or 'stdin'}")
    print(f"  scope_mode={staging['scope_mode']} scoped={staging['scoped_temp_path']} rejected={staging['rejected_temp_path']}")


def _upsert_url(conn, canonical, url_hash, route_hash, param_hash, host, path,
                param_keys, source, now):
    """Insert or update a URL record. Return True when a new URL is inserted."""
    existing = conn.execute(
        "SELECT id FROM urls WHERE url_hash = ?", (url_hash,)
    ).fetchone()
    if existing:
        conn.execute(
            "UPDATE urls SET last_seen = ?, source = ? WHERE id = ?",
            (now, source, existing["id"])
        )
        return False
    else:
        conn.execute(
            "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, host, path, "
            "param_keys, source, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (canonical, url_hash, route_hash, param_hash, host, path, param_keys, source, now, now)
        )
        return True


def _url_id_by_hash(conn, url_hash: str) -> int | None:
    row = conn.execute("SELECT id FROM urls WHERE url_hash = ?", (url_hash,)).fetchone()
    return int(row["id"]) if row else None


def _record_parameter_observation(
    conn,
    *,
    url_id: int,
    param_key: str,
    location: str,
    source: str,
    source_ref: str,
    value_shape: str,
    lane_hints: list[str],
    confidence: str,
    now: str,
) -> None:
    normalized_key = normalize_param_key(param_key)
    if not normalized_key:
        return
    lane_hints_json = json.dumps(sorted(set(lane_hints)))
    existing = conn.execute(
        "SELECT id FROM parameter_observations "
        "WHERE url_id = ? AND param_key = ? AND location = ? AND source = ? AND source_ref = ?",
        (url_id, normalized_key, location, source, source_ref),
    ).fetchone()
    if existing:
        conn.execute(
            "UPDATE parameter_observations SET value_shape = ?, lane_hints = ?, "
            "confidence = ?, last_seen = ? WHERE id = ?",
            (value_shape, lane_hints_json, confidence, now, existing["id"]),
        )
        return
    conn.execute(
        "INSERT INTO parameter_observations "
        "(url_id, param_key, location, source, source_ref, value_shape, lane_hints, "
        "confidence, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            url_id,
            normalized_key,
            location,
            source,
            source_ref,
            value_shape,
            lane_hints_json,
            confidence,
            now,
            now,
        ),
    )


def _record_query_parameter_observations(
    conn,
    *,
    url_id: int,
    canonical_url: str,
    source: str,
    now: str,
) -> None:
    parsed = urlparse(canonical_url)
    for key, value in parse_qsl(parsed.query, keep_blank_values=True):
        value_shape = infer_value_shape(key, value)
        _record_parameter_observation(
            conn,
            url_id=url_id,
            param_key=key,
            location="query",
            source=source,
            source_ref=canonical_url,
            value_shape=value_shape,
            lane_hints=infer_lane_hints(key, value_shape),
            confidence="observed",
            now=now,
        )


def _ensure_url(conn, url: str, source: str, now: str) -> int:
    """Return a URL id, inserting a URL record when needed."""
    canonical = normalize_url(url)
    uh, _, _ = url_hashes(url)
    row = conn.execute("SELECT id FROM urls WHERE url_hash = ?", (uh,)).fetchone()
    if not row:
        # Older tests and hand-seeded fixtures sometimes inserted canonical_url
        # without the current hash. Prefer updating that row over duplicating it.
        row = conn.execute("SELECT id FROM urls WHERE canonical_url = ?", (canonical,)).fetchone()
        if row:
            conn.execute("UPDATE urls SET url_hash = ?, last_seen = ? WHERE id = ?", (uh, now, row["id"]))
    if row:
        url_id = row["id"]
        _record_query_parameter_observations(
            conn,
            url_id=url_id,
            canonical_url=canonical,
            source=source,
            now=now,
        )
        return url_id

    uh2, rh, ph = url_hashes(url)
    host = parse_host_from_url(url)
    path = parse_path_from_url(url)
    parsed = urlparse(canonical)
    param_keys = json.dumps(sorted(k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)))
    conn.execute(
        "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, host, path, "
        "param_keys, source, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (canonical, uh2, rh, ph, host, path, param_keys, source, now, now),
    )
    url_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    _record_query_parameter_observations(
        conn,
        url_id=url_id,
        canonical_url=canonical,
        source=source,
        now=now,
    )
    return url_id


# ---------------------------------------------------------------------------
# Status query
# ---------------------------------------------------------------------------

def query_status(program: str, lane: str = None, url: str = None,
                 route_hash: str = None, param_hash: str = None, host: str = None,
                 limit: int = 50, param_key: str = None):
    """
    Query URLs by optional filters and return their current status.
    If url is provided, return status for that exact URL.
    """
    with get_conn(program) as conn:
        # The lane and parameter pick which observations to show. A URL reviewed
        # only in another lane is still a result, with nothing for this lane.
        join = ""
        params = []
        if lane:
            join += " AND o.lane = ?"
            params.append(lane)
        if param_key:
            join += " AND o.param_key = ?"
            params.append(normalize_param_key(param_key))
        base_select = f"""
            SELECT u.id, u.canonical_url, u.host, u.path, u.source, u.first_seen,
                   o.lane, o.param_key, o.param_location, o.status, o.notes,
                   o.evidence_path, o.agent_id, o.run_id
            FROM urls u
            LEFT JOIN observations o ON u.id = o.url_id{join}
        """
        conditions = []

        if url:
            uh, _, _ = url_hashes(url)
            conditions.append("u.url_hash = ?")
            params.append(uh)
        elif route_hash:
            conditions.append("u.route_hash = ?")
            params.append(route_hash)
        elif param_hash:
            conditions.append("u.param_hash = ?")
            params.append(param_hash)
        elif host:
            conditions.append("u.host LIKE ?")
            params.append(f"%{host}%")
        else:
            # No filter = return recent
            pass

        where_clause = " AND ".join(conditions) if conditions else "1=1"
        query = f"{base_select} WHERE {where_clause} ORDER BY u.last_seen DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(query, params).fetchall()

        if not rows:
            print("No results found.")
            return

        # Group by URL
        url_map = {}
        for row in rows:
            uid = row["id"]
            if uid not in url_map:
                url_map[uid] = {
                    "canonical_url": row["canonical_url"],
                    "host": row["host"],
                    "path": row["path"],
                    "source": row["source"],
                    "first_seen": row["first_seen"],
                    "observations": []
                }
            if row["lane"]:
                url_map[uid]["observations"].append({
                    "lane": row["lane"],
                    "param_key": row["param_key"],
                    "param_location": row["param_location"],
                    "status": row["status"],
                    "notes": row["notes"],
                    "evidence_path": row["evidence_path"],
                    "agent_id": row["agent_id"],
                    "run_id": row["run_id"]
                })

        for uid, info in url_map.items():
            print(f"\nURL: {info['canonical_url']}")
            print(f"  Host: {info['host']}  Path: {info['path']}")
            print(f"  Source: {info['source']}  First seen: {info['first_seen']}")
            if info["observations"]:
                for obs in info["observations"]:
                    param_label = f" param={obs['param_key']}" if obs["param_key"] else ""
                    location_label = f" location={obs['param_location']}" if obs["param_location"] else ""
                    print(f"  [{obs['lane']}]{param_label}{location_label} {obs['status']}  notes={obs['notes']}  "
                          f"evidence={obs['evidence_path']}")
            else:
                print(f"  Status: discovered (no {lane + ' ' if lane else ''}observations yet)")


def query_history(program: str, url: str, limit: int = 50, param_key: str = None):
    """Print append-only test history for a URL."""
    with get_conn(program) as conn:
        uh, _, _ = url_hashes(url)
        row = conn.execute(
            "SELECT id, canonical_url, host, path FROM urls WHERE url_hash = ?", (uh,)
        ).fetchone()
        if not row:
            print("No URL found.")
            return

        print(f"\nURL: {row['canonical_url']}")
        print(f"  Host: {row['host']}  Path: {row['path']}")
        tests = conn.execute(
            """
            SELECT lane, skill, test_family, technique, status, depth, agent_id,
                   param_key, param_location, run_id, evidence_path, request_variant, response_summary, notes,
                   started_at, completed_at
            FROM test_runs
            WHERE url_id = ?
            {param_filter}
            ORDER BY completed_at DESC, id DESC
            LIMIT ?
            """.format(param_filter="AND param_key = ?" if param_key else ""),
            (row["id"], normalize_param_key(param_key), limit) if param_key else (row["id"], limit),
        ).fetchall()
        if not tests:
            print("  No test runs logged yet.")
            return
        for test in tests:
            print(
                f"  [{test['lane']}] {test['skill']}:{test['test_family']} "
                f"{test['status']} depth={test['depth']} run={test['run_id']}"
            )
            if test["param_key"]:
                location = f" location={test['param_location']}" if test["param_location"] else ""
                print(f"    param={test['param_key']}{location}")
            if test["technique"]:
                print(f"    technique={test['technique']}")
            if test["request_variant"]:
                print(f"    request={test['request_variant']}")
            if test["response_summary"]:
                print(f"    response={test['response_summary']}")
            if test["notes"]:
                print(f"    notes={test['notes']}")
            if test["evidence_path"]:
                print(f"    evidence={test['evidence_path']}")


def _param_filter_terms(param_preset: str | None, param_key_like: str | None) -> list[str]:
    """Return lowercase parameter-key terms for queue filtering."""
    terms: list[str] = []
    if param_preset:
        preset = PARAM_PRESETS.get(param_preset)
        if not preset:
            valid = ", ".join(sorted(PARAM_PRESETS))
            print(f"ERROR: unknown --param-preset {param_preset!r}. Valid: {valid}", file=sys.stderr)
            return []
        terms.extend(preset)
    if param_key_like:
        terms.extend(part.strip() for part in param_key_like.split(",") if part.strip())
    return [term.lower() for term in terms if term]


def query_next(program: str, lane: str, skill: str = None, test_family: str = None,
               host: str = None, limit: int = 50, param_preset: str = None,
               param_key_like: str = None, has_query: bool = False,
               param_key: str = None):
    """Print URLs that have not yet been tested for the requested lane/skill/family."""
    if not lane:
        print("ERROR: --lane is required for next", file=sys.stderr)
        return

    with get_conn(program) as conn:
        exact_param = normalize_param_key(param_key)
        if skill or test_family or exact_param:
            # The caller names one technique or parameter, so the test_runs filter
            # below decides. A dismissal of the URL or of this parameter still holds.
            hidden = "status = 'dismissed' AND param_key IN ('', ?)"
            params = [lane, exact_param]
        else:
            hidden = "status IN ('deep_reviewed', 'dismissed')"
            params = [lane]
        filters = [f"u.id NOT IN (SELECT url_id FROM observations WHERE lane = ? AND {hidden})"]
        tested_filters = ["tr.url_id = u.id", "tr.lane = ?"]
        tested_params = [lane]
        if skill:
            tested_filters.append("tr.skill = ?")
            tested_params.append(skill)
        if test_family:
            tested_filters.append("tr.test_family = ?")
            tested_params.append(test_family)
        if exact_param:
            tested_filters.append("tr.param_key = ?")
            tested_params.append(exact_param)
        filters.append(f"NOT EXISTS (SELECT 1 FROM test_runs tr WHERE {' AND '.join(tested_filters)})")
        params.extend(tested_params)
        if host:
            filters.append("u.host LIKE ?")
            params.append(f"%{host}%")
        param_terms = _param_filter_terms(param_preset, param_key_like)
        if exact_param:
            param_terms.append(exact_param.lower())
        if param_preset and not param_terms:
            return
        if has_query:
            filters.append("u.canonical_url LIKE '%?%'")
        if param_terms:
            term_filters = []
            for term in param_terms:
                term_filters.append("LOWER(u.param_keys) LIKE ?")
                params.append(f"%{term}%")
                term_filters.append(
                    "EXISTS (SELECT 1 FROM parameter_observations po "
                    "WHERE po.url_id = u.id AND LOWER(po.param_key) LIKE ?)"
                )
                params.append(f"%{term}%")
            filters.append(f"({' OR '.join(term_filters)})")
        total = conn.execute(f"SELECT COUNT(*) FROM urls u WHERE {' AND '.join(filters)}", params).fetchone()[0]
        params.append(limit)
        rows = conn.execute(
            f"""
            SELECT u.canonical_url, u.host, u.path, u.source, u.first_seen
            FROM urls u
            WHERE {' AND '.join(filters)}
            ORDER BY u.last_seen DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

    if not rows:
        print("No candidate URLs found.")
        return
    for row in rows:
        print(row["canonical_url"])
    if total > len(rows):
        print(f"showing {len(rows)} of {total} candidate URLs; raise --limit to see more", file=sys.stderr)


# ---------------------------------------------------------------------------
# Mark
# ---------------------------------------------------------------------------

def mark(program: str, url: str, lane: str, status: str,
         notes: str = None, evidence_path: str = None, agent_id: str = None,
         run_id: str = None, skill: str = None, test_family: str = None,
         technique: str = None, request_variant: str = None,
         response_summary: str = None, depth: str = None,
         param_key: str = None, param_location: str = None,
         shared_base: str | Path | None = None, quiet: bool = False):
    """Record an append-only test run and update the latest per-lane URL summary.

    Returns False when the status is invalid and nothing was recorded.
    """
    if status not in VALID_STATUSES:
        print(f"ERROR: nothing recorded: invalid status '{status}'. Valid: {sorted(VALID_STATUSES)}", file=sys.stderr)
        return False
    if lane not in VALID_LANES:
        print(f"NOTE: lane '{lane}' not in standard set {VALID_LANES}", file=sys.stderr)

    init_db(program, shared_base=shared_base, quiet=quiet)
    now = datetime.now(timezone.utc).isoformat()
    normalized_skill = str(skill or DEFAULT_TEST_SKILL).strip() or DEFAULT_TEST_SKILL
    normalized_family = str(test_family or DEFAULT_TEST_FAMILY).strip() or DEFAULT_TEST_FAMILY
    normalized_depth = str(depth or status).strip() or status
    normalized_param = normalize_param_key(param_key)
    normalized_param_location = (param_location or "query" if normalized_param else None)

    with get_conn(program, shared_base=shared_base) as conn:
        before = conn.execute(
            "SELECT id FROM urls WHERE url_hash = ?", (url_hashes(url)[0],)
        ).fetchone()
        if not before and not quiet:
            print(f"WARNING: URL not found in DB — ingested as new", file=sys.stderr)
        url_id = _ensure_url(conn, url, "mark-unknown", now)

        conn.execute(
            "INSERT INTO test_runs (url_id, lane, param_key, param_location, skill, test_family, technique, status, "
            "depth, notes, evidence_path, agent_id, run_id, request_variant, response_summary, "
            "started_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                url_id,
                lane,
                normalized_param,
                normalized_param_location,
                normalized_skill,
                normalized_family,
                technique,
                status,
                normalized_depth,
                notes,
                evidence_path,
                agent_id,
                run_id,
                request_variant,
                response_summary,
                now,
                now,
            ),
        )

        # Upsert observation
        existing = conn.execute(
            "SELECT id FROM observations WHERE url_id = ? AND lane = ? AND param_key = ?",
            (url_id, lane, normalized_param)
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE observations SET status=?, param_location=?, notes=?, evidence_path=?, "
                "agent_id=?, run_id=?, created_at=? WHERE id = ?",
                (status, normalized_param_location, notes, evidence_path, agent_id, run_id, now, existing["id"])
            )
            param_label = f" param={normalized_param}" if normalized_param else ""
            if not quiet:
                print(f"✓ Updated observation: {url} [{lane}]{param_label} = {status}")
        else:
            conn.execute(
                "INSERT INTO observations (url_id, lane, param_key, param_location, status, notes, evidence_path, "
                "agent_id, run_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (url_id, lane, normalized_param, normalized_param_location, status, notes, evidence_path, agent_id, run_id, now)
            )
            param_label = f" param={normalized_param}" if normalized_param else ""
            if not quiet:
                print(f"✓ Recorded observation: {url} [{lane}]{param_label} = {status}")

        if normalized_param:
            value_shape = infer_value_shape(normalized_param)
            _record_parameter_observation(
                conn,
                url_id=url_id,
                param_key=normalized_param,
                location=normalized_param_location or "query",
                source=f"tested:{normalized_skill}",
                source_ref=url,
                value_shape=value_shape,
                lane_hints=infer_lane_hints(normalized_param, value_shape),
                confidence="observed",
                now=now,
            )
        conn.commit()


def slugify_lane(surface: str) -> str:
    """Map a MapStore surface onto a URL Ingest lane without inventing lanes."""
    candidate = re.sub(r"[^a-z0-9-]+", "-", str(surface or "").lower()).strip("-")
    return candidate if candidate in VALID_LANES else "recon"


def sync_mapstore_observation(
    program: str,
    *,
    url: str,
    surface: str,
    map_path: str,
    agent_id: str = "map-store",
    run_id: str | None = None,
    title: str = "",
    shared_base: str | Path | None = None,
) -> bool:
    """Project one URL-scoped MapStore fact into URL Ingest exactly once.

    MapStore remains the detailed fact store; this writes the compact, explicit
    ``map-store:observation-sync`` review receipt used by URL queues. The map
    observation path is the idempotency key, so reconciling old MapStore data
    cannot inflate append-only test history.
    """
    if not str(url or "").strip():
        return False
    lane = slugify_lane(surface)
    evidence_path = str(map_path)
    init_db(program, shared_base=shared_base, quiet=True)
    with get_conn(program, shared_base=shared_base) as conn:
        url_id = _ensure_url(conn, url, "map-store", datetime.now(timezone.utc).isoformat())
        existing = conn.execute(
            "SELECT 1 FROM test_runs WHERE url_id = ? AND lane = ? AND skill = ? "
            "AND test_family = ? AND evidence_path = ? LIMIT 1",
            (url_id, lane, "map-store", "observation-sync", evidence_path),
        ).fetchone()
    if existing:
        return False
    note = f"MapStore URL fact: {title}" if title else "MapStore URL fact recorded."
    mark(
        program,
        url=url,
        lane=lane,
        status="surface_reviewed",
        notes=note,
        evidence_path=evidence_path,
        agent_id=agent_id,
        run_id=run_id,
        skill="map-store",
        test_family="observation-sync",
        technique=f"mapstore-{lane}",
        request_variant="MapStore URL-scoped observation",
        response_summary="Fact recorded; see MapStore evidence.",
        shared_base=shared_base,
        quiet=True,
    )
    return True


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------

def stats(program: str):
    """Print DB statistics for a program."""
    with get_conn(program) as conn:
        total = conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0]
        print(f"\n=== URL Index: {program} ===")
        print(f"Total URLs: {total}")

        print("\nBy lane+status:")
        rows = conn.execute("""
            SELECT lane, status, COUNT(*) as cnt
            FROM observations
            GROUP BY lane, status
            ORDER BY lane, status
        """).fetchall()
        if rows:
            for row in rows:
                print(f"  [{row['lane']}] {row['status']}: {row['cnt']}")
        else:
            print("  (no observations yet)")

        print("\nBy skill+test family:")
        rows = conn.execute("""
            SELECT skill, test_family, status, COUNT(*) as cnt
            FROM test_runs
            GROUP BY skill, test_family, status
            ORDER BY skill, test_family, status
        """).fetchall()
        if rows:
            for row in rows:
                print(f"  {row['skill']}:{row['test_family']} [{row['status']}]: {row['cnt']}")
        else:
            print("  (no test runs yet)")

        print("\nBy source file:")
        rows = conn.execute("""
            SELECT source, COUNT(*) as cnt
            FROM (SELECT DISTINCT url_hash, source FROM urls)
            GROUP BY source ORDER BY cnt DESC LIMIT 20
        """).fetchall()
        for row in rows:
            print(f"  {row['source']}: {row['cnt']}")

        last_import = conn.execute(
            "SELECT imported_at, source_file, urls_imported, urls_read, urls_accepted, "
            "urls_rejected, scope_mode, scoped_temp_path, rejected_temp_path FROM imports "
            "ORDER BY imported_at DESC LIMIT 1"
        ).fetchone()
        if last_import:
            print(f"\nLast import: {last_import['imported_at']}  "
                  f"({last_import['urls_imported']} URLs from {last_import['source_file']})")
            print(
                f"  scope_mode={last_import['scope_mode']} "
                f"read={last_import['urls_read']} accepted={last_import['urls_accepted']} "
                f"rejected={last_import['urls_rejected']}"
            )
            if last_import["scoped_temp_path"]:
                print(f"  scoped_temp={last_import['scoped_temp_path']}")
            if last_import["rejected_temp_path"]:
                print(f"  rejected_temp={last_import['rejected_temp_path']}")


def brief(program: str, limit: int = 20):
    """Print a compact, agent-safe recon index summary."""
    with get_conn(program) as conn:
        total = conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0]
        parameterized = conn.execute("SELECT COUNT(*) FROM urls WHERE param_keys != '[]'").fetchone()[0]
        hosts = conn.execute(
            "SELECT COUNT(DISTINCT host) FROM urls WHERE host IS NOT NULL AND host != ''"
        ).fetchone()[0]
        routes = conn.execute("SELECT COUNT(DISTINCT route_hash) FROM urls").fetchone()[0]

        print(f"\n=== URL Index Brief: {program} ===")
        print(f"URLs: {total}  Hosts: {hosts}  Routes: {routes}  Parameterized: {parameterized}")

        print("\nTop hosts:")
        rows = conn.execute(
            """
            SELECT host, COUNT(*) AS cnt, SUM(CASE WHEN param_keys != '[]' THEN 1 ELSE 0 END) AS param_cnt
            FROM urls
            WHERE host IS NOT NULL AND host != ''
            GROUP BY host
            ORDER BY cnt DESC, param_cnt DESC, host
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        if rows:
            for row in rows:
                print(f"  {row['host']}: {row['cnt']} urls, {row['param_cnt']} parameterized")
        else:
            print("  (none)")

        print("\nInteresting parameter keys:")
        param_counts: dict[str, int] = {}
        rows = conn.execute("SELECT param_keys FROM urls WHERE param_keys != '[]'").fetchall()
        for row in rows:
            try:
                keys = json.loads(row["param_keys"] or "[]")
            except json.JSONDecodeError:
                keys = []
            for key in keys:
                param_counts[str(key)] = param_counts.get(str(key), 0) + 1
        if param_counts:
            for key, count in sorted(param_counts.items(), key=lambda item: (-item[1], item[0]))[:limit]:
                print(f"  {key}: {count}")
        else:
            print("  (none)")

        print("\nRecent imports:")
        rows = conn.execute(
            """
            SELECT imported_at, source_file, run_id, urls_imported, urls_read, urls_accepted, urls_rejected, scope_mode
            FROM imports
            ORDER BY imported_at DESC
            LIMIT ?
            """,
            (min(limit, 10),),
        ).fetchall()
        if rows:
            for row in rows:
                print(
                    f"  {row['imported_at']} run={row['run_id']} "
                    f"imported={row['urls_imported']} read={row['urls_read']} "
                    f"accepted={row['urls_accepted']} rejected={row['urls_rejected']} "
                    f"scope={row['scope_mode']} source={row['source_file']}"
                )
        else:
            print("  (none)")


def query_params(
    program: str,
    *,
    lane: str = None,
    param_key: str = None,
    host: str = None,
    location: str = None,
    untested: bool = False,
    skill: str = None,
    test_family: str = None,
    limit: int = 50,
) -> None:
    """Print the parameter map: parameter keys, observed URLs/routes, hints, and test state."""
    with get_conn(program) as conn:
        filters = []
        params: list = []
        if param_key:
            filters.append("LOWER(po.param_key) LIKE ?")
            params.append(f"%{normalize_param_key(param_key).lower()}%")
        if host:
            filters.append("u.host LIKE ?")
            params.append(f"%{host}%")
        if location:
            filters.append("po.location = ?")
            params.append(location)
        if lane:
            filters.append("po.lane_hints LIKE ?")
            params.append(f"%{lane}%")
        if untested:
            test_filters = ["tr.url_id = po.url_id", "tr.param_key = po.param_key"]
            if lane:
                test_filters.append("tr.lane = ?")
                params.append(lane)
            if skill:
                test_filters.append("tr.skill = ?")
                params.append(skill)
            if test_family:
                test_filters.append("tr.test_family = ?")
                params.append(test_family)
            filters.append(f"NOT EXISTS (SELECT 1 FROM test_runs tr WHERE {' AND '.join(test_filters)})")

        where_clause = " AND ".join(filters) if filters else "1=1"
        params.append(limit)
        rows = conn.execute(
            f"""
            SELECT po.param_key, po.location, po.value_shape, po.lane_hints,
                   COUNT(DISTINCT po.url_id) AS url_count,
                   MIN(u.canonical_url) AS example_url,
                   GROUP_CONCAT(DISTINCT u.path) AS paths
            FROM parameter_observations po
            JOIN urls u ON u.id = po.url_id
            WHERE {where_clause}
            GROUP BY po.param_key, po.location, po.value_shape, po.lane_hints
            ORDER BY url_count DESC, po.param_key
            LIMIT ?
            """,
            params,
        ).fetchall()

    if not rows:
        print("No parameter observations found.")
        return
    for row in rows:
        try:
            hints = ",".join(json.loads(row["lane_hints"] or "[]"))
        except json.JSONDecodeError:
            hints = row["lane_hints"] or ""
        paths = row["paths"] or ""
        path_preview = ",".join(paths.split(",")[:5])
        print(
            f"{row['param_key']}\tlocation={row['location']}\tshape={row['value_shape']}\t"
            f"hints={hints}\turls={row['url_count']}\texample={row['example_url']}"
        )
        if path_preview:
            print(f"  paths={path_preview}")


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="url-ingest — SQLite-backed URL ingestor and review tracker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    parser.add_argument("cmd", choices=["init", "ingest", "aggregate", "status", "mark", "history", "next", "params", "search", "brief", "stats"],
                        help="Sub-command (aggregate is retired: recon_bus.py writes the aggregates)")
    parser.add_argument("program", help="Target program name")
    parser.add_argument("--source", "-s", help="Source file to ingest (default: stdin)")
    parser.add_argument(
        "--input",
        "--source-root",
        dest="source_root",
        action="append",
        help="Retired with aggregate; use recon_bus.py promote-run --run-root.",
    )
    parser.add_argument("--run-id", help="Recon run ID to associate with this import")
    parser.add_argument(
        "--scope-filter",
        choices=["off", "auto"],
        default="auto",
        help=(
            "For ingest (default: auto): ingest only in-scope URLs when scope exists; with no "
            "saved scope try a public pull, then ingest unfiltered (a failed pull is not retried for 24 h). "
            "off disables filtering."
        ),
    )
    parser.add_argument(
        "--repull-scope",
        action="store_true",
        default=None,
        help="For ingest: if saved scope is missing, try public scope pulls. Default with auto; explicit use also pulls with off, without filtering.",
    )
    parser.add_argument(
        "--no-repull-scope",
        action="store_false",
        dest="repull_scope",
        help="For ingest: do not try pulling scope when saved scope is missing.",
    )
    parser.add_argument(
        "--no-ingest",
        action="store_true",
        help="Retired with aggregate; use recon_bus.py promote-run --no-index.",
    )
    parser.add_argument("--lane", help="Lane to filter by (e.g. xss, ssrf)")
    parser.add_argument("--url", help="Exact URL to query")
    parser.add_argument("--route-hash", help="Route hash to search")
    parser.add_argument("--param-hash", help="Param hash to search")
    parser.add_argument("--param", help="Parameter key to query, mark, or filter")
    parser.add_argument("--param-location", help="Parameter location for mark, e.g. query, body, header")
    parser.add_argument("--location", help="Parameter location filter for params command")
    parser.add_argument("--host", help="Host substring to search")
    parser.add_argument("--limit", "-n", type=int, default=50, help="Max results (default: 50)")
    parser.add_argument(
        "--param-preset",
        choices=sorted(PARAM_PRESETS),
        help="For next: filter queue by parameter-key preset, e.g. xss, ssrf, lfi.",
    )
    parser.add_argument(
        "--param-key-like",
        help="For next: comma-separated parameter key substrings to match.",
    )
    parser.add_argument(
        "--has-query",
        action="store_true",
        help="For next: only return URLs with query parameters.",
    )
    parser.add_argument(
        "--untested",
        action="store_true",
        help="For params: only show parameter observations without matching test runs.",
    )
    parser.add_argument("--status", help=f"Status value: {sorted(VALID_STATUSES)}")
    parser.add_argument("--notes", help="Notes for observation")
    parser.add_argument("--evidence", help="Evidence path for observation")
    parser.add_argument("--agent-id", help="Agent ID that wrote this observation")
    parser.add_argument("--run-id-mark", dest="run_id", help="Run ID for observation")
    parser.add_argument("--skill", help="Skill or agent capability used, e.g. user-agent-fuzz")
    parser.add_argument("--test-family", help="Specific test family, e.g. header-behavior")
    parser.add_argument("--technique", help="Specific technique or payload family")
    parser.add_argument("--depth", help="Analysis depth override; defaults to --status")
    parser.add_argument("--request-variant", help="Short description of request mutation tested")
    parser.add_argument("--response-summary", help="Short result summary without sensitive data")

    args = parser.parse_args()

    cmd = args.cmd

    if cmd == "init":
        init_db(args.program)

    elif cmd == "ingest":
        repull_scope = args.repull_scope
        if repull_scope is None:
            repull_scope = args.scope_filter == "auto"
        if ingest(
            args.program,
            source_file=args.source,
            run_id=args.run_id,
            scope_filter=args.scope_filter,
            repull_scope=repull_scope,
        ) is False:
            sys.exit(1)

    elif cmd == "aggregate":
        # The recon bus owns aggregated/: it locks, filters by scope and quarantines.
        run_root = (args.source_root or ["<run-dir>"])[0]
        parser.error(
            "aggregate is retired and wrote nothing; the recon bus owns the aggregates. Use "
            f"`bbh scripts/recon_bus.py promote-run {args.program} --run-root {run_root}` for a run directory, or "
            f"`bbh scripts/recon_bus.py append {args.program} --kind url --input <file>` for one URL file."
        )

    elif cmd == "status":
        query_status(args.program, lane=args.lane, url=args.url,
                     route_hash=args.route_hash, param_hash=args.param_hash,
                     host=args.host, limit=args.limit, param_key=args.param)

    elif cmd == "mark":
        if not args.url or not args.lane or not args.status:
            print("ERROR: --url, --lane, and --status are required for mark", file=sys.stderr)
            sys.exit(1)
        if mark(args.program, url=args.url, lane=args.lane, status=args.status,
                notes=args.notes, evidence_path=args.evidence,
                agent_id=args.agent_id, run_id=args.run_id, skill=args.skill,
                test_family=args.test_family, technique=args.technique,
                request_variant=args.request_variant, response_summary=args.response_summary,
                depth=args.depth, param_key=args.param,
                param_location=args.param_location) is False:
            sys.exit(1)

    elif cmd == "history":
        if not args.url:
            print("ERROR: --url is required for history", file=sys.stderr)
            sys.exit(1)
        query_history(args.program, url=args.url, limit=args.limit, param_key=args.param)

    elif cmd == "next":
        if not args.lane:
            print("ERROR: --lane is required for next", file=sys.stderr)
            sys.exit(1)
        query_next(args.program, lane=args.lane, skill=args.skill,
                   test_family=args.test_family, host=args.host, limit=args.limit,
                   param_preset=args.param_preset,
                   param_key_like=args.param_key_like,
                   has_query=args.has_query,
                   param_key=args.param)

    elif cmd == "params":
        query_params(
            args.program,
            lane=args.lane,
            param_key=args.param,
            host=args.host,
            location=args.location,
            untested=args.untested,
            skill=args.skill,
            test_family=args.test_family,
            limit=args.limit,
        )

    elif cmd == "search":
        query_status(args.program, lane=args.lane, url=args.url,
                     route_hash=args.route_hash, param_hash=args.param_hash,
                     host=args.host, limit=args.limit, param_key=args.param)

    elif cmd == "brief":
        brief(args.program, limit=args.limit)

    elif cmd == "stats":
        stats(args.program)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
