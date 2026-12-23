#!/usr/bin/env python3
"""Schema and shared helpers for the derived Surface Index.

The Surface Index is a read-only derived view built from canonical lane stores.
It is intentionally vulnerability-neutral: vulnerability classes query it
through views instead of creating separate stores.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_VERSION = "surface_index/6"

DDL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sources (
    source_id TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    parser TEXT,
    exists_flag INTEGER NOT NULL DEFAULT 0,
    loaded INTEGER NOT NULL DEFAULT 0,
    records INTEGER,
    bytes INTEGER,
    mtime TEXT,
    error TEXT,
    note TEXT
);

CREATE TABLE IF NOT EXISTS locations (
    location_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    host TEXT,
    service TEXT,
    operation TEXT,
    name TEXT,
    method TEXT,
    path TEXT,
    path_key TEXT,
    display_name TEXT,
    auth_state TEXT,
    write_capable INTEGER,
    side_effect TEXT,
    confidence TEXT,
    confidence_basis TEXT,
    freshness TEXT,
    source_ids TEXT,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS fields (
    field_id TEXT PRIMARY KEY,
    location_id TEXT NOT NULL,
    name TEXT NOT NULL,
    location_kind TEXT,
    value_shape TEXT,
    attacker_controlled INTEGER,
    source TEXT,
    sources_json TEXT,
    confidence TEXT,
    lifecycle_class TEXT,
    render_relevant INTEGER,
    constraints_json TEXT,
    hints_json TEXT,
    evidence_json TEXT,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS urls (
    url_id INTEGER PRIMARY KEY,
    canonical_url TEXT,
    host TEXT,
    path TEXT,
    path_key TEXT,
    param_keys_json TEXT,
    source TEXT,
    first_seen TEXT,
    last_seen TEXT,
    location_id TEXT,
    observation_count INTEGER DEFAULT 0,
    test_run_count INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS objects (
    object_id TEXT PRIMARY KEY,
    object_type TEXT,
    display_name TEXT,
    owner TEXT,
    visibility TEXT,
    source_url TEXT,
    source TEXT,
    observed_at TEXT,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS flows (
    flow_id TEXT PRIMARY KEY,
    name TEXT,
    flow_type TEXT,
    entry_url TEXT,
    auth_state TEXT,
    source TEXT,
    observed_at TEXT,
    notes TEXT,
    steps_json TEXT,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS edges (
    edge_id TEXT PRIMARY KEY,
    src_kind TEXT NOT NULL,
    src_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    dst_kind TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    confidence TEXT,
    evidence_json TEXT
);

CREATE TABLE IF NOT EXISTS behaviors (
    behavior_id TEXT PRIMARY KEY,
    name TEXT,
    kinds_json TEXT,
    summary TEXT,
    urls_json TEXT,
    tags_json TEXT,
    anchors_json TEXT,
    path TEXT,
    timestamp TEXT,
    agent TEXT,
    run_id TEXT,
    raw_control TEXT
);

CREATE TABLE IF NOT EXISTS header_observations (
    header_observation_id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    host TEXT,
    path TEXT,
    path_key TEXT,
    location_id TEXT,
    method TEXT,
    status INTEGER,
    observed_at TEXT,
    source TEXT,
    evidence_path TEXT,
    challenge INTEGER,
    raw_csp TEXT,
    raw_csp_report_only TEXT,
    csp_verdict TEXT,
    csp_class TEXT,
    csp_posture_json TEXT,
    note TEXT
);

CREATE TABLE IF NOT EXISTS observations (
    observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT,
    host TEXT,
    path_key TEXT,
    surface TEXT,
    scope TEXT,
    title TEXT,
    status TEXT,
    tags_json TEXT,
    evidence_path TEXT,
    timestamp TEXT,
    run_id TEXT,
    agent TEXT,
    location_id TEXT
);

CREATE TABLE IF NOT EXISTS coverage_surfaces (
    surface_id TEXT PRIMARY KEY,
    kind TEXT,
    host TEXT,
    surface_key TEXT,
    input_key TEXT,
    consumer TEXT,
    source_ref TEXT,
    run_id TEXT,
    fingerprint TEXT,
    first_seen TEXT,
    last_seen TEXT
);

CREATE TABLE IF NOT EXISTS coverage_assessments (
    surface_id TEXT NOT NULL,
    class_name TEXT NOT NULL,
    status TEXT,
    pressure TEXT,
    reason TEXT,
    boundary TEXT,
    evidence_json TEXT,
    reopen_when TEXT,
    agent TEXT,
    assessment_run_id TEXT,
    updated_at TEXT,
    PRIMARY KEY (surface_id, class_name)
);

CREATE TABLE IF NOT EXISTS auth_boundaries (
    auth_boundary_id TEXT PRIMARY KEY,
    auth_state TEXT,
    name TEXT,
    description TEXT,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS hypotheses (
    hypothesis_id TEXT PRIMARY KEY,
    name TEXT,
    status TEXT,
    confidence TEXT,
    lane TEXT,
    summary TEXT,
    source_route_ids_json TEXT,
    source_object_ids_json TEXT,
    details_json TEXT
);

CREATE TABLE IF NOT EXISTS global_params (
    param TEXT NOT NULL,
    kind TEXT NOT NULL,
    source TEXT,
    PRIMARY KEY (param, kind)
);

CREATE TABLE IF NOT EXISTS url_observations (
    url_observation_id INTEGER PRIMARY KEY,
    url_id INTEGER,
    location_id TEXT,
    lane TEXT,
    status TEXT,
    param_key TEXT,
    param_location TEXT,
    evidence_path TEXT,
    notes TEXT,
    created_at TEXT
);

CREATE TABLE IF NOT EXISTS url_test_runs (
    url_test_run_id INTEGER PRIMARY KEY,
    url_id INTEGER,
    location_id TEXT,
    lane TEXT,
    skill TEXT,
    test_family TEXT,
    technique TEXT,
    status TEXT,
    depth TEXT,
    run_id TEXT,
    param_key TEXT,
    param_location TEXT,
    response_summary TEXT,
    notes TEXT,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS gaps (
    gap_id TEXT PRIMARY KEY,
    source_id TEXT,
    kind TEXT,
    reason TEXT,
    details_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_locations_kind ON locations(kind);
CREATE INDEX IF NOT EXISTS idx_locations_host ON locations(host);
CREATE INDEX IF NOT EXISTS idx_locations_path_key ON locations(path_key);
CREATE INDEX IF NOT EXISTS idx_locations_operation ON locations(operation);
CREATE INDEX IF NOT EXISTS idx_fields_location ON fields(location_id);
CREATE INDEX IF NOT EXISTS idx_fields_name ON fields(name);
CREATE INDEX IF NOT EXISTS idx_fields_source ON fields(source);
CREATE INDEX IF NOT EXISTS idx_urls_location ON urls(location_id);
CREATE INDEX IF NOT EXISTS idx_urls_host_path ON urls(host, path_key);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_kind, src_id);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_kind, dst_id);
CREATE INDEX IF NOT EXISTS idx_observations_location ON observations(location_id);
CREATE INDEX IF NOT EXISTS idx_coverage_host ON coverage_surfaces(host);
CREATE INDEX IF NOT EXISTS idx_header_observations_host ON header_observations(host);
CREATE INDEX IF NOT EXISTS idx_header_observations_host_path ON header_observations(host, path_key);
CREATE INDEX IF NOT EXISTS idx_header_observations_location ON header_observations(location_id);
CREATE INDEX IF NOT EXISTS idx_header_observations_class ON header_observations(csp_class);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def file_stamp(path: Path) -> tuple[str, int]:
    """(mtime, bytes) of a source, counting SQLite's `-wal` file.

    A commit in WAL mode lands in `<db>-wal` and leaves the main file alone, so
    the main file on its own looks unchanged. Raises OSError if path is missing.
    """
    st = path.stat()
    mtime, size = st.st_mtime, st.st_size
    try:
        wal = path.with_name(path.name + "-wal").stat()
        if wal.st_size:
            mtime, size = max(mtime, wal.st_mtime), size + wal.st_size
    except OSError:
        pass
    return datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), size


def jdump(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def jload(value, default=None):
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return default


def short_hash(*parts: str) -> str:
    h = hashlib.sha256()
    for part in parts:
        h.update(str(part or "").encode("utf-8", "replace"))
        h.update(b"\x00")
    return h.hexdigest()[:16]


def clean_host(host: str | None) -> str | None:
    """Lowercase host, with ``:port`` kept only when it isn't 80 or 443: another port is another host."""
    if not host:
        return None
    h = str(host).strip().lower()
    name, _, port = h.rpartition(":")
    if name and ":" not in name and port.isdigit():
        name = name.rstrip(".")
        return name if int(port) in (80, 443) else f"{name}:{int(port)}"
    return h.rstrip(".") or None


def url_parts(url: str | None) -> dict:
    raw = str(url or "").strip()
    if not raw:
        return {"host": None, "path": None, "path_key": None, "query": ""}
    if "://" not in raw:
        if raw.startswith("/"):
            raw = "https://placeholder.invalid" + raw
        else:
            raw = "https://" + raw
    try:
        p = urllib.parse.urlsplit(raw)
        host = f"{p.hostname}:{p.port}" if p.hostname and p.port is not None else p.hostname
    except ValueError:
        return {"host": None, "path": None, "path_key": None, "query": ""}
    return {
        "host": clean_host(host),
        "path": p.path or "/",
        "path_key": normalize_path(p.path or "/"),
        "query": p.query or "",
    }


_DYNAMIC_SEG = re.compile(
    r"^(?::[A-Za-z0-9_]+|\{[^}]+\}|<[^>]+>|\*)$"
)
_OPAQUE_ID = re.compile(
    r"^(?:(?=[A-Za-z0-9_-]*\d)[A-Z]{1,3}[A-Za-z0-9_-]{8,}|"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|"
    r"[0-9a-f]{8,}(?:-[0-9a-f]+)+|"
    r"[0-9a-f]{16,}|[0-9]{6,})$"
)
_MIXED_ID = re.compile(r"^[A-Za-z0-9_]{10,12}$")
_VERSIONED_WORD = re.compile(r"^[a-z]+(?:_[a-z]+)*_v\d{1,2}$")  # checkout_v2 is a route name, not an ID
_ASSET_EXT = re.compile(
    r"\.(?:js|mjs|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|map|mp4|webm|mov|avi)$",
    re.I,
)
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[1-9]\d{0,4})?$")
_PLACEHOLDER = re.compile(r"^(?::[A-Za-z0-9_]+|\{[^}]+\}|<[^>]+>)$")


def normalize_path(path: str | None) -> str:
    """Return a normalized route key: placeholders and opaque IDs become `*`."""
    s = str(path or "/")
    if "://" in s:
        s = urllib.parse.urlsplit(s).path or "/"
    s = s.split("?", 1)[0].split("#", 1)[0] or "/"
    parts = []
    for seg in s.split("/"):
        if not seg:
            continue
        if _DYNAMIC_SEG.match(seg) or _PLACEHOLDER.match(seg):
            parts.append("*")
            continue
        if _OPAQUE_ID.match(seg):
            parts.append("*")
            continue
        # Mixed alphanumeric opaque IDs without hyphenated word-slug shape.
        if (_MIXED_ID.match(seg) and not _VERSIONED_WORD.match(seg)
                and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg)):
            parts.append("*")
            continue
        parts.append(seg)
    return "/" + "/".join(parts)


def valid_host(host: str | None) -> bool:
    h = clean_host(host)
    return bool(h and _HOST_RE.match(h) and ".." not in h and not h.startswith("-")
                and int(h.partition(":")[2] or 0) <= 65535)


def is_asset_path(path: str | None) -> bool:
    p = str(path or "").split("?", 1)[0].split("#", 1)[0]
    return bool(_ASSET_EXT.search(p))


def route_location_id(host: str | None, method: str | None, path_key: str | None) -> str:
    # Method is stored on the location row/details; keep one stable location per host+route.
    h = clean_host(host) or "*"
    return f"route:{h}:{path_key or '/'}"


def rpc_location_id(rpc: str) -> str:
    return f"rpc:{rpc}"


def stream_location_id(service: str, method: str) -> str:
    return f"stream:{service}/{method}"


def dom_location_id(host: str | None, path_key: str | None, key: str) -> str:
    return f"dom:{clean_host(host) or '*'}:{path_key or '/'}:{key}"


def surface_location_id(node_id: str) -> str:
    return f"surface:{node_id}"


def dom_control_location_id(control_id: str) -> str:
    return f"dom_control:{control_id}"


def control_takes_value(kind: str | None, input_type: str | None, role: str | None) -> bool:
    """True when a user can put text or a chosen value into the control, unlike a button or link."""
    if kind == "input":
        return input_type not in {"button", "submit", "reset", "image", "checkbox", "radio"}
    return kind in {"textarea", "select", "contenteditable"} or role in {
        "textbox", "searchbox", "combobox", "spinbutton",
    }


def js_chunk_location_id(host: str | None, path_key: str | None) -> str:
    return f"js_chunk:{clean_host(host) or '*'}:{path_key or '/'}"


def location_id_for_url(url: str | None, method: str | None = None) -> str | None:
    p = url_parts(url)
    if not p["host"] or not p["path_key"]:
        return None
    return route_location_id(p["host"], method, p["path_key"])


def field_hints(name: str, location_kind: str | None = None) -> dict:
    """Derived, low-confidence hints for class views; never proof."""
    raw = str(name or "")
    n = raw.lower()
    tokens = set(re.findall(r"[a-z0-9]+", n))
    joined = "_".join(sorted(tokens))
    hints = {
        "url_like": bool(re.search(r"(url|uri|href|src|redirect|next|return|callback|webhook|host|domain|endpoint|link|image|avatar|feed|source)", n)),
        "html_or_text_like": bool(re.search(r"(html|markdown|body|content|text|title|name|comment|message|note|bio|desc|description|label|caption)", n)),
        "file_like": bool(re.search(r"(file|filename|upload|attachment|path|template|archive|zip|svg|html|pdf|office|doc)", n)),
        "id_like": bool(
            re.search(r"(^|_|\[|\.)(id|ids|uuid|key|token|secret|brand|user|org|team|tenant|design|document|form|comment|media|app)($|_|\]|\.)", n)
            or re.search(r"(?:Id|ID|Ids|IDs)$", raw)
            or n in {"id", "ids", "uuid", "brand", "user", "org", "tenant"}
        ),
        "auth_or_permission_like": bool(re.search(r"(role|permission|access|owner|admin|member|invite|share|acl|status|visibility|plan|entitlement|credit|price|amount|coupon|discount)", n)),
        "query_or_filter_like": bool(
            bool(tokens & {"q", "query", "search", "filter", "sort", "order", "where", "limit", "offset", "page", "cursor"})
            or bool(re.search(r"(?:Query|Search|Filter|Sort|Order|Where|Limit|Offset|Page|Cursor)$", raw))
        ),
        "dom_input": location_kind == "dom",
        "tokens": sorted(tokens)[:40],
    }
    hints["any"] = any(
        hints[k]
        for k in (
            "url_like",
            "html_or_text_like",
            "file_like",
            "id_like",
            "auth_or_permission_like",
            "query_or_filter_like",
            "dom_input",
        )
    )
    hints["joined_tokens"] = joined
    return hints


def make_field_id(location_id: str, name: str, location_kind: str | None) -> str:
    return "field:" + short_hash(location_id, name, location_kind or "")


def connect(path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path))
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = OFF")
    return con


def init_db(con: sqlite3.Connection) -> None:
    con.executescript(DDL)
    con.execute("PRAGMA user_version = 2")
