#!/usr/bin/env python3
"""Sanitized SQLite index for agent mitmproxy lanes."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import sqlite3
import stat
import sys
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

SCRIPTS = str(Path(__file__).resolve().parent)
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
from browser_lifecycle import current_device, filesystem_id  # noqa: E402


DEFAULT_LANE_ROOT = Path("~/.local/state/ghost/mitm-lanes").expanduser()
# Keep one authoritative local database; never follow an artifact-mount alias.
DEFAULT_STORE = Path("~/.local/share/ghost/proxy-store/proxy_store.sqlite").expanduser()
DEFAULT_PROXY_HOST = "hoster"
DEFAULT_AGENT_PORT_MIN = 8081
DEFAULT_AGENT_PORT_MAX = 8090
# Keep the bounded task-proxy overflow out of standalone/custom leases.
TASK_PROXY_OVERFLOW_PORT_MIN = 8091
TASK_PROXY_OVERFLOW_PORT_MAX = 8095
SECRET_HEADER_NAMES = {
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-csrf-token",
    "x-xsrf-token",
    "x-api-key",
    "api-key",
    "apikey",
    "set-cookie",
}
NOISY_HOST_SUFFIXES = (
    "googleapis.com",
    "gstatic.com",
    "google.com",
    "clients2.google.com",
)


def scrub_user_site_for_mitmproxy() -> None:
    """Avoid user-site package shadowing for Ubuntu mitmproxy imports."""
    user_site = os.path.expanduser("~/.local/lib")
    sys.path[:] = [entry for entry in sys.path if not entry.startswith(user_site)]


def _open_private_parent(parent: Path, *, default_store: bool) -> int:
    """Open each path component without symlinks or replaceable ancestors."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    dir_fd = os.open("/", flags)
    private_fence = False
    try:
        for component in parent.parts[1:]:
            details = os.fstat(dir_fd)
            mode = details.st_mode
            # The directory owner can replace its children even at 0755.
            if details.st_uid not in {0, os.geteuid()}:
                raise PermissionError("Proxy store ancestor owner is not trusted")
            # A 0700 ancestor makes deeper group-writable directories
            # unreachable to other accounts; otherwise fail before traversal.
            # The sticky bit is the third way through: on a directory like /tmp
            # another account cannot rename or delete an entry it does not own,
            # and if it created the entry first, the owner check above rejects
            # it on the next component. Without sticky, world-writable stays
            # fatal.
            if mode & 0o022 and not mode & stat.S_ISVTX and not private_fence:
                raise PermissionError("Proxy store ancestor is group/world writable")
            if not mode & 0o011:
                private_fence = True
            try:
                child_fd = os.open(component, flags, dir_fd=dir_fd)
            except FileNotFoundError:
                os.mkdir(component, 0o700, dir_fd=dir_fd)
                child_fd = os.open(component, flags, dir_fd=dir_fd)
            os.close(dir_fd)
            dir_fd = child_fd
        final = os.fstat(dir_fd)
        if final.st_uid not in {0, os.geteuid()}:
            raise PermissionError("Proxy store parent owner is not trusted")
        if final.st_mode & 0o022:
            raise PermissionError(
                "Proxy store parent is group/world writable; make the existing "
                "local directory private (chmod 0700) before using this database"
            )
        if default_store:
            os.fchmod(dir_fd, 0o700)
        return dir_fd
    except BaseException:
        os.close(dir_fd)
        raise


def connect(db_path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    db_path = Path(os.path.abspath(db_path))
    default_store = db_path == Path(os.path.abspath(DEFAULT_STORE))
    # SQLite reopens by pathname. No component of that path may be replaceable
    # by another account between the permission check and the SQLite open.
    dir_fd = _open_private_parent(db_path.parent, default_store=default_store)
    try:
        def secure_file(name: str, *, create: bool = False) -> None:
            flags = os.O_RDWR if create else os.O_RDONLY
            if create:
                flags |= os.O_CREAT
            try:
                fd = os.open(name, flags | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
            except FileNotFoundError:
                if not create:
                    return
                raise
            try:
                mode = os.fstat(fd).st_mode
                if not stat.S_ISREG(mode):
                    raise OSError("Proxy store artifact is not a regular file")
                # Do not make an existing read-only DB writable just to query it.
                os.fchmod(fd, 0o400 if read_only and not mode & stat.S_IWUSR else 0o600)
            finally:
                os.close(fd)

        secure_file(db_path.name, create=not read_only)
        for suffix in ("-wal", "-shm"):
            secure_file(db_path.name + suffix)
        if read_only:
            conn = sqlite3.connect(db_path.absolute().as_uri() + "?mode=ro", uri=True)
        else:
            conn = sqlite3.connect(db_path)
        try:
            # SQLite may create/open sidecars while connecting. Later WAL files
            # inherit the already-private DB mode; verify that behavior in tests.
            for suffix in ("-wal", "-shm"):
                secure_file(db_path.name + suffix)
        except BaseException:
            conn.close()
            raise
    finally:
        os.close(dir_fd)
    conn.row_factory = sqlite3.Row
    return conn


def ensure_columns(conn: sqlite3.Connection, table: str, columns: dict[str, str]) -> None:
    existing = {
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    for name, definition in columns.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS lanes (
            lane TEXT PRIMARY KEY,
            program TEXT,
            task TEXT,
            account TEXT,
            profile_dir TEXT,
            proxy_server TEXT,
            flow_file TEXT,
            raw_dir TEXT,
            run_id TEXT,
            agent_id TEXT,
            runtime_host TEXT,
            proxy_host TEXT,
            proxy_port INTEGER,
            transport TEXT,
            account_label TEXT,
            browser_profile_id TEXT,
            session_source TEXT,
            first_indexed_at REAL,
            last_indexed_at REAL,
            request_count INTEGER DEFAULT 0,
            note TEXT
        );
        CREATE TABLE IF NOT EXISTS capture_lane_aliases (
            generation_lane TEXT PRIMARY KEY,
            logical_lane TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_capture_lane_alias_logical ON capture_lane_aliases(logical_lane);
        CREATE TABLE IF NOT EXISTS requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            flow_uid TEXT NOT NULL UNIQUE,
            lane TEXT NOT NULL,
            program TEXT,
            task TEXT,
            run_id TEXT,
            agent_id TEXT,
            account_label TEXT,
            runtime_host TEXT,
            proxy_host TEXT,
            proxy_port INTEGER,
            transport TEXT,
            browser_profile_id TEXT,
            session_source TEXT,
            ts_start REAL,
            ts_end REAL,
            scheme TEXT,
            host TEXT,
            port INTEGER,
            method TEXT,
            path TEXT,
            path_key TEXT,
            url_no_query TEXT,
            query_names_json TEXT NOT NULL DEFAULT '[]',
            request_header_names_json TEXT NOT NULL DEFAULT '[]',
            response_header_names_json TEXT NOT NULL DEFAULT '[]',
            request_content_type TEXT,
            response_content_type TEXT,
            status_code INTEGER,
            response_size INTEGER,
            request_size INTEGER,
            has_authorization INTEGER DEFAULT 0,
            has_cookie INTEGER DEFAULT 0,
            has_sensitive_headers INTEGER DEFAULT 0,
            body_field_names_json TEXT NOT NULL DEFAULT '[]',
            tags_json TEXT NOT NULL DEFAULT '[]',
            raw_flow_file TEXT,
            indexed_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_requests_host_path ON requests(host, path_key);
        CREATE INDEX IF NOT EXISTS idx_requests_method ON requests(method);
        CREATE INDEX IF NOT EXISTS idx_requests_status ON requests(status_code);
        CREATE INDEX IF NOT EXISTS idx_requests_lane ON requests(lane);
        CREATE INDEX IF NOT EXISTS idx_requests_program ON requests(program);
        CREATE INDEX IF NOT EXISTS idx_requests_run ON requests(run_id);
        CREATE INDEX IF NOT EXISTS idx_requests_agent ON requests(agent_id);
        CREATE INDEX IF NOT EXISTS idx_requests_account ON requests(account_label);
        CREATE TABLE IF NOT EXISTS params (
            request_id INTEGER NOT NULL,
            location TEXT NOT NULL,
            name TEXT NOT NULL,
            UNIQUE(request_id, location, name),
            FOREIGN KEY(request_id) REFERENCES requests(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_params_name ON params(name);
        CREATE TABLE IF NOT EXISTS request_packets (
            request_id INTEGER PRIMARY KEY,
            flow_uid TEXT NOT NULL UNIQUE,
            method TEXT NOT NULL,
            scheme TEXT,
            host TEXT,
            port INTEGER,
            path TEXT,
            full_url TEXT,
            http_version TEXT,
            headers_json TEXT NOT NULL DEFAULT '[]',
            body BLOB NOT NULL DEFAULT X'',
            captured_at REAL,
            indexed_at REAL NOT NULL,
            FOREIGN KEY(request_id) REFERENCES requests(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS proxy_leases (
            lease_id TEXT PRIMARY KEY,
            lane TEXT NOT NULL UNIQUE,
            proxy_host TEXT NOT NULL,
            proxy_port INTEGER NOT NULL UNIQUE,
            proxy_server TEXT NOT NULL,
            agent_id TEXT,
            run_id TEXT,
            program TEXT,
            task TEXT,
            account_label TEXT,
            runtime_host TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            started_at REAL NOT NULL,
            expires_at REAL,
            updated_at REAL NOT NULL,
            note TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_proxy_leases_status ON proxy_leases(status);
        CREATE INDEX IF NOT EXISTS idx_proxy_leases_agent ON proxy_leases(agent_id);
        CREATE INDEX IF NOT EXISTS idx_proxy_leases_account ON proxy_leases(account_label);
        """
    )
    ensure_columns(
        conn,
        "lanes",
        {
            "run_id": "TEXT",
            "agent_id": "TEXT",
            "runtime_host": "TEXT",
            "proxy_host": "TEXT",
            "proxy_port": "INTEGER",
            "transport": "TEXT",
            "account_label": "TEXT",
            "browser_profile_id": "TEXT",
            "session_source": "TEXT",
            "capture_dev": "INTEGER",
            "capture_ino": "INTEGER",
            "capture_fs": "TEXT",
        },
    )
    ensure_columns(
        conn,
        "requests",
        {
            "run_id": "TEXT",
            "agent_id": "TEXT",
            "account_label": "TEXT",
            "runtime_host": "TEXT",
            "proxy_host": "TEXT",
            "proxy_port": "INTEGER",
            "transport": "TEXT",
            "browser_profile_id": "TEXT",
            "session_source": "TEXT",
            "capture_dev": "INTEGER",
            "capture_ino": "INTEGER",
            "capture_fs": "TEXT",
        },
    )
    conn.commit()


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def json_dumps(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def unique_sorted(values: list[str]) -> list[str]:
    return sorted({value for value in values if value})


def path_key(path: str) -> str:
    path_only = path.split("?", 1)[0] or "/"
    return re.sub(r"/+", "/", path_only)


def header_names(headers: Any) -> list[str]:
    names = []
    for name, _value in headers.items(multi=True):
        names.append(str(name).lower())
    return unique_sorted(names)


def request_flags(headers: Any) -> dict[str, bool]:
    lower = {str(name).lower() for name, _value in headers.items(multi=True)}
    return {
        "has_authorization": "authorization" in lower,
        "has_cookie": "cookie" in lower,
        "has_sensitive_headers": bool(lower & SECRET_HEADER_NAMES),
    }


def query_names(request: Any) -> list[str]:
    try:
        return unique_sorted([str(name) for name, _value in request.query.items(multi=True)])
    except Exception:
        query = request.path.split("?", 1)[1] if "?" in request.path else ""
        return unique_sorted([name for name, _value in parse_qsl(query, keep_blank_values=True)])


def body_field_names(request: Any, max_bytes: int = 64_000) -> list[str]:
    content = request.raw_content or b""
    if not content or len(content) > max_bytes:
        return []
    ctype = (request.headers.get("content-type", "") or "").lower()
    try:
        if "application/json" in ctype:
            parsed = json.loads(content.decode("utf-8", errors="replace"))
            if isinstance(parsed, dict):
                return unique_sorted([str(key) for key in parsed.keys()])
            return []
        if "application/x-www-form-urlencoded" in ctype:
            return unique_sorted([name for name, _value in parse_qsl(content.decode("utf-8", errors="replace"))])
    except Exception:
        return []
    return []


def classify_tags(host: str, method: str, status_code: int | None, qnames: list[str], body_names: list[str]) -> list[str]:
    tags = []
    if method.upper() not in {"GET", "HEAD", "OPTIONS"}:
        tags.append("stateful-method")
    if status_code and status_code >= 400:
        tags.append("error-response")
    if qnames:
        tags.append("query-params")
    if body_names:
        tags.append("body-fields")
    if any(host == suffix or host.endswith(f".{suffix}") for suffix in NOISY_HOST_SUFFIXES):
        tags.append("browser-background")
    return tags


def flow_record(
    flow: Any,
    lane: str,
    program: str | None,
    task: str | None,
    flow_file: Path,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    request = getattr(flow, "request", None)
    if request is None:
        return None
    response = getattr(flow, "response", None)
    qnames = query_names(request)
    bnames = body_field_names(request)
    req_headers = header_names(request.headers)
    resp_headers = header_names(response.headers) if response else []
    flags = request_flags(request.headers)
    status_code = response.status_code if response else None
    host = str(request.host or "")
    method = str(request.method or "")
    url_no_query = request.pretty_url.split("?", 1)[0]
    safe_path = path_key(request.path)
    uid_source = f"{lane}|{getattr(flow, 'id', '')}|{method}|{request.pretty_url}|{request.timestamp_start}"
    metadata = metadata or {}
    return {
        "flow_uid": sha256_text(uid_source),
        "lane": lane,
        "program": program,
        "task": task,
        "run_id": metadata.get("run_id"),
        "agent_id": metadata.get("agent_id"),
        "account_label": metadata.get("account_label"),
        "runtime_host": metadata.get("runtime_host"),
        "proxy_host": metadata.get("proxy_host"),
        "proxy_port": metadata.get("proxy_port"),
        "transport": metadata.get("transport"),
        "browser_profile_id": metadata.get("browser_profile_id"),
        "session_source": metadata.get("session_source"),
        "ts_start": request.timestamp_start,
        "ts_end": response.timestamp_end if response else None,
        "scheme": request.scheme,
        "host": host,
        "port": request.port,
        "method": method,
        "path": safe_path,
        "path_key": safe_path,
        "url_no_query": url_no_query,
        "query_names_json": json_dumps(qnames),
        "request_header_names_json": json_dumps(req_headers),
        "response_header_names_json": json_dumps(resp_headers),
        "request_content_type": request.headers.get("content-type"),
        "response_content_type": response.headers.get("content-type") if response else None,
        "status_code": status_code,
        "response_size": len(response.raw_content or b"") if response else None,
        "request_size": len(request.raw_content or b""),
        "has_authorization": int(flags["has_authorization"]),
        "has_cookie": int(flags["has_cookie"]),
        "has_sensitive_headers": int(flags["has_sensitive_headers"]),
        "body_field_names_json": json_dumps(bnames),
        "tags_json": json_dumps(classify_tags(host, method, status_code, qnames, bnames)),
        "raw_flow_file": str(flow_file),
        "indexed_at": time.time(),
        "_query_names": qnames,
        "_body_field_names": bnames,
    }


def request_packet_record(flow: Any, flow_uid: str) -> dict[str, Any] | None:
    request = getattr(flow, "request", None)
    if request is None:
        return None
    headers = [
        {"name": str(name), "value": str(value)}
        for name, value in request.headers.items(multi=True)
    ]
    return {
        "flow_uid": flow_uid,
        "method": str(request.method or ""),
        "scheme": str(request.scheme or ""),
        "host": str(request.host or ""),
        "port": request.port,
        "path": str(request.path or ""),
        "full_url": str(request.pretty_url or ""),
        "http_version": str(getattr(request, "http_version", "") or ""),
        "headers_json": json_dumps(headers),
        "body": request.raw_content or b"",
        "captured_at": request.timestamp_start,
        "indexed_at": time.time(),
    }


def upsert_request(conn: sqlite3.Connection, record: dict[str, Any]) -> int:
    columns = [
        key for key in record.keys()
        if not key.startswith("_")
    ]
    placeholders = ",".join("?" for _ in columns)
    updates = ",".join(f"{column}=excluded.{column}" for column in columns if column != "flow_uid")
    # A retained packet belongs to the old capture, not merely its flow UID.
    # Invalidate it before replacing that association; a full index writes a
    # fresh packet in the same transaction. IS NOT also handles legacy NULLs.
    conn.execute(
        """DELETE FROM request_packets WHERE request_id IN (
             SELECT id FROM requests WHERE flow_uid=?
             AND (capture_dev IS NOT ? OR capture_ino IS NOT ?))""",
        (record["flow_uid"], record.get("capture_dev"), record.get("capture_ino")),
    )
    conn.execute(
        f"""
        INSERT INTO requests ({",".join(columns)})
        VALUES ({placeholders})
        ON CONFLICT(flow_uid) DO UPDATE SET {updates}
        """,
        [record[column] for column in columns],
    )
    row = conn.execute("SELECT id FROM requests WHERE flow_uid=?", (record["flow_uid"],)).fetchone()
    request_id = int(row["id"])
    conn.execute("DELETE FROM params WHERE request_id=?", (request_id,))
    for name in record["_query_names"]:
        conn.execute(
            "INSERT OR IGNORE INTO params(request_id, location, name) VALUES (?, 'query', ?)",
            (request_id, name),
        )
    for name in record["_body_field_names"]:
        conn.execute(
            "INSERT OR IGNORE INTO params(request_id, location, name) VALUES (?, 'body', ?)",
            (request_id, name),
        )
    return request_id


def upsert_request_packet(conn: sqlite3.Connection, request_id: int, packet: dict[str, Any]) -> None:
    conn.execute(
        """
        INSERT INTO request_packets(
            request_id, flow_uid, method, scheme, host, port, path, full_url,
            http_version, headers_json, body, captured_at, indexed_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(flow_uid) DO UPDATE SET
          request_id=excluded.request_id,
          method=excluded.method,
          scheme=excluded.scheme,
          host=excluded.host,
          port=excluded.port,
          path=excluded.path,
          full_url=excluded.full_url,
          http_version=excluded.http_version,
          headers_json=excluded.headers_json,
          body=excluded.body,
          captured_at=excluded.captured_at,
          indexed_at=excluded.indexed_at
        """,
        (
            request_id,
            packet["flow_uid"],
            packet["method"],
            packet["scheme"],
            packet["host"],
            packet["port"],
            packet["path"],
            packet["full_url"],
            packet["http_version"],
            packet["headers_json"],
            packet["body"],
            packet["captured_at"],
            packet["indexed_at"],
        ),
    )


def read_lane_state(root: Path, lane: str) -> dict[str, Any]:
    path = root / lane / "state.json"
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}


def metadata_from_args(args: argparse.Namespace, lane_state: dict[str, Any]) -> dict[str, Any]:
    proxy_server = getattr(args, "proxy_server", None) or lane_state.get("proxy_server")
    proxy_host = getattr(args, "proxy_host", None) or lane_state.get("proxy_host")
    proxy_port = getattr(args, "proxy_port", None) or lane_state.get("proxy_port")
    if proxy_server and (not proxy_host or proxy_port is None):
        match = re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://([^/:]+):(\d+)", str(proxy_server))
        if match:
            proxy_host = proxy_host or match.group(1)
            proxy_port = proxy_port if proxy_port is not None else int(match.group(2))
    return {
        "run_id": getattr(args, "run_id", None) or lane_state.get("run_id"),
        "agent_id": getattr(args, "agent_id", None) or lane_state.get("agent_id"),
        "account_label": (
            getattr(args, "account_label", None)
            or lane_state.get("account_label")
            or lane_state.get("account")
        ),
        "runtime_host": getattr(args, "runtime_host", None) or lane_state.get("runtime_host"),
        "proxy_host": proxy_host,
        "proxy_port": int(proxy_port) if proxy_port is not None else None,
        'transport': ((getattr(args, 'transport', None) if getattr(args, 'transport', None) is not None else lane_state.get('transport') if lane_state.get('transport') is not None else 'browser') if getattr(args, 'lane', None) == 'hoster-default-8080' else getattr(args, 'transport', None) or lane_state.get('transport') or (None if getattr(args, 'receipt_metadata', False) else 'browser')),
        "browser_profile_id": (
            getattr(args, "browser_profile_id", None)
            or lane_state.get("browser_profile_id")
            or lane_state.get("profile_dir")
        ),
        "session_source": getattr(args, "session_source", None) or lane_state.get("session_source"),
        "proxy_server": proxy_server,
    }


def index_lane(args: argparse.Namespace) -> dict[str, Any]:
    scrub_user_site_for_mitmproxy()
    from mitmproxy.io import FlowReader

    root = Path(args.lane_root).expanduser()
    lane_state = read_lane_state(root, args.lane)
    source_path = args.flow_file or lane_state.get("flow_file")
    flow_file = Path(source_path).expanduser() if source_path else None
    flow_fd = getattr(args, 'flow_fd', None)
    if flow_fd is not None and flow_file is not None:
        flow_file = Path(os.path.abspath(flow_file))  # Persistent logical path, never /proc/self/fd.
    if flow_file is None or (flow_fd is None and not flow_file.is_file()):
        return {"status": "missing-flow-file", "flow_file": str(flow_file) if flow_file else "", "lane": args.lane}
    resolved_flow = getattr(args, 'flow_resolved', None) or str(flow_file if flow_fd is not None else flow_file.resolve())

    program = args.program or lane_state.get("program")
    task = args.task or lane_state.get("task")
    metadata = metadata_from_args(args, lane_state)
    db_path = Path(args.db).expanduser()
    indexed = 0
    skipped = 0
    with connect(db_path) as conn:
        init_db(conn)
        conn.execute("BEGIN IMMEDIATE")
        logical_lane = lane_state.get('lane')
        if lane_state.get('index_lane') == args.lane and isinstance(logical_lane, str) and logical_lane:
            conn.execute('INSERT OR IGNORE INTO capture_lane_aliases(generation_lane, logical_lane) VALUES (?, ?)',
                         (args.lane, logical_lane))
            mapped = conn.execute('SELECT logical_lane FROM capture_lane_aliases WHERE generation_lane=?',
                                  (args.lane,)).fetchone()
            if mapped[0] != logical_lane:
                raise ValueError('capture generation is already associated with another lane')
        now = time.time()
        prior = conn.execute("SELECT * FROM lanes WHERE lane=?", (args.lane,)).fetchone()
        # A lane name and even a reused file path do not identify its owner.
        # Missing owner components make the old/new capture ambiguous.
        identity = {"program": program, "agent_id": metadata["agent_id"], "run_id": metadata["run_id"]}
        same_capture = bool(
            prior and prior["flow_file"]
            and Path(prior["flow_file"]).is_absolute()
            and (str(Path(prior["flow_file"]).expanduser()) if flow_fd is not None
                 else str(Path(prior["flow_file"]).expanduser().resolve())) == resolved_flow
            and all(value and prior[key] == value for key, value in identity.items())
        )
        if same_capture:
            for key in ("runtime_host", "browser_profile_id", "session_source"):
                if metadata[key] is None:
                    metadata[key] = prior[key]
        note = prior["note"] if same_capture and args.note is None else args.note
        conn.execute(
            """
            INSERT INTO lanes(lane, program, task, account, profile_dir, proxy_server, flow_file, raw_dir, first_indexed_at, last_indexed_at, note)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(lane) DO UPDATE SET
              program=excluded.program,
              task=excluded.task,
              account=excluded.account,
              profile_dir=excluded.profile_dir,
              proxy_server=excluded.proxy_server,
              flow_file=excluded.flow_file,
              raw_dir=excluded.raw_dir,
              last_indexed_at=excluded.last_indexed_at,
              note=excluded.note
            """,
            (
                args.lane,
                program,
                task,
                metadata.get("account_label"),
                lane_state.get("profile_dir"),
                metadata.get("proxy_server"),
                resolved_flow,
                str(flow_file.parent),
                now,
                now,
                note,
            ),
        )
        conn.execute(
            """
            UPDATE lanes
            SET run_id=?, agent_id=?, runtime_host=?, proxy_host=?, proxy_port=?,
                transport=?, account_label=?, browser_profile_id=?, session_source=?
            WHERE lane=?
            """,
            (
                metadata.get("run_id"),
                metadata.get("agent_id"),
                metadata.get("runtime_host"),
                metadata.get("proxy_host"),
                metadata.get("proxy_port"),
                metadata.get("transport"),
                metadata.get("account_label"),
                metadata.get("browser_profile_id"),
                metadata.get("session_source"),
                args.lane,
            ),
        )
        with (os.fdopen(os.dup(flow_fd), 'rb') if flow_fd is not None else flow_file.open("rb")) as handle:
            capture = os.fstat(handle.fileno())
            # Only descriptor-based indexing has an established capture identity.
            identity = ((capture.st_dev, capture.st_ino, filesystem_id(handle.fileno())) if flow_fd is not None
                        else (None, None, None))
            conn.execute('UPDATE lanes SET capture_dev=?, capture_ino=?, capture_fs=? WHERE lane=?', (*identity, args.lane))
            reader = FlowReader(handle)
            for flow in reader.stream():
                record = flow_record(flow, args.lane, program, task, flow_file, metadata)
                if not record:
                    skipped += 1
                    continue
                record['capture_dev'], record['capture_ino'], record['capture_fs'] = identity
                request_id = upsert_request(conn, record)
                if args.store_full_requests:
                    packet = request_packet_record(flow, record["flow_uid"])
                    if packet:
                        upsert_request_packet(conn, request_id, packet)
                indexed += 1
        conn.execute(
            "UPDATE lanes SET request_count=(SELECT COUNT(*) FROM requests WHERE lane=?) WHERE lane=?",
            (args.lane, args.lane),
        )
        conn.commit()
    return {
        "status": "indexed",
        "lane": args.lane,
        "program": program,
        "task": task,
        "db": str(db_path),
        "flow_file": str(flow_file),
        "indexed": indexed,
        "skipped": skipped,
    }


def one_more(limit: int) -> int:
    """SQL limit that shows whether rows were left out; a negative limit means all of them."""
    return limit + 1 if limit >= 0 else -1


def cut(rows: list[Any], limit: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """The first ``limit`` rows of a listing that asked for one more, and a note when that one existed."""
    if limit < 0 or len(rows) <= limit:
        return [dict(row) for row in rows], {}
    note = f"showing the newest {limit}; more match, raise --limit or narrow the filters"
    return [dict(row) for row in rows[:limit]], {"more": True, "note": note}


def query_requests(args: argparse.Namespace) -> dict[str, Any]:
    db_path = Path(args.db).expanduser()
    if not db_path.exists():
        return {"status": "missing-db", "db": str(db_path), "rows": []}
    clauses = []
    values: list[Any] = []
    if args.program:
        clauses.append("program = ?")
        values.append(args.program)
    if args.lane:
        # Old databases have no alias table; keep their read-only query path.
        with connect(db_path, read_only=True) as conn:
            aliases = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='capture_lane_aliases'").fetchone()
        if aliases:
            clauses.append("(lane = ? OR lane IN (SELECT generation_lane FROM capture_lane_aliases WHERE logical_lane = ?))")
            values.extend((args.lane, args.lane))
        else:
            clauses.append("lane = ?")
            values.append(args.lane)
    if args.run_id:
        clauses.append("run_id = ?")
        values.append(args.run_id)
    if args.agent_id:
        clauses.append("agent_id = ?")
        values.append(args.agent_id)
    if args.account_label:
        clauses.append("account_label = ?")
        values.append(args.account_label)
    if args.host:
        clauses.append("host LIKE ?")
        values.append(args.host)
    if args.method:
        clauses.append("method = ?")
        values.append(args.method.upper())
    if args.path:
        clauses.append("path_key LIKE ?")
        values.append(args.path)
    if args.param:
        clauses.append("id IN (SELECT request_id FROM params WHERE name = ?)")
        values.append(args.param)
    if args.no_background:
        clauses.append("tags_json NOT LIKE ?")
        values.append("%browser-background%")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT id, flow_uid, lane, program, task, method, scheme, host, port, path_key, status_code,
               response_content_type, response_size, has_authorization, has_cookie,
               run_id, agent_id, account_label, runtime_host, proxy_host, proxy_port,
               transport, browser_profile_id, session_source,
               query_names_json, body_field_names_json, tags_json, raw_flow_file
        FROM requests
        {where}
        ORDER BY ts_start DESC
        LIMIT ?
    """
    values.append(one_more(args.limit))
    with connect(db_path, read_only=True) as conn:
        columns = {r['name'] for r in conn.execute('PRAGMA table_info(requests)')}
        if {'capture_dev', 'capture_ino'} <= columns:
            sql = sql.replace('tags_json, raw_flow_file', 'tags_json, raw_flow_file, capture_dev, capture_ino')
        rows, more = cut(conn.execute(sql, values).fetchall(), args.limit)
    for row in rows:
        dev, ino = row.pop('capture_dev', None), row.pop('capture_ino', None)
        row['capture_identity'] = 'recorded-not-checked' if dev is not None and ino is not None else 'unavailable-legacy'
        for key in ("query_names_json", "body_field_names_json", "tags_json"):
            row[key.removesuffix("_json")] = json.loads(row.pop(key))
    return {"status": "ok", "db": str(db_path), "count": len(rows), "rows": rows, **more}


def lane_summary(args: argparse.Namespace) -> dict[str, Any]:
    db_path = Path(args.db).expanduser()
    if not db_path.exists():
        return {"status": "missing-db", "db": str(db_path), "lanes": []}
    with connect(db_path, read_only=True) as conn:
        rows = conn.execute(
            """
            SELECT lane, program, task, run_id, agent_id, account_label, proxy_server,
                   proxy_host, proxy_port, transport, browser_profile_id, session_source,
                   flow_file, request_count, last_indexed_at
            FROM lanes
            ORDER BY last_indexed_at DESC
            LIMIT ?
            """,
            (one_more(args.limit),),
        ).fetchall()
    lanes, more = cut(rows, args.limit)
    return {"status": "ok", "db": str(db_path), "lanes": lanes, **more}


def active_lease_where(now: float) -> str:
    return "status = 'active' AND (expires_at IS NULL OR expires_at > ?)"


def lease_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row else None


PROVISIONER_STATE_DEFAULT = "~/.local/state/ghost/browser-profile-leases/browser_provisioner.sqlite"


def port_listening(port: int) -> bool:
    """A loopback listener answers on this port (whoever owns it)."""
    with socket.socket() as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def lane_process_alive(lane: str) -> bool:
    """The standalone lane's recorded mitmdump process still exists (or is unknown)."""
    pid = read_lane_state(DEFAULT_LANE_ROOT, lane).get("pid")
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def task_proxy_ports() -> set[int] | None:
    """Ports the browser provisioner reserves for task MITM lanes; None if unreadable.

    The two allocators keep separate stores, so each must consult the other's
    reservations (and the socket) before handing out a port.
    """
    path = Path(os.environ.get("BROWSER_PROVISIONER_STATE", PROVISIONER_STATE_DEFAULT)).expanduser()
    if not path.exists():
        return set()
    try:
        with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)) as conn:
            if not conn.execute("SELECT 1 FROM sqlite_master WHERE name='task_proxies'").fetchone():
                return set()
            return {row[0] for row in conn.execute("SELECT port FROM task_proxies")}
    except sqlite3.Error:
        return None


def lease_acquire(args: argparse.Namespace) -> dict[str, Any]:
    db_path = Path(args.db).expanduser()
    if args.port and TASK_PROXY_OVERFLOW_PORT_MIN <= args.port <= TASK_PROXY_OVERFLOW_PORT_MAX:
        return {"status": "task-port-reserved", "db": str(db_path), "proxy_port": args.port}
    now = time.time()
    expires_at = now + args.ttl_seconds if args.ttl_seconds else None
    proxy_host = args.proxy_host
    requested_ports = [args.port] if args.port else list(range(args.port_min, args.port_max + 1))
    task_ports = task_proxy_ports()
    if task_ports is None:
        return {"status": "task-proxy-state-unavailable", "db": str(db_path),
                "detail": "browser provisioner task-proxy reservations are unreadable; refusing to guess"}
    skipped: dict[int, str] = {}
    reclaimed: list[dict[str, Any]] = []
    with connect(db_path) as conn:
        init_db(conn)
        conn.execute("BEGIN IMMEDIATE")
        for port in requested_ports:
            if TASK_PROXY_OVERFLOW_PORT_MIN <= port <= TASK_PROXY_OVERFLOW_PORT_MAX:
                continue
            if port in task_ports:
                skipped[port] = "task-proxy-reserved"
                continue
            # All retained rows occupy the schema's unconditional unique keys,
            # even if their status or TTL no longer makes them active.
            occupied = conn.execute(
                "SELECT * FROM proxy_leases WHERE proxy_port=?",
                (port,),
            ).fetchone()
            if occupied:
                lapsed = occupied["status"] != "active" or (
                    occupied["expires_at"] is not None and occupied["expires_at"] <= now)
                if not lapsed:
                    skipped[port] = "leased"
                    continue
                if port_listening(port) or lane_process_alive(occupied["lane"]):
                    # An expired row whose port answers, or whose lane process
                    # lives, may still be its own lane: never reclaim it.
                    skipped[port] = "lapsed-lease-still-live"
                    continue
                # Expired and nothing listening: reclaim inside this transaction.
                conn.execute("DELETE FROM proxy_leases WHERE lease_id=?", (occupied["lease_id"],))
                reclaimed.append(lease_row(occupied))
            elif port_listening(port):
                skipped[port] = "listener-present"
                continue
            lane = args.lane or f"{sanitize_lease_part(args.agent_id or 'agent')}-{int(now)}-{port}"
            lease_id = args.lease_id or lane
            existing = conn.execute(
                "SELECT * FROM proxy_leases WHERE lease_id=? OR lane=?",
                (lease_id, lane),
            ).fetchone()
            if existing:
                conn.rollback()
                return {"status": "lease-unavailable", "db": str(db_path), "lease": lease_row(existing)}
            proxy_server = args.proxy_server or f"http://{proxy_host}:{port}"
            conn.execute(
                """
                INSERT INTO proxy_leases(
                    lease_id, lane, proxy_host, proxy_port, proxy_server, agent_id,
                    run_id, program, task, account_label, runtime_host, status,
                    started_at, expires_at, updated_at, note
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                """,
                (
                    lease_id,
                    lane,
                    proxy_host,
                    port,
                    proxy_server,
                    args.agent_id,
                    args.run_id,
                    args.program,
                    args.task,
                    args.account_label,
                    args.runtime_host,
                    now,
                    expires_at,
                    now,
                    args.note,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM proxy_leases WHERE lease_id=?", (lease_id,)).fetchone()
            return {"status": "leased", "db": str(db_path), "lease": lease_row(row),
                    **({"reclaimed": reclaimed} if reclaimed else {})}
        conn.rollback()
    return {
        "status": "no-free-port",
        "db": str(db_path),
        "proxy_host": proxy_host,
        "port_min": args.port_min,
        "port_max": args.port_max,
        "skipped": {str(port): reason for port, reason in sorted(skipped.items())},
    }


def lease_list(args: argparse.Namespace) -> dict[str, Any]:
    db_path = Path(args.db).expanduser()
    now = time.time()
    with connect(db_path) as conn:
        init_db(conn)
        clauses = []
        values: list[Any] = []
        if args.active:
            clauses.append(active_lease_where(now))
            values.append(now)
        if args.agent_id:
            clauses.append("agent_id = ?")
            values.append(args.agent_id)
        if args.account_label:
            clauses.append("account_label = ?")
            values.append(args.account_label)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = conn.execute(
            f"SELECT * FROM proxy_leases {where} ORDER BY started_at DESC LIMIT ?",
            (*values, one_more(args.limit)),
        ).fetchall()
    leases, more = cut(rows, args.limit)
    return {"status": "ok", "db": str(db_path), "leases": leases, **more}


def lease_release(args: argparse.Namespace) -> dict[str, Any]:
    db_path = Path(args.db).expanduser()
    selectors = []
    values: list[Any] = []
    if args.lease_id:
        selectors.append("lease_id = ?")
        values.append(args.lease_id)
    if args.lane:
        selectors.append("lane = ?")
        values.append(args.lane)
    if args.port:
        selectors.append("proxy_port = ?")
        values.append(args.port)
    if not selectors:
        return {"status": "missing-selector", "db": str(db_path)}
    where = " OR ".join(selectors)
    with connect(db_path) as conn:
        init_db(conn)
        conn.execute("BEGIN IMMEDIATE")
        rows = [dict(row) for row in conn.execute(f"SELECT * FROM proxy_leases WHERE {where}", values).fetchall()]
        # Ports and lane names are reused once a lease lapses, so the caller may
        # be naming a lease that somebody else holds by now.
        foreign = [row for row in rows if (row["agent_id"] and row["agent_id"] != args.agent_id)
                   or (args.run_id and row["run_id"] and row["run_id"] != args.run_id)]
        if not rows or foreign:
            conn.rollback()
        else:
            conn.execute(f"DELETE FROM proxy_leases WHERE {where}", values)
            conn.commit()
    if not rows:
        return {"status": "not-found", "db": str(db_path), "count": 0,
                "detail": "no lease matches; `leases` lists the ones that exist"}
    if foreign:
        owner = foreign[0]
        return {"status": "not-owner", "db": str(db_path), "lease": owner,
                "detail": f"port {owner['proxy_port']} is leased to agent {owner['agent_id']}, run {owner['run_id']}. "
                          "Repeat with that --agent-id if it is yours. Otherwise leave it: an expired lease is "
                          "reclaimed by the next lease-acquire once nothing uses the port"}
    return {"status": "released", "db": str(db_path), "count": len(rows), "released": rows}


def sanitize_lease_part(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip()).strip(".-")
    return cleaned or "agent"


def prune(args: argparse.Namespace) -> dict[str, Any]:
    """Drop requests captured before a date, whenever they were indexed. Only --apply deletes; there is no undo."""
    db_path = Path(args.db).expanduser()
    if not db_path.exists():
        return {"status": "missing-db", "db": str(db_path)}
    cutoff = args.before.timestamp()
    captured = "COALESCE(NULLIF(ts_start, 0), indexed_at)"     # no capture time isn't an old one
    removed, lanes, last = 0, set(), 0
    with closing(connect(db_path, read_only=not args.apply)) as conn:
        conn.execute("PRAGMA busy_timeout=60000")       # captures are indexed while this runs
        conn.execute("PRAGMA foreign_keys=ON")          # a request takes its packet and parameters with it
        while True:
            # A block of ids at a time: memory and the write-ahead log stay small, and indexing gets its turn.
            block = conn.execute(f"SELECT id, lane, {captured} AS at FROM requests WHERE id > ? ORDER BY id LIMIT 5000", (last,)).fetchall()
            if not block:
                break
            last = block[-1]["id"]
            old = [row for row in block if row["at"] is not None and row["at"] < cutoff]
            removed += len(old)
            lanes.update(row["lane"] for row in old)
            if args.apply and old:
                conn.executemany("DELETE FROM requests WHERE id = ?", [(row["id"],) for row in old])
                conn.commit()
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        # A lane with no index time yet may be brand new, so it stays.
        empty = [row["lane"] for row in conn.execute("SELECT lane FROM lanes WHERE last_indexed_at < ?", (cutoff,))]
        if args.apply:
            for lane in lanes:
                conn.execute("UPDATE lanes SET request_count = (SELECT count(*) FROM requests WHERE lane = ?1) WHERE lane = ?1", (lane,))
            conn.executemany("DELETE FROM lanes WHERE lane = ?1 AND NOT EXISTS (SELECT 1 FROM requests WHERE lane = ?1)", [(lane,) for lane in empty])
            conn.commit()
    return {"status": "pruned" if args.apply else "would-prune", "db": str(db_path), "before": args.before.strftime("%Y-%m-%d"),
            "requests": removed, "lane_count": len(lanes),
            "detail": f"{removed} requests in {len(lanes)} lanes were captured before {args.before:%Y-%m-%d}. "
                      + ("They are gone. The file keeps its size and new captures fill the space; only a VACUUM shrinks it, "
                         "and that needs as much free disk as the file." if args.apply else "Nothing was deleted; add --apply to do it.")}


def export_request_packet(args: argparse.Namespace) -> dict[str, Any]:
    db_path = Path(args.db).expanduser()
    if not db_path.exists():
        return {"status": "missing-db", "db": str(db_path)}
    if not args.output and not args.allow_sensitive_stdout:
        return {
            "status": "missing-output",
            "db": str(db_path),
            "message": "Refusing to print a full request packet without --allow-sensitive-stdout.",
        }
    clauses = []
    values: list[Any] = []
    if args.id is not None:
        clauses.append("p.request_id = ?")
        values.append(args.id)
    if args.flow_uid:
        clauses.append("p.flow_uid = ?")
        values.append(args.flow_uid)
    if not clauses:
        return {"status": "missing-selector", "db": str(db_path)}
    with connect(db_path, read_only=True) as conn:
        columns = {r['name'] for r in conn.execute('PRAGMA table_info(requests)')}
        identity_sql = ('r.capture_dev, r.capture_ino, r.raw_flow_file' if {'capture_dev', 'capture_ino'} <= columns
                        else 'NULL AS capture_dev, NULL AS capture_ino, r.raw_flow_file')
        identity_sql += ', r.capture_fs' if 'capture_fs' in columns else ', NULL AS capture_fs'
        row = conn.execute(
            f"""
            SELECT p.*, r.lane, r.program, r.task, {identity_sql}
            FROM request_packets p
            JOIN requests r ON r.id = p.request_id
            WHERE {' AND '.join(clauses)}
            LIMIT 1
            """,
            values,
        ).fetchone()
    if not row:
        return {"status": "not-found", "db": str(db_path)}
    packet = dict(row)
    device, inode, filesystem = (packet.pop(name) for name in ('capture_dev', 'capture_ino', 'capture_fs'))
    path = packet.pop('raw_flow_file')
    identity = (device, inode)
    if identity != (None, None):
        identity = (current_device(path, device, filesystem), inode)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            try:
                details = os.fstat(fd)
                if not stat.S_ISREG(details.st_mode) or (details.st_dev, details.st_ino) != identity:
                    raise OSError('capture identity changed')
            finally:
                os.close(fd)
        except (OSError, TypeError, ValueError):
            return {'status': 'capture-unavailable', 'db': str(db_path)}
    packet['capture_identity'] = 'verified' if identity != (None, None) else 'unavailable-legacy'
    body = packet.pop("body") or b""
    packet["headers"] = json.loads(packet.pop("headers_json"))
    packet["body_base64"] = base64.b64encode(body).decode("ascii")
    packet["body_size"] = len(body)
    packet["warning"] = "This packet may contain cookies, bearer tokens, CSRF tokens, API keys, or request body secrets. Do not paste it into prompts or chat."
    rendered = json.dumps(packet, indent=2, sort_keys=True) + "\n"
    if args.output:
        output = Path(args.output).expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered)
        return {"status": "exported", "db": str(db_path), "output": str(output), "request_id": packet["request_id"], "capture_identity": packet['capture_identity']}
    print(rendered, end="")
    return {"status": "printed", "db": str(db_path), "request_id": packet["request_id"], "capture_identity": packet['capture_identity']}


def parse_args() -> argparse.Namespace:
    sys.path.append(str(Path(__file__).resolve().parents[3]))
    from agents.cli_parser import AgentParser, options_anywhere
    parser = AgentParser(description="Index, query, and export local mitmproxy lane data.")
    parser.add_argument("--db", default=str(DEFAULT_STORE), help="SQLite proxy store path.")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="Initialize the proxy store.")
    init.set_defaults(func=lambda args: (init_db(connect(Path(args.db).expanduser())) or {"status": "initialized", "db": args.db}))

    index = sub.add_parser("index-lane", help="Index one mitmproxy lane flow file.")
    index.add_argument("--lane", required=True)
    index.add_argument("--lane-root", default=str(DEFAULT_LANE_ROOT))
    index.add_argument("--flow-file")
    index.add_argument("--flow-fd", type=int, help=argparse.SUPPRESS)
    index.add_argument("--program")
    index.add_argument("--task")
    index.add_argument("--run-id")
    index.add_argument("--agent-id")
    index.add_argument("--account-label")
    index.add_argument("--runtime-host")
    index.add_argument("--proxy-host")
    index.add_argument("--proxy-port", type=int)
    index.add_argument("--proxy-server")
    index.add_argument('--transport', default=argparse.SUPPRESS)
    index.add_argument('--receipt-metadata', action='store_true', help=argparse.SUPPRESS)
    index.add_argument('--flow-resolved', help=argparse.SUPPRESS)
    index.add_argument("--browser-profile-id")
    index.add_argument("--session-source")
    index.add_argument("--note")
    index.add_argument(
        "--no-full-requests",
        dest="store_full_requests",
        action="store_false",
        help="Only index sanitized metadata; do not store replay packets.",
    )
    index.set_defaults(func=index_lane, store_full_requests=True)

    query = sub.add_parser("query", help="Query sanitized request summaries.")
    query.add_argument("--program")
    query.add_argument("--lane")
    query.add_argument("--run-id")
    query.add_argument("--agent-id")
    query.add_argument("--account-label")
    query.add_argument("--host", help="SQL LIKE pattern, e.g. %%.example.com")
    query.add_argument("--method")
    query.add_argument("--path", help="SQL LIKE pattern for path, e.g. /api/%%")
    query.add_argument("--param")
    query.add_argument("--no-background", action="store_true")
    query.add_argument("--limit", type=int, default=25)
    query.set_defaults(func=query_requests)

    lanes = sub.add_parser("lanes", help="List indexed lanes.")
    lanes.add_argument("--limit", type=int, default=25)
    lanes.set_defaults(func=lane_summary)

    leases = sub.add_parser("leases", help="List active or historical proxy leases.")
    leases.add_argument("--active", action="store_true", help="Only show active, non-expired leases.")
    leases.add_argument("--agent-id")
    leases.add_argument("--account-label")
    leases.add_argument("--limit", type=int, default=25)
    leases.set_defaults(func=lease_list)

    acquire = sub.add_parser("lease-acquire", help="Acquire an active proxy lane lease.")
    acquire.add_argument("--lease-id")
    acquire.add_argument("--lane")
    acquire.add_argument("--proxy-host", default=DEFAULT_PROXY_HOST)
    acquire.add_argument("--proxy-server")
    acquire.add_argument("--port", type=int)
    acquire.add_argument("--port-min", type=int, default=DEFAULT_AGENT_PORT_MIN)
    acquire.add_argument("--port-max", type=int, default=DEFAULT_AGENT_PORT_MAX)
    acquire.add_argument("--agent-id")
    acquire.add_argument("--run-id")
    acquire.add_argument("--program")
    acquire.add_argument("--task")
    acquire.add_argument("--account-label")
    acquire.add_argument("--runtime-host")
    acquire.add_argument("--ttl-seconds", type=int, default=6 * 60 * 60)
    acquire.add_argument("--note")
    acquire.set_defaults(func=lease_acquire)

    release = sub.add_parser("lease-release", help="Release an active proxy lane lease.")
    selector = release.add_mutually_exclusive_group(required=True)
    selector.add_argument("--lease-id")
    selector.add_argument("--lane")
    selector.add_argument("--port", type=int)
    release.add_argument("--agent-id", help="Agent that holds the lease; required when the lease records one.")
    release.add_argument("--run-id", help="Also require this run, for an agent ID used by several runs.")
    release.set_defaults(func=lease_release)

    old = sub.add_parser("prune", help="Delete requests captured before a date. Says what it would delete unless --apply is given.")
    old.add_argument("--before", required=True, metavar="YYYY-MM-DD",
                     type=lambda text: datetime.strptime(text, "%Y-%m-%d").astimezone(), help="Keep this day and everything after it.")
    old.add_argument("--apply", action="store_true", help="Delete them. This can't be undone.")
    old.set_defaults(func=prune)

    export = sub.add_parser("export-request", help="Export one full captured request packet for local replay.")
    selector = export.add_mutually_exclusive_group(required=True)
    selector.add_argument("--id", type=int, help="Request id from the sanitized query output.")
    selector.add_argument("--flow-uid", help="Flow uid from the sanitized query output.")
    export.add_argument("--output", help="Write JSON packet to this local file.")
    export.add_argument(
        "--allow-sensitive-stdout",
        action="store_true",
        help="Explicitly allow printing the full request packet to stdout.",
    )
    export.set_defaults(func=export_request_packet)

    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    options_anywhere(parser)
    args = parser.parse_args()
    if args.func is index_lane and not hasattr(args, 'transport'):
        args.transport = None if args.lane == 'hoster-default-8080' or args.receipt_metadata else 'browser'
    return args


def main() -> int:
    args = parse_args()
    result = args.func(args)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"{result.get('status')}: {result.get('db', '')}")
        if result.get("lease"):
            print(json.dumps(result["lease"], sort_keys=True))
        for row in result.get("rows", result.get("lanes", result.get("leases", []))):
            print(json.dumps(row, sort_keys=True))
        if result.get("more"):
            print(result["note"], file=sys.stderr)
        if result.get("detail"):
            print(result["detail"], file=sys.stderr)
    return 0 if result.get("status") not in {"missing-flow-file", "missing-db", "missing-output", "missing-selector", "not-found", "not-owner", "task-port-reserved", "task-proxy-state-unavailable", "no-free-port", "lease-unavailable", "capture-unavailable"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
