from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import sqlite3
import stat
import subprocess
import sys
import types
from argparse import Namespace
from datetime import datetime
from pathlib import Path

import pytest


def load_proxy_store():
    root = Path(__file__).resolve().parents[1]
    script = root / "skills" / "chromium-test" / "scripts" / "proxy_store.py"
    spec = importlib.util.spec_from_file_location("proxy_store", script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def quiet_lease_host(module, listening=()):
    """Answer the allocator's socket and task-reservation probes without the host."""
    module.port_listening = lambda port: port in listening
    module.task_proxy_ports = lambda: set()
    module.lane_process_alive = lambda lane: False
    return module


def test_connect_creates_and_repairs_private_default_store(tmp_path, monkeypatch):
    module = load_proxy_store()
    db = tmp_path / "proxy-store" / "proxy.sqlite"
    monkeypatch.setattr(module, "DEFAULT_STORE", db)
    previous_umask = os.umask(0o022)
    try:
        with module.connect(db) as conn:
            module.init_db(conn)
        assert stat.S_IMODE(db.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(db.stat().st_mode) == 0o600

        os.chmod(db.parent, 0o755)
        os.chmod(db, 0o644)
        with module.connect(db) as conn:
            assert conn.execute("SELECT 1").fetchone()[0] == 1
        assert stat.S_IMODE(db.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(db.stat().st_mode) == 0o600
    finally:
        os.umask(previous_umask)


def test_connect_repairs_existing_sidecars_before_sqlite_opens(tmp_path, monkeypatch):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    with module.connect(db) as conn:
        module.init_db(conn)
    for suffix in ("-wal", "-shm"):
        Path(f"{db}{suffix}").write_bytes(b"fixture")
        os.chmod(f"{db}{suffix}", 0o644)
    original_connect = module.sqlite3.connect

    def checked_connect(path):
        assert all(stat.S_IMODE(Path(f"{db}{suffix}").stat().st_mode) == 0o600
                   for suffix in ("-wal", "-shm"))
        return original_connect(path)

    monkeypatch.setattr(module.sqlite3, "connect", checked_connect)
    with module.connect(db) as conn:
        assert conn.execute("SELECT 1").fetchone()[0] == 1


def test_connect_repairs_read_only_existing_sidecars(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    with module.connect(db) as conn:
        module.init_db(conn)
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db}{suffix}")
        sidecar.write_bytes(b"fixture")
        os.chmod(sidecar, 0o444)

    with module.connect(db, read_only=True) as conn:
        assert conn.execute("SELECT 1").fetchone()[0] == 1
    for suffix in ("-wal", "-shm"):
        assert stat.S_IMODE(Path(f"{db}{suffix}").stat().st_mode) == 0o400


def test_writable_connect_repairs_read_only_existing_sidecars(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    with module.connect(db) as conn:
        module.init_db(conn)
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db}{suffix}")
        sidecar.write_bytes(b"fixture")
        os.chmod(sidecar, 0o444)

    with module.connect(db) as conn:
        assert conn.execute("SELECT 1").fetchone()[0] == 1
    for suffix in ("-wal", "-shm"):
        assert stat.S_IMODE(Path(f"{db}{suffix}").stat().st_mode) == 0o600


def test_connect_keeps_sqlite_created_sidecars_private(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    previous_umask = os.umask(0o022)
    try:
        with module.connect(db) as conn:
            module.init_db(conn)
            conn.execute("INSERT INTO lanes(lane) VALUES ('fixture')")
            conn.commit()
            for suffix in ("-wal", "-shm"):
                sidecar = Path(f"{db}{suffix}")
                assert sidecar.exists()
                assert stat.S_IMODE(sidecar.stat().st_mode) == 0o600
    finally:
        os.umask(previous_umask)


def test_connect_refuses_symlinked_default_directory_without_chmod(tmp_path, monkeypatch):
    module = load_proxy_store()
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o755)
    os.chmod(shared, 0o755)
    dedicated = tmp_path / "proxy-store"
    dedicated.symlink_to(shared, target_is_directory=True)
    db = dedicated / "proxy.sqlite"
    monkeypatch.setattr(module, "DEFAULT_STORE", db)

    with pytest.raises(OSError):
        module.connect(db)
    assert stat.S_IMODE(shared.stat().st_mode) == 0o755
    assert not (shared / "proxy.sqlite").exists()


@pytest.mark.parametrize("mode", [0o770, 0o757])
def test_connect_rejects_attacker_writable_custom_parent(tmp_path, mode):
    module = load_proxy_store()
    parent = tmp_path / "shared"
    parent.mkdir()
    os.chmod(parent, mode)
    db = parent / "proxy.sqlite"

    with pytest.raises(OSError):
        module.connect(db)
    assert not db.exists()
    assert stat.S_IMODE(parent.stat().st_mode) == mode


def test_query_says_when_more_rows_match_than_it_shows(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    with module.connect(db) as conn:
        module.init_db(conn)
        conn.executemany("INSERT INTO requests(flow_uid,lane,indexed_at,ts_start) VALUES (?,'fixture',1,?)",
                         [(f"f{n}", n) for n in range(3)])
        conn.commit()

    def query(limit):
        return module.query_requests(Namespace(
            db=str(db), program=None, lane=None, run_id=None, agent_id=None, account_label=None, host=None,
            method=None, path=None, param=None, no_background=False, limit=limit))

    cut = query(2)
    assert [row["flow_uid"] for row in cut["rows"]] == ["f2", "f1"]
    assert cut["count"] == 2 and cut["more"] and "--limit" in cut["note"]
    for limit in (3, -1):
        assert query(limit)["count"] == 3 and "more" not in query(limit)


def test_query_and_export_read_only_custom_database(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    with module.connect(db) as conn:
        module.init_db(conn)
        conn.execute("INSERT INTO requests(flow_uid,lane,indexed_at) VALUES ('f1','fixture',1)")
        request_id = conn.execute("SELECT id FROM requests").fetchone()[0]
        conn.execute("INSERT INTO request_packets(request_id,flow_uid,method,indexed_at) VALUES (?, 'f1', 'GET', 1)", (request_id,))
        conn.commit()
    os.chmod(db, 0o444)

    query = module.query_requests(Namespace(
        db=str(db), program=None, lane=None, run_id=None, agent_id=None,
        account_label=None, host=None, method=None, path=None, param=None,
        no_background=False, limit=10,
    ))
    export = module.export_request_packet(Namespace(
        db=str(db), id=request_id, flow_uid=None, output=str(tmp_path / "out.json"),
        allow_sensitive_stdout=False,
    ))
    assert query["count"] == 1
    assert export["status"] == "exported"
    assert stat.S_IMODE(db.stat().st_mode) == 0o400


def test_connect_rejects_attacker_writable_ancestor(tmp_path, monkeypatch):
    module = load_proxy_store()
    shared = tmp_path / "shared"
    parent = shared / "private"
    parent.mkdir(parents=True, mode=0o700)
    os.chmod(shared, 0o777)
    db = parent / "proxy.sqlite"
    # Scratch is deliberately private. Model otherwise traversable ancestors
    # so this fixture represents the reviewer's attacker-accessible path.
    private_ancestors = {
        str(path) for path in shared.parents
        if not (stat.S_IMODE(path.stat().st_mode) & 0o011)
    }
    real_fstat = os.fstat

    def publicly_traversable_fstat(fd):
        result = real_fstat(fd)
        if os.readlink(f"/proc/self/fd/{fd}") in private_ancestors:
            return os.stat_result((result.st_mode | 0o055, *result[1:]))
        return result

    with monkeypatch.context() as patcher:
        patcher.setattr(module.os, "fstat", publicly_traversable_fstat)
        with pytest.raises(PermissionError, match="writable"):
            module.connect(db)
    assert not db.exists()


@pytest.mark.parametrize("foreign_component", ["ancestor", "parent"])
def test_connect_refuses_foreign_owned_path_component(tmp_path, monkeypatch, foreign_component):
    module = load_proxy_store()
    ancestor = tmp_path / "foreign"
    parent = ancestor / "private"
    parent.mkdir(parents=True, mode=0o700)
    os.chmod(ancestor, 0o755)
    db = parent / "proxy.sqlite"
    claimed_foreign = ancestor if foreign_component == "ancestor" else parent
    real_fstat = os.fstat

    def foreign_owned_fstat(fd):
        result = real_fstat(fd)
        if os.readlink(f"/proc/self/fd/{fd}") == str(claimed_foreign):
            fields = list(result)
            fields[4] = os.geteuid() + 1
            return os.stat_result(fields)
        return result

    with monkeypatch.context() as patcher:
        patcher.setattr(module.os, "fstat", foreign_owned_fstat)
        with pytest.raises(PermissionError, match="owner"):
            module.connect(db)
    assert not db.exists()


def test_connect_refuses_intermediate_default_symlink_without_chmod(tmp_path, monkeypatch):
    module = load_proxy_store()
    actual = tmp_path / "shared"
    dedicated = actual / "proxy-store"
    dedicated.mkdir(parents=True, mode=0o755)
    os.chmod(dedicated, 0o755)
    alias = tmp_path / "alias"
    alias.symlink_to(actual, target_is_directory=True)
    db = alias / "proxy-store" / "proxy_store.sqlite"
    monkeypatch.setattr(module, "DEFAULT_STORE", db)
    with pytest.raises(OSError):
        module.connect(db)
    assert stat.S_IMODE(dedicated.stat().st_mode) == 0o755
    assert not (dedicated / "proxy_store.sqlite").exists()


def test_init_db_creates_core_tables(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"

    with module.connect(db) as conn:
        module.init_db(conn)
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }

    assert {"lanes", "requests", "params", "request_packets", "proxy_leases"}.issubset(tables)
    with module.connect(db) as conn:
        request_columns = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(requests)").fetchall()
        }
    assert {"run_id", "agent_id", "account_label", "proxy_host", "proxy_port", "transport"}.issubset(
        request_columns
    )


def test_upsert_request_stores_only_sanitized_metadata(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    record = {
        "flow_uid": "flow-1",
        "lane": "lane-a",
        "program": "demo",
        "task": "smoke",
        "ts_start": 1.0,
        "ts_end": 2.0,
        "scheme": "https",
        "host": "example.com",
        "port": 443,
        "method": "POST",
        "path": "/api/item",
        "path_key": "/api/item",
        "url_no_query": "https://example.com/api/item",
        "query_names_json": module.json_dumps(["id", "token"]),
        "request_header_names_json": module.json_dumps(["authorization", "cookie", "content-type"]),
        "response_header_names_json": module.json_dumps(["content-type"]),
        "request_content_type": "application/json",
        "response_content_type": "application/json",
        "status_code": 200,
        "response_size": 42,
        "request_size": 20,
        "has_authorization": 1,
        "has_cookie": 1,
        "has_sensitive_headers": 1,
        "body_field_names_json": module.json_dumps(["name"]),
        "tags_json": module.json_dumps(["stateful-method"]),
        "raw_flow_file": "/tmp/flows.mitm",
        "indexed_at": 3.0,
        "_query_names": ["id", "token"],
        "_body_field_names": ["name"],
    }

    with module.connect(db) as conn:
        module.init_db(conn)
        module.upsert_request(conn, record)
        conn.commit()
        row = conn.execute("SELECT * FROM requests").fetchone()
        params = {
            item["name"]
            for item in conn.execute("SELECT name FROM params").fetchall()
        }

    dumped = " ".join(str(value) for value in dict(row).values())
    assert "secret-value" not in dumped
    assert "Bearer" not in dumped
    assert row["has_authorization"] == 1
    assert row["has_cookie"] == 1
    assert params == {"id", "name", "token"}


def test_full_request_packet_can_be_exported_to_file_without_query_leak(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    output = tmp_path / "packet.json"
    secret_cookie = "session=secret-value"

    with module.connect(db) as conn:
        module.init_db(conn)
        conn.execute(
            """
            INSERT INTO requests(flow_uid,lane,program,method,host,path_key,query_names_json,request_header_names_json,response_header_names_json,body_field_names_json,tags_json,indexed_at,has_cookie)
            VALUES ('f1','lane-a','demo','POST','example.com','/api/item','["id"]','["cookie"]','[]','["name"]','[]',1,1)
            """
        )
        request_id = conn.execute("SELECT id FROM requests").fetchone()["id"]
        module.upsert_request_packet(
            conn,
            request_id,
            {
                "flow_uid": "f1",
                "method": "POST",
                "scheme": "https",
                "host": "example.com",
                "port": 443,
                "path": "/api/item?id=123",
                "full_url": "https://example.com/api/item?id=123",
                "http_version": "HTTP/2.0",
                "headers_json": module.json_dumps([
                    {"name": "Cookie", "value": secret_cookie},
                    {"name": "Content-Type", "value": "application/json"},
                ]),
                "body": b'{"name":"private"}',
                "captured_at": 1.0,
                "indexed_at": 2.0,
            },
        )
        conn.commit()

    query_args = type(
        "Args",
        (),
        {
            "db": str(db),
            "program": "demo",
            "lane": None,
            "run_id": None,
            "agent_id": None,
            "account_label": None,
            "host": None,
            "method": "POST",
            "path": None,
            "param": None,
            "no_background": False,
            "limit": 10,
        },
    )()
    query_result = module.query_requests(query_args)
    dumped_query = str(query_result)
    assert secret_cookie not in dumped_query
    assert "private" not in dumped_query
    assert query_result["rows"][0]["id"] == request_id

    export_args = type(
        "Args",
        (),
        {
            "db": str(db),
            "id": request_id,
            "flow_uid": None,
            "output": str(output),
            "allow_sensitive_stdout": False,
        },
    )()
    export_result = module.export_request_packet(export_args)

    assert export_result["status"] == "exported"
    packet = output.read_text()
    assert secret_cookie in packet
    assert "eyJuYW1lIjoicHJpdmF0ZSJ9" in packet


def test_export_request_packet_refuses_stdout_without_explicit_flag(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    with module.connect(db) as conn:
        module.init_db(conn)

    args = type(
        "Args",
        (),
        {
            "db": str(db),
            "id": 1,
            "flow_uid": None,
            "output": None,
            "allow_sensitive_stdout": False,
        },
    )()

    result = module.export_request_packet(args)

    assert result["status"] == "missing-output"


def test_query_filters_method_and_param(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    with module.connect(db) as conn:
        module.init_db(conn)
        conn.execute(
            """
            INSERT INTO requests(flow_uid,lane,program,method,host,path_key,query_names_json,request_header_names_json,response_header_names_json,body_field_names_json,tags_json,indexed_at)
            VALUES ('f1','lane-a','demo','POST','example.com','/api/item','["id"]','[]','[]','[]','[]',1)
            """
        )
        request_id = conn.execute("SELECT id FROM requests").fetchone()["id"]
        conn.execute(
            "INSERT INTO params(request_id, location, name) VALUES (?, 'query', 'id')",
            (request_id,),
        )
        conn.commit()

    args = type(
        "Args",
        (),
        {
            "db": str(db),
            "program": "demo",
            "lane": None,
            "run_id": None,
            "agent_id": None,
            "account_label": None,
            "host": None,
            "method": "POST",
            "path": None,
            "param": "id",
            "no_background": False,
            "limit": 10,
        },
    )()
    result = module.query_requests(args)

    assert result["count"] == 1
    assert result["rows"][0]["path_key"] == "/api/item"


def test_lease_acquire_rejects_task_proxy_overflow_port(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    args = type("Args", (), {
        "db": str(db), "lease_id": None, "lane": None, "proxy_host": "hoster",
        "proxy_server": None, "port": 8091, "port_min": 8081, "port_max": 8090,
        "agent_id": "standalone", "run_id": "run", "program": "demo", "task": "test",
        "account_label": "fixture", "runtime_host": "hoster", "ttl_seconds": 3600,
        "note": None,
    })()

    result = module.lease_acquire(args)

    assert result["status"] == "task-port-reserved"
    assert result["proxy_port"] == 8091
    assert not db.exists()


def test_lease_acquire_rejects_task_proxy_overflow_at_cli(tmp_path):
    script = Path(__file__).resolve().parents[1] / "skills/chromium-test/scripts/proxy_store.py"
    db = tmp_path / "proxy.sqlite"

    result = subprocess.run(
        [sys.executable, str(script), "--db", str(db), "--json", "lease-acquire", "--port", "8091"],
        capture_output=True, text=True, check=False,
    )

    assert result.returncode == 2
    assert json.loads(result.stdout)["status"] == "task-port-reserved"
    assert not db.exists()


def test_lease_acquire_skips_task_proxy_overflow_in_custom_range(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    args = type("Args", (), {
        "db": str(db), "lease_id": None, "lane": None, "proxy_host": "hoster",
        "proxy_server": None, "port": None, "port_min": 8091, "port_max": 8095,
        "agent_id": "standalone", "run_id": "run", "program": "demo", "task": "test",
        "account_label": "fixture", "runtime_host": "hoster", "ttl_seconds": 3600,
        "note": None,
    })()

    result = module.lease_acquire(args)

    assert result["status"] == "no-free-port"
    with module.connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM proxy_leases").fetchone()[0] == 0


def retained_lease_fixture(module, db, *, status="active", expires_at=1):
    with module.connect(db) as conn:
        module.init_db(conn)
        conn.execute(
            """INSERT INTO proxy_leases
               (lease_id, lane, proxy_host, proxy_port, proxy_server, status,
                started_at, expires_at, updated_at, note)
               VALUES ('retained-id', 'retained-lane', 'hoster', 8081,
                       'http://hoster:8081', ?, 1, ?, 2, 'keep unchanged')""",
            (status, expires_at),
        )
        conn.commit()
        return dict(conn.execute("SELECT * FROM proxy_leases").fetchone())


def acquire_fixture_args(db, **overrides):
    values = dict(
        db=str(db), lease_id=None, lane=None, proxy_host="hoster", proxy_server=None,
        port=None, port_min=8081, port_max=8082, agent_id="new-agent",
        run_id="new-run", program="demo", task="test", account_label="fixture",
        runtime_host="hoster", ttl_seconds=3600, note=None,
    )
    return Namespace(**(values | overrides))


def retained_rows(module, db):
    with module.connect(db, read_only=True) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM proxy_leases ORDER BY proxy_port")]


@pytest.mark.parametrize("status,expires_at", [("active", 1), ("released", None)])
def test_lease_acquire_keeps_lapsed_port_whose_listener_answers(tmp_path, status, expires_at):
    module = quiet_lease_host(load_proxy_store(), listening={8081})
    db = tmp_path / "proxy.sqlite"
    original = retained_lease_fixture(module, db, status=status, expires_at=expires_at)

    result = module.lease_acquire(acquire_fixture_args(db))

    assert result["status"] == "leased"
    assert result["lease"]["proxy_port"] == 8082
    assert retained_rows(module, db) == [original, result["lease"]]


@pytest.mark.parametrize("status,expires_at", [("active", 1), ("released", None)])
def test_lease_acquire_reclaims_lapsed_port_with_no_listener(tmp_path, status, expires_at):
    module = quiet_lease_host(load_proxy_store())
    db = tmp_path / "proxy.sqlite"
    original = retained_lease_fixture(module, db, status=status, expires_at=expires_at)

    result = module.lease_acquire(acquire_fixture_args(db))

    assert result["status"] == "leased"
    assert result["lease"]["proxy_port"] == 8081
    assert result["reclaimed"] == [original]
    assert retained_rows(module, db) == [result["lease"]]


def test_lease_acquire_skips_bound_and_task_reserved_ports(tmp_path):
    module = quiet_lease_host(load_proxy_store(), listening={8081})
    module.task_proxy_ports = lambda: {8082}
    db = tmp_path / "proxy.sqlite"

    result = module.lease_acquire(acquire_fixture_args(db, port_max=8083))

    assert result["status"] == "leased"
    assert result["lease"]["proxy_port"] == 8083
    module.task_proxy_ports = lambda: {8082, 8083}
    blocked = module.lease_acquire(acquire_fixture_args(db, port_max=8083, lane="other", agent_id="other"))
    assert blocked["status"] == "no-free-port"
    assert blocked["skipped"] == {"8081": "listener-present", "8082": "task-proxy-reserved",
                                  "8083": "task-proxy-reserved"}
    module.task_proxy_ports = lambda: None
    assert module.lease_acquire(acquire_fixture_args(db))["status"] == "task-proxy-state-unavailable"


def test_lease_acquire_explicit_retained_port_is_unavailable(tmp_path):
    module = quiet_lease_host(load_proxy_store())
    db = tmp_path / "proxy.sqlite"
    original = retained_lease_fixture(module, db, expires_at=None)

    result = module.lease_acquire(acquire_fixture_args(db, port=8081))

    assert result["status"] == "no-free-port"
    assert retained_rows(module, db) == [original]


@pytest.mark.parametrize("identity", ["lane", "lease_id"])
@pytest.mark.parametrize("status,expires_at", [("active", 1), ("released", None)])
def test_lease_acquire_retained_identity_is_unavailable(tmp_path, identity, status, expires_at):
    module = quiet_lease_host(load_proxy_store())
    db = tmp_path / "proxy.sqlite"
    original = retained_lease_fixture(module, db, status=status, expires_at=expires_at)
    conflicting_value = original[identity]

    result = module.lease_acquire(acquire_fixture_args(
        db, port=8082, **{identity: conflicting_value},
    ))

    assert result["status"] == "lease-unavailable"
    assert result["lease"] == original
    assert retained_rows(module, db) == [original]


def test_lease_acquire_no_free_port_preserves_all_retained_rows(tmp_path):
    module = quiet_lease_host(load_proxy_store(), listening={8081, 8082})
    db = tmp_path / "proxy.sqlite"
    original = retained_lease_fixture(module, db)
    with module.connect(db) as conn:
        conn.execute(
            """INSERT INTO proxy_leases
               (lease_id, lane, proxy_host, proxy_port, proxy_server, status,
                started_at, expires_at, updated_at, note)
               VALUES ('other-id', 'other-lane', 'hoster', 8082,
                       'http://hoster:8082', 'released', 3, NULL, 4, 'also keep')"""
        )
        conn.commit()
    before = retained_rows(module, db)
    assert before[0] == original

    result = module.lease_acquire(acquire_fixture_args(db))

    assert result["status"] == "no-free-port"
    assert retained_rows(module, db) == before


def test_cli_lease_acquire_retained_port_reports_structured_unavailability(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    original = retained_lease_fixture(module, db, expires_at=None)
    script = Path(__file__).resolve().parents[1] / "skills/chromium-test/scripts/proxy_store.py"

    result = subprocess.run(
        [sys.executable, str(script), "--db", str(db), "--json", "lease-acquire", "--port", "8081"],
        capture_output=True, text=True, check=False,
        env={**os.environ, "BROWSER_PROVISIONER_STATE": str(tmp_path / "absent.sqlite")},
    )

    assert result.returncode == 2, result.stderr
    assert json.loads(result.stdout)["status"] == "no-free-port"
    assert retained_rows(module, db) == [original]


def test_lease_acquire_skips_active_port_and_release_frees_it(tmp_path):
    module = quiet_lease_host(load_proxy_store())
    db = tmp_path / "proxy.sqlite"

    base_args = {
        "db": str(db),
        "lease_id": None,
        "lane": None,
        "proxy_host": "hoster",
        "proxy_server": None,
        "port": None,
        "port_min": 8081,
        "port_max": 8082,
        "agent_id": "agent-a",
        "run_id": "run-a",
        "program": "demo",
        "task": "xss",
        "account_label": "qa-user",
        "runtime_host": "openclaw",
        "ttl_seconds": 3600,
        "note": None,
    }

    first = module.lease_acquire(type("Args", (), base_args)())
    second = module.lease_acquire(type("Args", (), {**base_args, "agent_id": "agent-b", "run_id": "run-b"})())

    assert first["status"] == "leased"
    assert first["lease"]["proxy_port"] == 8081
    assert first["lease"]["proxy_server"] == "http://hoster:8081"
    assert second["status"] == "leased"
    assert second["lease"]["proxy_port"] == 8082

    release = module.lease_release(
        type(
            "Args",
            (),
            {
                "db": str(db),
                "lease_id": first["lease"]["lease_id"],
                "lane": None,
                "port": None,
                "agent_id": "agent-a",
                "run_id": None,
            },
        )()
    )
    third = module.lease_acquire(type("Args", (), {**base_args, "agent_id": "agent-c", "run_id": "run-c"})())

    assert release["status"] == "released"
    assert release["count"] == 1
    assert third["status"] == "leased"
    assert third["lease"]["proxy_port"] == 8081


def test_cli_lease_release_needs_the_recorded_owner(tmp_path):
    module = quiet_lease_host(load_proxy_store())
    db = tmp_path / "proxy.sqlite"
    script = Path(__file__).resolve().parents[1] / "skills/chromium-test/scripts/proxy_store.py"
    lease = module.lease_acquire(acquire_fixture_args(db, port=8081, agent_id="agent-b", run_id="run-b"))["lease"]
    before = retained_rows(module, db)

    def release(*flags):
        result = subprocess.run(
            [sys.executable, str(script), "--db", str(db), "--json", "lease-release", *flags],
            capture_output=True, text=True, check=False)
        return result.returncode, json.loads(result.stdout)

    # Port 8081 was agent-a's until its lease lapsed; agent-b holds it now.
    for flags in (["--port", "8081", "--agent-id", "agent-a"], ["--port", "8081"],
                  ["--lane", lease["lane"]], ["--lease-id", lease["lease_id"]],
                  ["--port", "8081", "--agent-id", "agent-b", "--run-id", "run-older"]):
        code, refused = release(*flags)
        assert (code, refused["status"]) == (2, "not-owner"), flags
        assert "agent-b" in refused["detail"] and "run-b" in refused["detail"]
        assert retained_rows(module, db) == before
    code, released = release("--port", "8081", "--agent-id", "agent-b", "--run-id", "run-b")
    assert (code, released["status"], released["count"]) == (0, "released", 1)
    code, gone = release("--port", "8081", "--agent-id", "agent-b")
    assert (code, gone["status"]) == (2, "not-found")


def test_query_help_displays_literal_sql_like_patterns_without_opening_db(tmp_path):
    script = Path(__file__).resolve().parents[1] / "skills/chromium-test/scripts/proxy_store.py"
    db = tmp_path / "unused.sqlite"
    result = subprocess.run(
        [sys.executable, str(script), "--db", str(db), "query", "--help"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "%.example.com" in result.stdout
    assert "/api/%" in result.stdout
    assert not db.exists()


def test_query_filters_account_and_run_attribution(tmp_path):
    module = load_proxy_store()
    db = tmp_path / "proxy.sqlite"
    with module.connect(db) as conn:
        module.init_db(conn)
        conn.execute(
            """
            INSERT INTO requests(
                flow_uid,lane,program,task,run_id,agent_id,account_label,
                proxy_host,proxy_port,transport,method,host,path_key,
                query_names_json,request_header_names_json,response_header_names_json,
                body_field_names_json,tags_json,indexed_at
            )
            VALUES (
                'f1','lane-a','demo','idor','run-1','agent-1','qa-user',
                'hoster',8081,'browser','GET','example.com','/api/me',
                '[]','[]','[]','[]','[]',1
            )
            """
        )
        conn.execute(
            """
            INSERT INTO requests(
                flow_uid,lane,program,task,run_id,agent_id,account_label,
                proxy_host,proxy_port,transport,method,host,path_key,
                query_names_json,request_header_names_json,response_header_names_json,
                body_field_names_json,tags_json,indexed_at
            )
            VALUES (
                'f2','lane-b','demo','idor','run-2','agent-2','other-user',
                'hoster',8082,'browser','GET','example.com','/api/me',
                '[]','[]','[]','[]','[]',2
            )
            """
        )
        conn.commit()

    args = type(
        "Args",
        (),
        {
            "db": str(db),
            "program": "demo",
            "lane": None,
            "run_id": "run-1",
            "agent_id": None,
            "account_label": "qa-user",
            "host": None,
            "method": None,
            "path": None,
            "param": None,
            "no_background": False,
            "limit": 10,
        },
    )()
    result = module.query_requests(args)

    assert result["count"] == 1
    assert result["rows"][0]["run_id"] == "run-1"
    assert result["rows"][0]["account_label"] == "qa-user"
    assert result["rows"][0]["proxy_port"] == 8081


def test_index_lane_without_flow_path_returns_missing_file_before_open(monkeypatch, tmp_path):
    module = load_proxy_store()
    io = types.ModuleType("mitmproxy.io")
    setattr(io, "FlowReader", object)
    monkeypatch.setitem(sys.modules, "mitmproxy", types.ModuleType("mitmproxy"))
    monkeypatch.setitem(sys.modules, "mitmproxy.io", io)
    db = tmp_path / "proxy.sqlite"

    result = module.index_lane(Namespace(
        lane_root=str(tmp_path), lane="empty-lane", flow_file=None, db=str(db),
        program=None, task=None, note=None,
    ))

    assert result == {"status": "missing-flow-file", "flow_file": "", "lane": "empty-lane"}
    assert not db.exists()


def test_index_lane_with_directory_flow_path_returns_missing_file(monkeypatch, tmp_path):
    module = load_proxy_store()
    io = types.ModuleType("mitmproxy.io")
    setattr(io, "FlowReader", object)
    monkeypatch.setitem(sys.modules, "mitmproxy", types.ModuleType("mitmproxy"))
    monkeypatch.setitem(sys.modules, "mitmproxy.io", io)
    db = tmp_path / "proxy.sqlite"

    result = module.index_lane(Namespace(
        lane_root=str(tmp_path), lane="directory-lane", flow_file=str(tmp_path), db=str(db),
        program=None, task=None, note=None,
    ))

    assert result == {"status": "missing-flow-file", "flow_file": str(tmp_path), "lane": "directory-lane"}
    assert not db.exists()


def prune_store(module, tmp_path):
    db = tmp_path / "private" / "proxy.sqlite"
    db.parent.mkdir(mode=0o700)
    day = lambda text: datetime.strptime(text, "%Y-%m-%d").timestamp()
    with contextlib.closing(module.connect(db)) as conn:
        module.init_db(conn)
        rows = [("old", "2026-07-01", "2026-07-01"), ("mixed", "2026-08-01", "2026-12-01"), ("mixed", "2026-12-01", "2026-12-01"),
                ("edge", "2026-08-28", "2026-08-28")]
        for number, (lane, captured, indexed) in enumerate(rows, 1):
            conn.execute("INSERT INTO requests (id, flow_uid, lane, ts_start, indexed_at) VALUES (?, ?, ?, ?, ?)",
                         (number, str(number), lane, day(captured), day(indexed)))
            conn.execute("INSERT INTO request_packets (request_id, flow_uid, method, indexed_at) VALUES (?, ?, 'GET', 0)", (number, str(number)))
            conn.execute("INSERT INTO params VALUES (?, 'query', 'q')", (number,))
            conn.execute("INSERT INTO lanes (lane, last_indexed_at, request_count) VALUES (?, ?, 9) ON CONFLICT(lane) DO UPDATE SET last_indexed_at = excluded.last_indexed_at",
                         (lane, day(indexed)))
        conn.execute("INSERT INTO lanes (lane) VALUES ('new')")
        conn.commit()
    return db


def test_prune_takes_a_request_with_everything_it_owns(tmp_path):
    module = load_proxy_store()
    db = prune_store(module, tmp_path)
    before = datetime(2026, 8, 28).astimezone()
    said = module.prune(Namespace(db=str(db), before=before, apply=False))
    assert (said["status"], said["requests"]) == ("would-prune", 2)
    with contextlib.closing(module.connect(db, read_only=True)) as conn:
        assert conn.execute("SELECT count(*) FROM requests").fetchone()[0] == 4
    said = module.prune(Namespace(db=str(db), before=before, apply=True))
    assert (said["status"], said["requests"]) == ("pruned", 2)
    with contextlib.closing(module.connect(db, read_only=True)) as conn:
        for table, column in (("requests", "id"), ("request_packets", "request_id"), ("params", "request_id")):
            assert [row[0] for row in conn.execute(f"SELECT {column} FROM {table} ORDER BY 1")] == [3, 4], table
        assert [tuple(row) for row in conn.execute("SELECT lane, request_count FROM lanes ORDER BY lane")] == [("edge", 9), ("mixed", 1), ("new", 0)]


def test_prune_says_what_it_did_on_the_command_line(tmp_path, monkeypatch, capsys):
    module = load_proxy_store()
    db = prune_store(module, tmp_path)
    with contextlib.closing(module.connect(db)) as conn:
        conn.execute("UPDATE requests SET ts_start = 0 WHERE id = 3")
        conn.commit()
    for words, said in (([], "add --apply"), (["--apply"], "They are gone")):
        monkeypatch.setattr(sys, "argv", ["proxy_store.py", "--db", str(db), "prune", "--before", "2026-08-28", *words])
        assert module.main() == 0
        err = capsys.readouterr().err
        assert "2 requests in 2 lanes" in err and said in err, "a request with no capture time goes by when it was indexed"


def test_prune_needs_a_store_and_a_real_date(tmp_path, monkeypatch):
    module = load_proxy_store()
    assert module.prune(Namespace(db=str(tmp_path / "none"), before=None, apply=True))["status"] == "missing-db"
    monkeypatch.setattr(sys, "argv", ["proxy_store.py", "prune", "--before", "August"])
    with pytest.raises(SystemExit):
        module.parse_args()
