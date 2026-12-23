#!/usr/bin/env python3
"""Deterministic tests for the derived Surface Index (offline, temp fixture)."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agents.surface_index import build, cli, query, schema, sources

STRICT_CSP = (
    "default-src 'self';\r\n"
    "script-src 'nonce-AbC123+/=' 'strict-dynamic';\n"
    "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
)
STRICT_CSP_RO = "script-src 'self' 'unsafe-inline'; report-uri https://reports.example.test/csp"


def _write_json(path: Path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


def _write_jsonl(path: Path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")


def _create_source_url_index(root: Path):
    p = root / "recon/url_index/url_index.sqlite"
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(p)
    con.executescript("""
    CREATE TABLE urls (
        id INTEGER PRIMARY KEY AUTOINCREMENT, canonical_url TEXT NOT NULL,
        url_hash TEXT NOT NULL UNIQUE, route_hash TEXT NOT NULL, param_hash TEXT NOT NULL,
        host TEXT, path TEXT, param_keys TEXT, source TEXT,
        first_seen TIMESTAMP NOT NULL, last_seen TIMESTAMP NOT NULL
    );
    CREATE TABLE observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, url_id INTEGER NOT NULL, lane TEXT NOT NULL,
        status TEXT NOT NULL, agent_id TEXT, run_id TEXT, evidence_path TEXT, notes TEXT,
        created_at TIMESTAMP NOT NULL, param_key TEXT NOT NULL DEFAULT '', param_location TEXT
    );
    CREATE TABLE test_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT, url_id INTEGER NOT NULL, lane TEXT NOT NULL,
        skill TEXT NOT NULL, test_family TEXT NOT NULL, technique TEXT, status TEXT NOT NULL,
        depth TEXT, agent_id TEXT, run_id TEXT, evidence_path TEXT, request_variant TEXT,
        response_summary TEXT, notes TEXT, started_at TIMESTAMP NOT NULL,
        completed_at TIMESTAMP NOT NULL, param_key TEXT NOT NULL DEFAULT '', param_location TEXT
    );
    CREATE TABLE parameter_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, url_id INTEGER NOT NULL, param_key TEXT NOT NULL,
        location TEXT NOT NULL, source TEXT, source_ref TEXT, value_shape TEXT,
        lane_hints TEXT, confidence TEXT NOT NULL DEFAULT 'observed',
        first_seen TIMESTAMP NOT NULL, last_seen TIMESTAMP NOT NULL
    );
    """)
    con.execute(
        "insert into urls(canonical_url,url_hash,route_hash,param_hash,host,path,param_keys,source,first_seen,last_seen) values (?,?,?,?,?,?,?,?,?,?)",
        ("https://app.example.test/design/DAHdu1jToE0/edit?search=hello", "h1", "rh1", "ph1",
         "app.example.test", "/design/DAHdu1jToE0/edit", '["search"]', "fixture",
         "2026-12-19T00:00:00Z", "2026-12-19T00:00:00Z"),
    )
    con.execute(
        "insert into urls(canonical_url,url_hash,route_hash,param_hash,host,path,param_keys,source,first_seen,last_seen) values (?,?,?,?,?,?,?,?,?,?)",
        ("https://app.example.test/static/app.js", "h2", "rh2", "ph2",
         "app.example.test", "/static/app.js", "[]", "fixture",
         "2026-12-19T00:00:00Z", "2026-12-19T00:00:00Z"),
    )
    con.execute(
        "insert into urls(canonical_url,url_hash,route_hash,param_hash,host,path,param_keys,source,first_seen,last_seen) values (?,?,?,?,?,?,?,?,?,?)",
        ("https://app.example.test/_ajax/documents/DAHdu1jToE0/acl", "h3", "rh3", "ph3",
         "app.example.test", "/_ajax/documents/DAHdu1jToE0/acl", "[]", "fixture",
         "2026-12-19T00:00:00Z", "2026-12-19T00:00:00Z"),
    )
    con.execute(
        "insert into observations(url_id,lane,status,agent_id,run_id,evidence_path,notes,created_at,param_key,param_location) values (?,?,?,?,?,?,?,?,?,?)",
        (1, "xss", "surface_reviewed", "fixture", "fixture-run", "attempts/x", "fixture", "2026-12-19T00:00:00Z", "search", "query"),
    )
    con.execute(
        "insert into test_runs(url_id,lane,skill,test_family,status,depth,agent_id,run_id,started_at,completed_at,param_key,param_location) values (?,?,?,?,?,?,?,?,?,?,?,?)",
        (1, "xss", "reflect", "fixture", "surface_reviewed", "shallow", "fixture", "fixture-run",
         "2026-12-19T00:00:00Z", "2026-12-19T00:00:00Z", "search", "query"),
    )
    con.execute(
        "insert into parameter_observations(url_id,param_key,location,source,source_ref,value_shape,lane_hints,confidence,first_seen,last_seen) values (?,?,?,?,?,?,?,?,?,?)",
        (1, "search", "query", "fixture", "fixture-ref", "string", '["xss"]', "observed",
         "2026-12-19T00:00:00Z", "2026-12-19T00:00:00Z"),
    )
    con.commit()
    con.close()


def _create_fixture(root: Path):
    _write_json(root / "context/target_profile.json", {"program": "fixture"})
    (root / "context/in-scope.txt").write_text("https://*.example.test\n", encoding="utf-8")
    _create_source_url_index(root)
    ap = root / "recon/maps/api/apimap-20261023T215705Z"
    _write_jsonl(ap / "endpoints.jsonl", [
        {"identity": "POST app.example.test/_ajax/form/submissions", "method": "POST", "host": "app.example.test",
         "path_template": "/_ajax/form/submissions", "status": 200, "resp_content_type": "application/json",
         "first_seen": "2026-10-23T21:59:21Z", "count": 1}
    ])
    _write_jsonl(ap / "endpoint_ops.jsonl", [
        {"identity": "POST app.example.test/_ajax/form/submissions", "method": "POST", "host": "app.example.test",
         "path": "/_ajax/form/submissions", "path_template": "/_ajax/form/submissions", "status": 200,
         "query_keys": ["projection"], "body_keys": ["document", "title"], "ts_iso": "2026-10-23T21:59:21Z"}
    ])
    _write_jsonl(ap / "input_fields.jsonl", [
        {"identity": "POST app.example.test/_ajax/form/submissions", "method": "POST", "host": "app.example.test",
         "path_template": "/_ajax/form/submissions", "query_keys": ["projection"], "body_keys": ["document", "title"],
         "body_content_type": "application/json"}
    ])
    _write_jsonl(ap / "routes.jsonl", [
        {"url": "https://app.example.test/design/DAHdu1jToE0/edit", "title": "Editor", "auth_state": "user:blue",
         "observed_at": "2026-10-23T21:59:21Z"}
    ])
    _write_jsonl(ap / "dom_inputs_unique.jsonl", [
        {"frame": "https://app.example.test/design/DAHdu1jToE0/edit", "tag": "input", "type": "search",
         "name": "search-input", "id": None, "aria_label": "Secret name <img src=x>", "placeholder": None,
         "data_testid": None, "visible": True, "step": 0, "observed_at": "2026-10-23T21:59:21Z"},
        {"frame": "https://app.example.test/design/DAHdu1jToE0/edit", "tag": "input", "type": "checkbox",
         "name": None, "id": None, "aria_label": "Select member (person@example.test)", "placeholder": None,
         "data_testid": None, "visible": True, "step": 0, "observed_at": "2026-10-23T21:59:21Z"}
    ])
    _write_json(ap / "param_inventory.json", {
        "query_keys_semantic": ["search"], "query_keys_all_incl_cachebusters": ["search", "1234567890"],
        "body_keys_compact_protocol": ["A", "B"]
    })
    inv = root / "recon/api-inventory"
    _write_json(inv / "rpc-inventory-js-derived.json", {
        "form": [["POST", "/form/{submissions}", "createsubmission"]],
        "document": [["POST", "/documents/{a.id}/{acl}", "updatedocumentaclapi"]],
    })
    _write_json(inv / "rpc-param-inventory.json", {
        "createsubmission": {"fields": [], "methods": ["POST"], "paths": [], "service": "form", "sites": 1},
        "updatedocumentaclapi": {"fields": [], "methods": ["POST"], "paths": [], "service": "document", "sites": 1},
    })
    _write_json(inv / "rpc-params-merged.json", {
        "createsubmission": {"service": "form", "paths": {"POST": "/form/{submissions}"},
                             "fields": [], "body_fields": ["document", "title"],
                             "field_types": {"title": "optional-scalar"}, "body_class": "T", "sites": 1},
        "updatedocumentaclapi": {"service": "document", "paths": {"POST": "/documents/{a.id}/{acl}"},
                                 "fields": [], "body_fields": [], "field_types": {}, "body_class": "T", "sites": 1},
    })
    _write_json(inv / "rpc-proto-fields.json", {
        "createsubmission": {"class": "T", "fields": ["document", "title"]},
        "updatedocumentaclapi": {"class": "T", "fields": []},
    })
    _write_json(inv / "rpc-residue-privileged.json", {"rpcs": []})
    _write_json(inv / "rpc-residue-wire.json", {"rpcs": {}})
    _write_json(inv / "stream-rpc-inventory.json", {"methods": {}})
    (inv / "write-path-fields.md").write_text(
        "# fixture\n\n| RPC | methods | body fields | total |\n|---|---|---|---|\n"
        "| `createsubmission` | POST | title, document | 2 |\n", encoding="utf-8"
    )
    app = root / "recon/maps/_app"
    _write_jsonl(app / "routes.jsonl", [
        {"id": "R1", "url": "https://app.example.test/design/DAHdu1jToE0/edit", "method": "GET",
         "host": "app.example.test", "path": "/design/DAHdu1jToE0/edit", "status": 200,
         "auth_state": "user:blue", "observed_at": "2026-10-23T21:59:21Z"}
    ])
    _write_jsonl(app / "flows.jsonl", [
        {"id": "F1", "name": "form-flow", "flow_type": "form", "entry_url": "https://app.example.test/design/DAHdu1jToE0/edit",
         "auth_state": "user:blue", "observed_at": "2026-10-23T21:59:21Z", "notes": "fixture flow"}
    ])
    _write_jsonl(app / "state_actions.jsonl", [])
    _write_jsonl(app / "objects.jsonl", [
        {"id": "O1", "object_type": "design", "observed_at": "2026-10-23T21:59:21Z",
         "source_url": "https://app.example.test/design/DAHdu1jToE0/edit", "owner": "blue", "visibility": "private"}
    ])
    _write_jsonl(app / "auth-boundaries.jsonl", [])
    _write_jsonl(app / "hypotheses.jsonl", [
        {"id": "H1", "name": "fixture hypothesis", "summary": "fixture", "status": "candidate",
         "confidence": "low", "source_route_ids": ["R1"], "source_object_ids": ["O1"]},
        {"id": "H2", "name": "unrelated hypothesis", "summary": "unrelated", "status": "candidate",
         "confidence": "low", "source_route_ids": ["R999"], "source_object_ids": []},
    ])
    _write_jsonl(root / "recon/maps/map.jsonl", [
        {"url": "https://app.example.test/design/DAHdu1jToE0/edit", "surface": "web", "scope": "url",
         "title": "fixture fact", "status": "active", "tags": ["fixture"], "path": "fixture/index.md",
         "timestamp": "2026-12-19T00:00:00Z", "run_id": "fixture-run", "agent": "fixture"},
        {"url": "https://app.example.test/_ajax/form/submissions (fixture note)", "surface": "web", "scope": "url",
         "title": "malformed free-form url fixture", "status": "active", "tags": ["fixture"], "path": "fixture/index2.md",
         "timestamp": "2026-12-19T00:00:00Z", "run_id": "fixture-run", "agent": "fixture"}
    ])
    _write_jsonl(root / "recon/maps/application_behaviors.jsonl", [
        {"id": "fixture-behavior", "name": "fixture-behavior", "kinds": ["renderer"],
         "summary": "fixture renderer", "urls": ["https://app.example.test/design/DAHdu1jToE0/edit"],
         "tags": ["fixture"], "path": "_behaviors/fixture/index.md", "timestamp": "2026-12-19T00:00:00Z"}
    ])
    _write_jsonl(root / "recon/headers/header_observations.jsonl", [
        {"url": "https://app.example.test/design/DAHdu1jToE0/edit", "method": "GET", "status": 200,
         "observed_at": "2026-12-20T01:02:03Z", "source": "csp-survey",
         "evidence_path": "working/csp-survey.json", "challenge": False,
         "csp": STRICT_CSP, "csp_report_only": STRICT_CSP_RO, "note": "exact header observed"},
        {"url": "https://app.example.test/report-only", "method": "GET", "status": 200,
         "captured_at": "2026-12-20T01:02:04Z", "source": "csp-survey",
         "evidence_path": "working/csp-survey.json", "challenge": True,
         "csp": None, "csp_ro": "script-src 'self' https://cdn.example.test"},
        {"url": "https://app.example.test/inline", "method": "GET", "status": 200,
         "csp": "script-src 'unsafe-inline' https:"},
        {"url": "https://app.example.test/no-csp", "method": "GET", "status": 200,
         "csp": None, "csp_report_only": None},
        {"url": "https://app.example.test/allowlist", "method": "GET", "status": 200,
         "csp": "script-src 'self' https://cdn.example.test"},
        {"url": "https://app.example.test/bucket", "method": "GET", "status": 200,
         "csp": "script-src 'self' https://bucket.s3.amazonaws.com"},
        {"url": "https://app.example.test/scheme", "method": "GET", "status": 200,
         "csp": "script-src https:"},
        {"url": "https://app.example.test/nonce", "method": "GET", "status": 200,
         "csp": "script-src 'nonce-XyZ+/=' 'self'"},
        {"url": "not a url", "csp": "script-src 'self'"},
    ])
    _write_jsonl(root / "recon/map/endpoint_map.jsonl", [
        {"host": "app.example.test", "route": "/design/DAHdu1jToE0/edit", "lanes": ["web"], "source": "fixture"}
    ])
    _write_jsonl(root / "recon/js/chunk_locations.jsonl", [
        {"route_url": "https://app.example.test/design/DAHdu1jToE0/edit",
         "chunk_url": "https://static.app.example.test/web/abc123.js",
         "chunk_sha256": "a" * 64, "chunk_id": "42", "build_id": "build1",
         "evidence_kind": "entry_closure", "sink_sites": 3, "source_sites": 1,
         "source": "fixture"},
        {"route_url": "https://app.example.test/design/DAHdu1jToE0/edit",
         "chunk_url": "https://static.app.example.test/web/def456.js",
         "chunk_sha256": "b" * 64, "chunk_id": "43", "build_id": "build1",
         "evidence_kind": "entry_closure", "sink_sites": 0, "source_sites": 0,
         "source": "fixture"},
        {"route_url": "https://app.example.test/design/DAHdu1jToE0/edit",
         "chunk_url": "https://cdn.outside.example.net/web/outside.js",
         "chunk_sha256": "c" * 64, "chunk_id": "44", "build_id": "build1",
         "evidence_kind": "proxy_html_script", "sink_sites": 0, "source_sites": 0,
         "source": "fixture"},
        {"route_url": "https://outside.example.net/page",
         "chunk_url": "https://static.app.example.test/web/skip.js",
         "chunk_sha256": "d" * 64, "chunk_id": "45", "build_id": "build1",
         "evidence_kind": "proxy_html_script", "sink_sites": 0, "source_sites": 0,
         "source": "fixture"},
    ])
    # coverage source sqlite
    cov = root / "ledgers/surface_coverage.sqlite"
    cov.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(cov)
    con.executescript("""
    CREATE TABLE surfaces (id TEXT PRIMARY KEY, kind TEXT, host TEXT, surface_key TEXT, input_key TEXT,
        consumer TEXT, source_ref TEXT, run_id TEXT, fingerprint TEXT, first_seen TEXT, last_seen TEXT);
    CREATE TABLE assessments (surface_id TEXT, class_name TEXT, status TEXT, pressure TEXT, reason TEXT,
        boundary TEXT, evidence_json TEXT, reopen_when TEXT, agent TEXT, assessment_run_id TEXT, updated_at TEXT);
    """)
    con.execute("insert into surfaces values (?,?,?,?,?,?,?,?,?,?,?)",
                ("S1", "endpoint", "app.example.test", "_ajax/form/submissions", "", "form-ui",
                 "fixture", "fixture-run", "fp", "2026-12-19T00:00:00Z", "2026-12-19T00:00:00Z"))
    con.execute("insert into assessments values (?,?,?,?,?,?,?,?,?,?,?)",
                ("S1", "xss", "no_assessment", "", "fixture", "", "[]", "", "", "", "2026-12-19T00:00:00Z"))
    con.commit()
    con.close()


def _surface_id(host: str, path_key: str, state_key: str, auth_state: str) -> str:
    raw = f"{host}|{path_key}|{state_key}|{auth_state}".encode("utf-8")
    return "SN-" + hashlib.sha1(raw).hexdigest()[:12]


def _control_id(parent_id: str, tag: str, input_type: str, role: str,
                name: str | None, ordinal: int, selector: str | None) -> str:
    raw = "|".join(str(x if x is not None else "") for x in (
        parent_id, tag, input_type, role, name, ordinal, selector,
    )).encode("utf-8")
    return "DC-" + hashlib.sha1(raw).hexdigest()[:12]


def _create_surface_fixture(root: Path) -> dict:
    _create_fixture(root)
    route_url = "https://app.example.test/design/DAHdu1jToE0/edit"
    route_path = "/design/DAHdu1jToE0/edit"
    route_path_key = "/design/*/edit"
    root_id = _surface_id("app.example.test", route_path_key, "root", "user:blue")
    sub_id = _surface_id("app.example.test", route_path_key, "invite-dialog", "user:admin")
    billing_id = _surface_id("app.example.test", "/settings/billing", "root", "user:blue")
    orphan_node_id = _surface_id("app.example.test", "/settings/team", "team", "user:blue")
    outside_id = _surface_id("evil.invalid", route_path_key, "root", "user:blue")
    missing_parent = "SN-0123456789ab"
    base_node = {
        "schema": "bbh.surface-node/1",
        "type": "surface-node",
        "parent_id": None,
        "host": "app.example.test",
        "method": "GET",
        "route_id": "R1",
        "route_identity": f"GET app.example.test{route_path_key}",
        "trigger": [],
        "role": "owner",
        "observed_by": {"agent_id": "coord", "run_id": "run-1"},
        "source_need_id": "LN-1",
        "frame_gaps": [],
        "snapshot_path": None,
        "evidence": [{"kind": "snapshot", "path": "working/surface/root.json"}],
    }
    root_old = {
        **base_node, "id": root_id, "kind": "route-root", "name": "Editor page old",
        "state_key": "root", "state_path": [route_path],
        "url": route_url, "path": route_path, "path_key": route_path_key,
        "auth_state": "user:blue", "build": "build-old",
        "observed_at": "2026-12-21T10:00:00Z", "notes": "old root",
        "loaded_js_chunks": [
            "https://static.app.example.test/web/abc123.js",
            "https://static.app.example.test/web/def456.js",
        ],
    }
    root_mid = {
        **base_node, "id": root_id, "kind": "route-root", "name": "Editor page",
        "state_key": "root", "state_path": [route_path],
        "url": route_url, "path": route_path, "path_key": route_path_key,
        "auth_state": "user:blue", "build": "build-mid",
        "observed_at": "2026-12-22T12:00:00Z", "notes": "mid root",
        "loaded_js_chunks": ["https://static.app.example.test/web/abc123.js"],
    }
    root_latest = {
        **root_mid, "name": "Editor page latest", "build": "build-latest",
        "notes": "latest root", "observed_by": {"agent_id": "coord", "run_id": "run-2"},
        "evidence": [{"kind": "snapshot", "path": "working/surface/root-latest.json"}],
    }
    subsurface = {
        **base_node, "id": sub_id, "kind": "subsurface", "parent_id": root_id,
        "name": "Invite people dialog", "state_key": "invite-dialog",
        "state_path": [route_path, "invite-dialog"],
        "url": route_url, "path": route_path, "path_key": route_path_key,
        "auth_state": "user:admin", "build": "build-latest",
        "observed_at": "2026-12-22T12:01:00Z", "notes": "invite dialog",
        "trigger": ["click Invite people"],
        "loaded_js_chunks": ["https://static.app.example.test/web/def456.js"],
        "observed_by": {"agent_id": "coord", "run_id": "run-2"},
        "snapshot_path": "recon/maps/_app/snapshots/invite.json",
    }
    billing = {
        **base_node, "id": billing_id, "kind": "route-root", "name": "Billing settings",
        "state_key": "root", "state_path": ["/settings/billing"],
        "url": "https://app.example.test/settings/billing",
        "path": "/settings/billing", "path_key": "/settings/billing",
        "auth_state": "user:blue", "build": "build-latest",
        "observed_at": "2026-12-22T12:02:00Z",
        "route_id": None, "route_identity": None,
        "loaded_js_chunks": [
            "https://static.app.example.test/web/billing.js",
            "not a url",
        ],
        "evidence": [],
    }
    orphan_node = {
        **base_node, "id": orphan_node_id, "kind": "subsurface", "parent_id": missing_parent,
        "name": "Team settings", "state_key": "team",
        "state_path": ["/settings/team", "team"],
        "url": "https://app.example.test/settings/team",
        "path": "/settings/team", "path_key": "/settings/team",
        "auth_state": "user:blue", "build": "build-latest",
        "observed_at": "2026-12-22T12:03:00Z", "loaded_js_chunks": [],
        "route_id": None, "route_identity": None, "evidence": [],
    }
    outside = {
        **base_node, "id": outside_id, "kind": "route-root", "name": "Outside page",
        "state_key": "root", "state_path": [route_path],
        "url": "https://evil.invalid/design/DAHdu1jToE0/edit",
        "host": "evil.invalid", "path": route_path, "path_key": route_path_key,
        "auth_state": "user:blue", "build": "build-latest",
        "observed_at": "2026-12-22T12:04:00Z", "loaded_js_chunks": [],
        "evidence": [],
    }
    invalid_node = {
        "schema": "bbh.surface-node/1", "type": "surface-node",
        "id": "SN-invalid", "kind": "route-root", "name": "Invalid row",
        "state_key": "root", "url": "https://app.example.test/ignored",
        "host": "app.example.test", "path": "/ignored", "path_key": "/ignored",
        "observed_at": "2026-12-22T12:05:00Z",
    }
    surface_rows = [
        root_old, root_mid, root_latest, subsurface, billing,
        orphan_node, outside, invalid_node,
    ]
    _write_jsonl(root / "recon/maps/_app/surface-nodes.jsonl", surface_rows)

    email_old = {
        "schema": "bbh.dom-control/1", "type": "dom-control",
        "id": _control_id(sub_id, "input", "email", "textbox", "email", 0,
                          'form > input[name="email"]'),
        "surface_node_id": sub_id, "kind": "input", "tag": "input",
        "input_type": "email", "role": "textbox", "name": "email",
        "dom_id": None, "data_testid": "invite-email",
        "label": "Invite people via email", "placeholder": "name@example.com",
        "selector": 'form > input[name="email"]', "frame": "top",
        "shadow_path": [], "visible": True, "ordinal": 0,
        "constraints": {
            "required": True, "readonly": False, "disabled": False,
            "maxlength": 254, "pattern": None, "autocomplete": "email",
            "inputmode": None, "min": None, "max": None, "step": None,
        },
        "observed_at": "2026-12-22T12:01:01Z",
        "observed_by": {"agent_id": "coord", "run_id": "run-1"},
        "source_need_id": "LN-1",
    }
    email_latest = {
        **email_old,
        "label": "Invite by email (latest)", "visible": False,
        "constraints": {
            "required": True, "readonly": False, "disabled": False,
            "maxlength": 320, "pattern": None, "autocomplete": "email",
            "inputmode": "email", "min": None, "max": None, "step": None,
        },
        "observed_at": "2026-12-22T12:01:30Z",
        "observed_by": {"agent_id": "coord", "run_id": "run-2"},
    }
    label_control = {
        "schema": "bbh.dom-control/1", "type": "dom-control",
        "id": _control_id(root_id, "button", None, None, None, 1,
                          'button[data-testid="invite"]'),
        "surface_node_id": root_id, "kind": "button", "tag": "button",
        "input_type": None, "role": None, "name": None,
        "dom_id": None, "data_testid": "invite",
        "label": "Open invite dialog", "placeholder": None,
        "selector": 'button[data-testid="invite"]', "frame": "top",
        "shadow_path": [], "visible": True, "ordinal": 1,
        "constraints": {"disabled": False},
        "observed_at": "2026-12-22T12:00:10Z",
        "observed_by": {"agent_id": "coord", "run_id": "run-2"},
        "source_need_id": "LN-1",
    }
    selector_control = {
        "schema": "bbh.dom-control/1", "type": "dom-control",
        "id": _control_id(root_id, "div", None, "textbox", None, 2,
                          'div[role="textbox"]'),
        "surface_node_id": root_id, "kind": "contenteditable", "tag": "div",
        "input_type": None, "role": "textbox", "name": None,
        "dom_id": None, "data_testid": None, "label": None,
        "placeholder": None, "selector": 'div[role="textbox"]',
        "frame": "https://app.example.test/embed",
        "shadow_path": ["open", "shadow-root"], "visible": True, "ordinal": 2,
        "aria_label": "Message body", "constraints": {},
        "observed_at": "2026-12-22T12:00:11Z",
        "observed_by": {"agent_id": "coord", "run_id": "run-2"},
        "source_need_id": "LN-1",
    }
    orphan_control = {
        "schema": "bbh.dom-control/1", "type": "dom-control",
        "id": _control_id(missing_parent, "button", None, None, None, 0, "button.orphan"),
        "surface_node_id": missing_parent, "kind": "button", "tag": "button",
        "name": None, "label": None, "selector": "button.orphan",
        "ordinal": 0, "observed_at": "2026-12-22T12:06:00Z",
    }
    invalid_control = {
        "schema": "bbh.dom-control/1", "type": "dom-control",
        "id": "DC-nope", "surface_node_id": root_id, "kind": "button",
        "tag": "button", "selector": "button.bad", "observed_at": "2026-12-22T12:06:01Z",
    }
    control_rows = [
        email_old, email_latest, label_control, selector_control,
        orphan_control, invalid_control,
    ]
    _write_jsonl(root / "recon/maps/_app/dom-controls.jsonl", control_rows)

    return {
        "root_id": root_id,
        "sub_id": sub_id,
        "billing_id": billing_id,
        "orphan_node_id": orphan_node_id,
        "outside_id": outside_id,
        "missing_parent": missing_parent,
        "ctrl_email_id": email_old["id"],
        "ctrl_label_id": label_control["id"],
        "ctrl_selector_id": selector_control["id"],
        "orphan_control_id": orphan_control["id"],
        "surface_rows": len(surface_rows),
        "control_rows": len(control_rows),
    }


class SchemaHelperTests(unittest.TestCase):
    def test_normalize_path_dynamic_ids(self):
        self.assertEqual(schema.normalize_path("/design/DAHdu1jToE0/edit"), "/design/*/edit")
        self.assertEqual(schema.normalize_path("/form/{submissions}"), "/form/*")
        self.assertEqual(
            schema.normalize_path("/help/affiliated/1/0100019caf49fcbd-7d2099db-2fbe-43de-b9a3-b859564bdbf8-000000"),
            "/help/affiliated/1/*",
        )
        self.assertEqual(schema.normalize_path("/settings/people"), "/settings/people")
        self.assertEqual(schema.normalize_path("/static/app.js"), "/static/app.js")

    def test_normalize_path_preserves_slugs(self):
        for p in (
            "/5-smart-ways-to-use-photos-for-social-media",
            "/policy-archives/terms-of-use-2019-01-01",
            "/Reference",
            "/TemplateGallery",
            "/doctypes2",
            "/aligning-elements-design-2",
            "/widget-create-2026-ai",
            "/oauth2callback",
        ):
            self.assertEqual(schema.normalize_path(p), p)

    def test_url_parts_and_location_ids(self):
        p = schema.url_parts("https://app.example.test/design/DAHdu1jToE0/edit?x=1")
        self.assertEqual(p["host"], "app.example.test")
        self.assertEqual(p["path_key"], "/design/*/edit")
        self.assertEqual(schema.route_location_id("app.example.test", None, "/design/*/edit"),
                         "route:app.example.test:/design/*/edit")
        self.assertEqual(schema.rpc_location_id("createsubmission"), "rpc:createsubmission")
        self.assertEqual(schema.stream_location_id("comment", "connectRealtimeComment"),
                         "stream:comment/connectRealtimeComment")
        self.assertEqual(schema.dom_location_id("app.example.test", "/edit", "search"),
                         "dom:app.example.test:/edit:search")

    def test_url_form_wildcard_scope(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "context").mkdir()
            (root / "context/in-scope.txt").write_text("https://*.example.test\n", encoding="utf-8")
            builder = build.SurfaceBuilder(root, program="fixture")
            self.assertTrue(builder.in_scope_host("app.example.test"))
            self.assertFalse(builder.in_scope_host("other.invalid"))

    def _scope_builder(self, root: Path, text: str):
        (root / "context").mkdir()
        (root / "context/in-scope.txt").write_text(text, encoding="utf-8")
        return build.SurfaceBuilder(root, program="fixture")

    def test_scope_uses_the_shared_matcher(self):
        with tempfile.TemporaryDirectory() as td:
            builder = self._scope_builder(
                Path(td),
                "app*.example.test\n*.shop.test | website | tier 1\n10.9.0.0/16\n"
                "https://api.path.test/v1/*\nThe mobile apps\n",
            )
            for host in ("app-na2.example.test", "a.shop.test", "10.9.3.4", "api.path.test"):
                self.assertTrue(builder.in_scope_host(host), host)
            for host in ("www.example.test", "10.8.3.4", "path.test"):
                self.assertFalse(builder.in_scope_host(host), host)
            gap = next(g for g in builder.gaps.values() if g["kind"] == "scope_lines_unusable")
            self.assertEqual(gap["details_json"]["lines"], ["The mobile apps"])

    def test_rows_outside_scope_are_counted(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            builder = self._scope_builder(root, "other.example.test\n")
            _create_source_url_index(root)
            builder.load()
            self.assertFalse([l for l in builder.locations.values() if l["kind"] == "route"])
            gap = next(g for g in builder.gaps.values() if g["kind"] == "rows_out_of_scope")
            self.assertGreaterEqual(gap["details_json"]["rows"], 1)
            self.assertIn("app.example.test", gap["details_json"]["top_hosts"])

    def _routes(self, root: Path, allow: str, deny: str, urls: list[str]) -> tuple[build.SurfaceBuilder, set[str]]:
        (root / "context/out-of-scope.txt").parent.mkdir(parents=True, exist_ok=True)
        (root / "context/in-scope.txt").write_text(allow, encoding="utf-8")
        (root / "context/out-of-scope.txt").write_text(deny, encoding="utf-8")
        db = root / "recon/url_index/url_index.sqlite"
        if not db.exists():
            _create_source_url_index(root)
        with contextlib.closing(sqlite3.connect(db)) as con, con:
            con.execute("delete from urls")
            con.executemany(
                "insert into urls(canonical_url,url_hash,route_hash,param_hash,host,path,param_keys,source,first_seen,last_seen)"
                " values(?,?,'r','p',?,?,'[]','test','2026-12-01','2026-12-01')",
                [(url, url, url.split("/")[2], "/" + url.split("/", 3)[3]) for url in urls])
        builder = build.SurfaceBuilder(root, program="fixture")
        builder.load()
        return builder, {i for i, loc in builder.locations.items() if loc["source_ids"] == {"url_index"}}

    def test_a_port_is_part_of_the_host_and_checked_against_scope(self):
        with tempfile.TemporaryDirectory() as td:
            _, routes = self._routes(
                Path(td), "*.shop.test\nhttps://web.example.test\nhttps://alt.example.test:8443\n", "admin.shop.test\n",
                ["https://a.shop.test:8443/login", "http://a.shop.test:80/home", "https://a.shop.test/home",
                 "https://web.example.test:443/ok", "https://web.example.test:8443/no", "https://alt.example.test:8443/ok",
                 "https://alt.example.test/no", "https://admin.shop.test:8443/no", "https://evilshop.test:8443/no",
                 "https://a.shop.test:99999/no", "https://user@a.shop.test:8443/no"])
            self.assertEqual(routes, {
                "route:a.shop.test:8443:/login", "route:a.shop.test:/home",
                "route:web.example.test:/ok", "route:alt.example.test:8443:/ok"})

    def test_excluded_hosts_and_paths_are_not_surfaces(self):
        with tempfile.TemporaryDirectory() as td:
            builder, routes = self._routes(
                Path(td), "*.shop.test\n", "docs.shop.test\n*.dev.shop.test\nhttps://www.shop.test/blog\n",
                ["https://docs.shop.test/a", "https://x.dev.shop.test/a", "https://www.shop.test/blog/post",
                 "https://www.shop.test/BLOG", "https://www.shop.test/cart", "https://www.shop.test/items/:id"])
            self.assertEqual(routes, {"route:www.shop.test:/cart", "route:www.shop.test:/items/*"})
            for host, path in (("docs.shop.test", None), ("www.shop.test", "/blog/x"), ("docs.shop.test:8443", "/")):
                self.assertFalse(builder.in_scope_host(host, path), host)
            gap = next(g for g in builder.gaps.values() if g["kind"] == "rows_out_of_scope")
            self.assertEqual(gap["details_json"]["rows"], 4)

    def test_the_programs_exclusions_hold_under_a_lane_scope_file(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict("os.environ", {"HARNESS_SHARED_BASE": f"{td}/web_bounty"}):
            saved = Path(td) / "scopes/shop"
            saved.mkdir(parents=True)
            (saved / "in-scope.txt").write_text("*.shop.test\n", encoding="utf-8")
            (saved / "excluded.txt").write_text("docs.shop.test\n", encoding="utf-8")
            root = Path(td) / "web_bounty/shop/web"
            (root / "context").mkdir(parents=True)
            (root / "context/in-scope.txt").write_text("docs.shop.test\napp.shop.test\n", encoding="utf-8")
            builder = build.SurfaceBuilder(root)  # no --program: read from the lane path
            self.assertEqual(builder.program, "shop")
            self.assertTrue(builder.in_scope_host("app.shop.test"))
            self.assertFalse(builder.in_scope_host("docs.shop.test"))
            self.assertFalse(builder.in_scope_host("other.shop.test"))

    def test_an_unusable_exclusion_is_named(self):
        with tempfile.TemporaryDirectory() as td:
            builder, routes = self._routes(Path(td), "*.shop.test\n", "a.shop.test\\@b.shop.test\n", ["https://c.shop.test/x"])
            self.assertEqual(routes, set())
            self.assertIn("scope_exclusion_unusable", {g["kind"] for g in builder.gaps.values()})

    def test_editing_or_adding_a_scope_file_makes_the_index_stale(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._routes(root, "*.shop.test\n", "docs.shop.test\n", ["https://a.shop.test/x"])
            index = Path(build.build_index(root, program="fixture")["sqlite"])
            self.assertEqual([r for r in query._stale_reasons(index, root) if "scope" in r], [])
            (root / "context/out-of-scope.txt").write_text("docs.shop.test\na.shop.test\n", encoding="utf-8")
            self.assertIn("scope.context.out-of-scope:changed_since_build", query._stale_reasons(index, root))
            (root / "context/out-of-scope.txt").write_text("docs.shop.test\n", encoding="utf-8")
            index = Path(build.build_index(root, program="fixture")["sqlite"])
            (root / "context/excluded.txt").write_text("a.shop.test\n", encoding="utf-8")
            self.assertIn("scope.context.excluded:changed_since_build", query._stale_reasons(index, root))

    def test_no_saved_scope_is_said(self):
        with tempfile.TemporaryDirectory() as td:
            builder = build.SurfaceBuilder(Path(td), program="fixture")
            self.assertTrue(builder.in_scope_host("anything.example"))
            self.assertIn("no_saved_scope", {g["kind"] for g in builder.gaps.values()})

    def test_host_filter_covers_every_port_unless_it_names_one(self):
        self.assertTrue(query._matches_host("shop.test", "a.shop.test:8443"))
        self.assertTrue(query._matches_host("a.shop.test:8443", "a.shop.test:8443"))
        self.assertFalse(query._matches_host("a.shop.test:8443", "a.shop.test"))
        self.assertFalse(query._matches_host("a.shop.test:8443", "a.shop.test:9443"))
        self.assertEqual(schema.url_parts("https://a.shop.test:8443/x")["host"], "a.shop.test:8443")
        self.assertEqual(schema.url_parts("https://a.shop.test:443/x")["host"], "a.shop.test")
        self.assertIsNone(schema.url_parts("https://a.shop.test:bad/x")["host"])

    def test_a_table_that_cannot_be_read_is_not_an_empty_one(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _create_source_url_index(root)
            db = root / "recon/url_index/url_index.sqlite"
            with contextlib.closing(sqlite3.connect(db)) as con, con:
                con.execute("drop table observations")
                con.execute("create view observations as select * from gone")
            status = next(s for s in sources.load_all(root)[1] if s["source_id"] == "url_index")
            self.assertEqual(status["loaded"], 0)
            self.assertIn("gone", status["error"])
            with contextlib.closing(sqlite3.connect(db)) as con, con:
                con.execute("drop view observations")
            status = next(s for s in sources.load_all(root)[1] if s["source_id"] == "url_index")
            self.assertEqual((status["loaded"], status["error"]), (1, None))

    def test_scope_file_with_no_rule_says_nothing_was_filtered(self):
        with tempfile.TemporaryDirectory() as td:
            builder = self._scope_builder(Path(td), "See the policy page\n")
            self.assertTrue(builder.in_scope_host("anything.example"))
            self.assertIn("scope_file_without_rules", {g["kind"] for g in builder.gaps.values()})

    def test_versioned_route_names_keep_their_own_key(self):
        self.assertEqual(schema.normalize_path("/shop/checkout_v2"), "/shop/checkout_v2")
        for opaque in ("dQw4w9WgXcQ", "kx9d2m1qpz", "article_12"):
            self.assertEqual(schema.normalize_path(f"/w/{opaque}"), "/w/*")

    def test_field_hints_and_ids(self):
        self.assertTrue(schema.field_hints("bannerUrl")["url_like"])
        self.assertTrue(schema.field_hints("brandname")["html_or_text_like"])
        self.assertTrue(schema.field_hints("userId")["id_like"])
        self.assertTrue(schema.field_hints("document_id")["id_like"])
        self.assertTrue(schema.field_hints("redirect_uri")["url_like"])
        self.assertTrue(schema.field_hints("fileName")["file_like"])
        self.assertTrue(schema.field_hints("search-input", "dom")["dom_input"])
        self.assertFalse(schema.field_hints("afterMessageSeq")["query_or_filter_like"])
        self.assertFalse(schema.field_hints("requestId")["query_or_filter_like"])
        self.assertTrue(schema.field_hints("q")["query_or_filter_like"])
        self.assertTrue(schema.field_hints("searchQuery")["query_or_filter_like"])
        fid1 = schema.make_field_id("route:x:/a", "q", "query")
        fid2 = schema.make_field_id("route:x:/a", "q", "query")
        fid3 = schema.make_field_id("route:x:/a", "q", "body")
        self.assertEqual(fid1, fid2)
        self.assertNotEqual(fid1, fid3)


class BuildAndQueryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _create_fixture(self.root)
        self.out = self.root / "out"
        self.result = build.build_index(self.root, self.out, program="fixture", update_latest=False)
        self.index = self.out / "surface_index.sqlite"

    def tearDown(self):
        self.tmp.cleanup()

    def test_build_without_optional_rpc_sources(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            result = build.build_index(root, root / "out", program="fixture", update_latest=False)
            self.assertTrue(Path(result["sqlite"]).exists())

    def test_generic_rpc_bridge_and_deferred_route_edges(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_json(root / "context/target_profile.json", {"program": "fixture"})
            _write_jsonl(root / "recon/maps/_app/routes.jsonl", [
                {"id": "R1", "url": "https://app.example.test/_ajax/widgets/abc",
                 "method": "GET", "host": "app.example.test", "path": "/_ajax/widgets/abc",
                 "status": 200, "observed_at": "2026-12-19T00:00:00Z"},
            ])
            _write_jsonl(root / "recon/maps/_app/flows.jsonl", [
                {"id": "F1", "name": "widget-flow", "entry_url": "https://app.example.test/_ajax/widgets/abc",
                 "observed_at": "2026-12-19T00:00:00Z"},
            ])
            _write_json(root / "recon/api-inventory/rpc-inventory-js-derived.json", {
                "widget": [["POST", "/widgets/{id}", "updatewidget"]],
            })
            _write_jsonl(root / "recon/maps/api/run/dom_inputs_unique.jsonl", [
                {"frame": "https://app.example.test/_ajax/widgets/abc", "tag": "input", "type": "text",
                 "name": "q", "visible": True, "step": 0, "observed_at": "2026-12-19T00:00:00Z"},
            ])
            result = build.build_index(root, root / "out", program="fixture", update_latest=False)
            con = sqlite3.connect(result["sqlite"])
            edges = con.execute("select src_kind, relation, dst_id from edges").fetchall()
            con.close()
            route_id = "route:app.example.test:/_ajax/widgets/abc"
            self.assertIn(("rpc", "http_bridge", route_id), edges)
            self.assertIn(("flow", "entry_at", route_id), edges)
            self.assertIn(("dom_input", "belongs_to_route", route_id), edges)

    def test_build_counts_and_exports(self):
        self.assertTrue(self.index.exists())
        self.assertTrue((self.out / "manifest.json").exists())
        self.assertTrue((self.out / "SURFACE-BRIEF.md").exists())
        for name in ("locations.jsonl", "fields.jsonl", "urls.jsonl", "objects.jsonl", "flows.jsonl",
                     "edges.jsonl", "behaviors.jsonl", "header_observations.jsonl", "observations.jsonl",
                     "coverage_surfaces.jsonl", "coverage_assessments.jsonl", "gaps.jsonl"):
            self.assertTrue((self.out / name).exists(), name)
        counts = self.result["counts"]
        self.assertGreaterEqual(counts["locations"], 3)
        self.assertGreaterEqual(counts["fields"], 4)
        self.assertEqual(counts["flows"], 1)
        self.assertEqual(counts["objects"], 1)
        self.assertEqual(counts["coverage_surfaces"], 1)
        self.assertEqual(counts["behaviors"], 1)
        self.assertEqual(counts["observations"], 2)
        self.assertEqual(counts["hypotheses"], 2)
        self.assertEqual(counts["global_params"], 5)
        self.assertEqual(counts["header_observations"], 8)
        manifest = json.loads((self.out / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["counts"]["header_observations"], 8)

    def test_dom_sanitization_and_skip(self):
        con = sqlite3.connect(self.index)
        rows = con.execute("select location_id, name, details_json from fields where location_kind='dom'").fetchall()
        con.close()
        self.assertEqual(len(rows), 1)
        self.assertTrue(any(r[1] == "search-input" for r in rows))
        text = json.dumps(rows)
        self.assertNotIn("person@example.test", text)
        self.assertNotIn("Secret name", text)
        self.assertNotIn("<img", text)
        brief = (self.out / "SURFACE-BRIEF.md").read_text(encoding="utf-8")
        self.assertIn("dom_inputs_skipped_low_signal", brief)
        self.assertIn("View candidate counts", brief)
        self.assertIn("Source freshness", brief)

    def test_asset_url_not_route_location(self):
        con = sqlite3.connect(self.index)
        n = con.execute("select count(*) from locations where path='/static/app.js'").fetchone()[0]
        con.close()
        self.assertEqual(n, 0)
        gaps = (self.out / "gaps.jsonl").read_text(encoding="utf-8")
        self.assertIn("url_rows_without_route_location", gaps)

    def test_dotted_rpc_placeholder_bridges(self):
        pkt = query.packet(self.index, location_id="rpc:updatedocumentaclapi")
        self.assertTrue(any(e["relation"] == "http_bridge" and e["dst_id"] == "route:app.example.test:/_ajax/documents/*/acl"
                            for e in pkt["edges"]))
        self.assertIn("https://app.example.test/_ajax/documents/DAHdu1jToE0/acl",
                      {u["canonical_url"] for u in pkt["urls"]})

    def test_xss_query_and_packet_join(self):
        data = query.query_locations(self.index, view="xss", limit=50)
        self.assertGreater(data["total_candidates"], 0)
        ids = {r["location_id"] for r in data["results"]}
        self.assertIn("rpc:createsubmission", ids)
        pkt = query.packet(self.index, location_id="rpc:createsubmission")
        self.assertEqual(pkt["location"]["location_id"], "rpc:createsubmission")
        names = {f["name"] for f in pkt["fields"]}
        self.assertIn("title", names)
        self.assertIn("document", names)
        self.assertTrue(any(e["relation"] == "http_bridge" and e["dst_id"] == "route:app.example.test:/_ajax/form/submissions"
                            for e in pkt["edges"]))
        seed_pkt = query.packet(self.index, seed="createsubmission")
        self.assertEqual(seed_pkt["location"]["location_id"], "rpc:createsubmission")

    def test_idor_dynamic_path_and_seed_preference(self):
        data = query.query_locations(self.index, view="idor", limit=50)
        ids = {r["location_id"] for r in data["results"]}
        self.assertIn("route:app.example.test:/design/*/edit", ids)
        pkt = query.packet(self.index, seed="/design/DAHdu1jToE0/edit")
        self.assertEqual(pkt["location"]["location_id"], "route:app.example.test:/design/*/edit")

    def test_latest_pointer_and_observation_ids(self):
        latest_dir = self.root / "recon/surface_index"
        latest_dir.mkdir(parents=True, exist_ok=True)
        (latest_dir / "LATEST").write_text("out\n", encoding="utf-8")
        self.assertEqual(query.resolve_index(self.root, "recon/surface_index/LATEST"), self.index)
        con = sqlite3.connect(self.index)
        obs_db = con.execute("select observation_id from observations order by observation_id").fetchall()
        con.close()
        obs_export = [json.loads(l) for l in (self.out / "observations.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual([r["observation_id"] for r in obs_export], [r[0] for r in obs_db])

    def test_map_freeform_url_not_promoted(self):
        con = sqlite3.connect(self.index)
        bad = con.execute("select count(*) from locations where details_json like '%fixture note%' or path like '% %'").fetchone()[0]
        con.close()
        self.assertEqual(bad, 0)
        gaps = (self.out / "gaps.jsonl").read_text(encoding="utf-8")
        self.assertIn("map_rows_without_valid_url", gaps)

    def test_packet_coverage_is_exact_path(self):
        pkt = query.packet(self.index, location_id="rpc:createsubmission")
        cov_ids = [s["surface_id"] for s in pkt["coverage_surfaces"]]
        self.assertIn("S1", cov_ids)

    def test_js_chunk_locations_packet_and_query(self):
        chunk_id = "js_chunk:static.app.example.test:/web/abc123.js"
        route_id = "route:app.example.test:/design/*/edit"
        con = sqlite3.connect(self.index)
        con.row_factory = sqlite3.Row
        chunk = con.execute("select * from locations where location_id=?", (chunk_id,)).fetchone()
        self.assertEqual(chunk["kind"], "js_chunk")
        edge = con.execute(
            "select src_id, relation, dst_id from edges where src_id=? and relation='loads_js_chunk'",
            (route_id,),
        ).fetchall()
        self.assertIn((route_id, "loads_js_chunk", chunk_id), [tuple(r) for r in edge])
        details = json.loads(chunk["details_json"])
        self.assertEqual(details["js.chunk_locations"]["sha256s"], ["a" * 64])
        route_details = json.loads(con.execute(
            "select details_json from locations where location_id=?", (route_id,)).fetchone()[0])
        self.assertIn("chunk_count", route_details["js.chunk_locations"])
        con.close()

        pkt = query.packet(self.index, seed="https://static.app.example.test/web/abc123.js")
        self.assertEqual(pkt["location"]["location_id"], chunk_id)
        self.assertTrue(any(e["relation"] == "loads_js_chunk" and e["src_id"] == route_id
                            for e in pkt["edges"]))
        route_pkt = query.packet(self.index, seed="/design/DAHdu1jToE0/edit")
        self.assertTrue(any(e["relation"] == "loads_js_chunk" and e["dst_id"] == chunk_id
                            for e in route_pkt["edges"]))
        data = query.query_locations(self.index, view="general", kind="js_chunk",
                                     host="static.app.example.test", limit=10)
        self.assertEqual({r["location_id"] for r in data["results"]}, {chunk_id,
                         "js_chunk:static.app.example.test:/web/def456.js"})

    def test_js_chunk_out_of_scope_chunk_host_is_supporting_evidence(self):
        chunk_id = "js_chunk:cdn.outside.example.net:/web/outside.js"
        route_id = "route:app.example.test:/design/*/edit"
        con = sqlite3.connect(self.index)
        con.row_factory = sqlite3.Row
        chunk = con.execute("select * from locations where location_id=?", (chunk_id,)).fetchone()
        self.assertIsNotNone(chunk)
        details = json.loads(chunk["details_json"])
        self.assertFalse(details["js.chunk_locations"]["chunk_host_in_scope"])
        edge = con.execute(
            "select src_id from edges where dst_id=? and relation='loads_js_chunk'",
            (chunk_id,),
        ).fetchall()
        self.assertIn(route_id, {row["src_id"] for row in edge})
        skipped = con.execute(
            "select * from locations where location_id=?",
            ("js_chunk:static.app.example.test:/web/skip.js",),
        ).fetchone()
        self.assertIsNone(skipped)
        con.close()
        gaps = (self.out / "gaps.jsonl").read_text(encoding="utf-8")
        self.assertIn("js_chunk_out_of_scope_chunk_hosts", gaps)
        self.assertIn("js_chunk_locations_skipped", gaps)
        pkt = query.packet(self.index, seed="https://cdn.outside.example.net/web/outside.js")
        self.assertEqual(pkt["location"]["location_id"], chunk_id)
        self.assertTrue(any(e["relation"] == "loads_js_chunk" and e["src_id"] == route_id
                            for e in pkt["edges"]))

    def test_hypotheses_filtered_to_related_locations(self):
        pkt = query.packet(self.index, seed="/design/DAHdu1jToE0/edit")
        ids = {h["hypothesis_id"] for h in pkt["hypotheses"]}
        self.assertEqual(ids, {"H1"})
        unrelated = query.packet(self.index, location_id="rpc:createsubmission")
        self.assertFalse({h["hypothesis_id"] for h in unrelated["hypotheses"]} & {"H1", "H2"})

    def test_host_filter_includes_bridged_rpc(self):
        data = query.query_locations(self.index, view="general", host="app.example.test", limit=100)
        ids = {r["location_id"] for r in data["results"]}
        self.assertIn("rpc:createsubmission", ids)

    def test_source_staleness_is_reported(self):
        source = self.root / "recon/maps/api/apimap-20261023T215705Z/endpoint_ops.jsonl"
        with source.open("a", encoding="utf-8") as fh:
            fh.write("\n")
        rows = query.list_sources(self.index, self.root)
        row = next(r for r in rows if r["source_id"] == "apimap.endpoint_ops")
        self.assertTrue(row["stale"])
        brief = query.brief(self.index)
        self.assertIn("apimap.endpoint_ops", brief["stale_sources"])

    def test_commit_in_the_wal_makes_the_index_stale(self):
        db = self.root / "recon/url_index/url_index.sqlite"
        writer = sqlite3.connect(db)
        try:
            writer.execute("pragma journal_mode=wal")
            writer.execute("update urls set last_seen=last_seen")
            writer.commit()
            index = Path(build.build_index(self.root, out_dir=self.root / "wal-build", program="fixture",
                                           update_latest=False)["sqlite"])
            self.assertFalse([r for r in query._stale_reasons(index, self.root) if r.startswith("url_index")])
            before = db.stat()
            writer.execute("insert into urls(canonical_url,url_hash,route_hash,param_hash,host,path,param_keys,"
                           "source,first_seen,last_seen) select canonical_url||'x','n1','n2','n3',host,'/new-route',"
                           "param_keys,source,first_seen,last_seen from urls where id=1")
            writer.commit()
            self.assertEqual((before.st_size, before.st_mtime_ns), (db.stat().st_size, db.stat().st_mtime_ns))
            self.assertIn("url_index:changed_since_build", query._stale_reasons(index, self.root))
        finally:
            writer.close()

    def test_url_seed_never_answers_with_another_host(self):
        for seed in ("https://other.example.test/_ajax/form/submissions", "https://other.example.test/nothing-here"):
            with self.assertRaises(KeyError):
                query.packet(self.index, seed=seed)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = cli.main(["packet", "--root", str(self.root), "--index", str(self.index),
                           "--seed", "https://other.example.test/_ajax/form/submissions"])
        self.assertEqual(rc, 2)
        self.assertIn("app.example.test", err.getvalue())  # says who does have that path

    def test_packet_says_how_much_the_limit_cut(self):
        full = query.packet(self.index, seed="https://app.example.test/_ajax/form/submissions")
        total = len(full["fields"])
        self.assertGreater(total, 1)
        self.assertNotIn("fields", full["truncated"])
        cut = query.packet(self.index, seed="https://app.example.test/_ajax/form/submissions", limit=1)
        self.assertEqual(len(cut["fields"]), 1)
        self.assertEqual(cut["location"]["field_count"], total)
        self.assertEqual(cut["totals"]["fields"], total)
        self.assertEqual(cut["truncated"]["fields"], f"showing 1 of {total}")
        self.assertEqual(cut["truncated"]["gaps"], f"showing 1 of {len(full['gaps'])}")
        self.assertIn(f"## Fields (showing 1 of {total})", cli._packet_md(cut))

    def test_missing_at_build_is_not_stale(self):
        rows = query.list_sources(self.index, self.root)
        missing = [r for r in rows if r.get("exists_flag") == 0]
        self.assertTrue(missing)
        self.assertFalse(any(r.get("stale") for r in missing))

    def test_query_compact_by_default_and_details_opt_in(self):
        data = query.query_locations(self.index, view="xss", limit=50)
        self.assertEqual(data["detail_level"], "compact")
        for loc in data["results"]:
            self.assertNotIn("details", loc)
            for f in loc.get("fields") or []:
                self.assertNotIn("details", f)
                self.assertNotIn("evidence", f)
        full = query.query_locations(self.index, view="general", limit=50, include_details=True)
        self.assertEqual(full["detail_level"], "full")
        self.assertTrue(all("details" in loc for loc in full["results"]))

    def test_auto_refresh_when_source_changes(self):
        build.build_index(
            self.root,
            self.root / "recon/surface_index/20261220T000000Z",
            program="fixture",
            update_latest=True,
        )
        first = query.ensure_index(self.root)
        self.assertTrue(first.exists())
        self.assertEqual(query.ensure_index(self.root), first)
        source = self.root / "recon/maps/map.jsonl"
        source.write_text(source.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        second = query.ensure_index(self.root)
        self.assertNotEqual(second, first)
        self.assertTrue(second.exists())
        self.assertEqual(query.resolve_index(self.root, None), second)
        old = query.ensure_index(self.root, "recon/surface_index/20261220T000000Z", refresh=True)
        self.assertEqual(old, first)

    def test_api_surface_mapping_appearance_triggers_refresh(self):
        build.build_index(
            self.root,
            self.root / "recon/surface_index/20261220T000000Z",
            program="fixture",
            update_latest=True,
        )
        first = query.ensure_index(self.root)
        new_ops = self.root / "recon/api_surface_mapping/new-run/operations.jsonl"
        _write_jsonl(new_ops, [{
            "method": "GET", "host": "app.example.test", "path": "/_ajax/new",
            "status": 200, "request_name": "newapi", "source": "fixture",
        }])
        second = query.ensure_index(self.root)
        self.assertNotEqual(second, first)
        self.assertEqual(query.resolve_index(self.root, None), second)

    def test_new_globbed_api_map_file_triggers_refresh(self):
        build.build_index(
            self.root,
            self.root / "recon/surface_index/20261220T000000Z",
            program="fixture",
            update_latest=True,
        )
        first = query.ensure_index(self.root)
        new_ops = self.root / "recon/maps/api/new-run/endpoints.jsonl"
        _write_jsonl(new_ops, [{
            "identity": "GET app.example.test/_ajax/new",
            "method": "GET", "host": "app.example.test",
            "path_template": "/_ajax/new", "status": 200,
            "resp_content_type": "application/json",
            "first_seen": "2026-12-20T00:00:00Z", "count": 1,
        }])
        stale_rows = query.list_sources(first, self.root)
        self.assertTrue(any(
            row.get("stale") and row.get("stale_reason") == "new_matching_files"
            for row in stale_rows
        ))
        brief = query.brief(first)
        self.assertIn("glob:recon/maps/api/*/endpoints.jsonl", brief["stale_sources"])
        second = query.ensure_index(self.root)
        self.assertNotEqual(second, first)
        self.assertEqual(query.resolve_index(self.root, None), second)

    def test_cli_auto_refresh_and_no_refresh(self):
        build.build_index(
            self.root,
            self.root / "recon/surface_index/20261220T000000Z",
            program="fixture",
            update_latest=True,
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["query", "--root", str(self.root), "--view", "xss",
                           "--limit", "1", "--field-limit", "1", "--json"])
        self.assertEqual(rc, 0)
        self.assertIn('"detail_level": "compact"', out.getvalue())
        source = self.root / "recon/maps/map.jsonl"
        source.write_text(source.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        before = (self.root / "recon/surface_index/LATEST").read_text(encoding="utf-8").strip()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["query", "--root", str(self.root), "--view", "xss",
                           "--limit", "1", "--field-limit", "1", "--no-refresh", "--json"])
        self.assertEqual(rc, 0)
        after = (self.root / "recon/surface_index/LATEST").read_text(encoding="utf-8").strip()
        self.assertEqual(before, after)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["query", "--root", str(self.root), "--view", "xss",
                           "--limit", "1", "--field-limit", "1", "--json"])
        self.assertEqual(rc, 0)
        refreshed = (self.root / "recon/surface_index/LATEST").read_text(encoding="utf-8").strip()
        self.assertNotEqual(before, refreshed)

    def test_sources_missing_explicit_index_errors(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["sources", "--root", str(self.root),
                           "--index", "recon/surface_index/nope", "--json"])
        self.assertEqual(rc, 2)
        self.assertIn("surface index not found", err.getvalue())

    def test_views_and_brief(self):
        b = query.brief(self.index)
        self.assertIn("counts", b)
        self.assertIn("xss", b["view_counts"])
        self.assertGreater(b["view_counts"]["xss"], 0)
        md = query.brief_markdown(self.index)
        self.assertIn("# Surface Index Brief", md)

    def test_header_observations_raw_exact_and_derived_classes(self):
        con = sqlite3.connect(self.index)
        con.row_factory = sqlite3.Row
        rows = {r["url"]: dict(r) for r in con.execute("select * from header_observations")}
        con.close()
        strict = rows["https://app.example.test/design/DAHdu1jToE0/edit"]
        self.assertEqual(strict["raw_csp"], STRICT_CSP)
        self.assertEqual(strict["raw_csp_report_only"], STRICT_CSP_RO)
        self.assertEqual(strict["host"], "app.example.test")
        self.assertEqual(strict["path_key"], "/design/*/edit")
        self.assertEqual(strict["location_id"], "route:app.example.test:/design/*/edit")
        self.assertEqual(strict["method"], "GET")
        self.assertEqual(strict["status"], 200)
        self.assertEqual(strict["observed_at"], "2026-12-20T01:02:03Z")
        self.assertEqual(strict["source"], "csp-survey")
        self.assertEqual(strict["evidence_path"], "working/csp-survey.json")
        self.assertEqual(strict["challenge"], 0)
        self.assertEqual(strict["csp_verdict"], "strict")
        self.assertEqual(strict["csp_class"], "strict")
        posture = json.loads(strict["csp_posture_json"])
        self.assertEqual(posture["verdict"], "strict")
        self.assertTrue(posture["enforced"][0]["flags"]["nonce"])
        self.assertTrue(posture["enforced"][0]["flags"]["strict_dynamic"])
        self.assertEqual(rows["https://app.example.test/report-only"]["raw_csp_report_only"],
                         "script-src 'self' https://cdn.example.test")
        self.assertEqual(rows["https://app.example.test/report-only"]["observed_at"],
                         "2026-12-20T01:02:04Z")
        self.assertEqual(rows["https://app.example.test/report-only"]["challenge"], 1)
        self.assertEqual(rows["https://app.example.test/report-only"]["csp_class"], "report-only")
        self.assertEqual(rows["https://app.example.test/inline"]["csp_class"], "weak-inline")
        self.assertEqual(rows["https://app.example.test/no-csp"]["csp_class"], "none")
        self.assertEqual(rows["https://app.example.test/allowlist"]["csp_class"], "host-allowlist")
        self.assertEqual(rows["https://app.example.test/bucket"]["csp_class"], "weak-attacker-host")
        self.assertEqual(rows["https://app.example.test/scheme"]["csp_class"], "weak-scheme-wildcard")
        self.assertEqual(rows["https://app.example.test/nonce"]["csp_class"], "nonce-hash")
        export = [json.loads(line) for line in
                  (self.out / "header_observations.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
        exported = next(row for row in export if row["url"] == strict["url"])
        self.assertEqual(exported["raw_csp"], STRICT_CSP)
        self.assertEqual(exported["raw_csp_report_only"], STRICT_CSP_RO)
        gaps = (self.out / "gaps.jsonl").read_text(encoding="utf-8")
        self.assertIn("header_observations_invalid", gaps)
        brief = query.brief(self.index)
        self.assertEqual(brief["counts"]["header_observations"], 8)
        self.assertEqual(brief["csp_headers"]["count"], 8)
        self.assertEqual(brief["csp_class_counts"]["strict"], 1)
        self.assertEqual(brief["csp_class_counts"]["none"], 1)
        md = (self.out / "SURFACE-BRIEF.md").read_text(encoding="utf-8")
        self.assertIn("| header_observations | 8 |", md)
        self.assertIn("## CSP classes", md)

    def test_query_csp_headers_filters_and_raw_values(self):
        all_rows = query.query_csp_headers(self.index)
        self.assertEqual(all_rows["schema_version"], schema.SCHEMA_VERSION)
        self.assertEqual(all_rows["total"], 8)
        self.assertEqual(all_rows["returned"], 8)
        wildcard = query.query_csp_headers(self.index, host="*.app.example.test")
        self.assertEqual(wildcard["total"], 8)
        strict = query.query_csp_headers(self.index, host="app.example.test", csp_class="strict")
        self.assertEqual(strict["total"], 1)
        row = strict["results"][0]
        self.assertEqual(row["raw_csp"], STRICT_CSP)
        self.assertEqual(row["raw_csp_report_only"], STRICT_CSP_RO)
        self.assertEqual(row["csp_verdict"], "strict")
        self.assertEqual(row["csp_class"], "strict")
        self.assertIsInstance(row["csp_posture"], dict)
        self.assertEqual(row["csp_posture"]["verdict"], "strict")
        by_url = query.query_csp_headers(self.index, url="https://app.example.test/design/DAHdu1jToE0/edit?x=1")
        self.assertEqual(by_url["total"], 1)
        self.assertEqual(by_url["results"][0]["raw_csp"], STRICT_CSP)
        by_path = query.query_csp_headers(self.index, url="/design/DAHdu1jToE0/edit")
        self.assertEqual(by_path["total"], 1)
        self.assertEqual(by_path["results"][0]["raw_csp"], STRICT_CSP)
        limited = query.query_csp_headers(self.index, limit=2)
        self.assertEqual(limited["total"], 8)
        self.assertEqual(limited["returned"], 2)
        self.assertEqual(len(limited["results"]), 2)

    def test_query_locations_and_packet_surface_raw_csp(self):
        data = query.query_locations(self.index, view="general", host="app.example.test", limit=100)
        card = next(r for r in data["results"] if r["location_id"] == "route:app.example.test:/design/*/edit")
        [header] = card["csp_headers"]
        self.assertEqual(header["raw_csp"], STRICT_CSP)
        self.assertEqual(header["raw_csp_report_only"], STRICT_CSP_RO)
        self.assertEqual(header["csp_verdict"], "strict")
        self.assertEqual(header["csp_class"], "strict")
        self.assertEqual(header["url"], "https://app.example.test/design/DAHdu1jToE0/edit")
        self.assertEqual(header["observed_at"], "2026-12-20T01:02:03Z")
        self.assertEqual(header["status"], 200)
        self.assertEqual(header["source"], "csp-survey")
        self.assertEqual(header["evidence_path"], "working/csp-survey.json")
        self.assertEqual(header["challenge"], 0)
        self.assertNotIn("csp_posture", header)
        full = query.query_locations(self.index, view="general", host="app.example.test", limit=100,
                                     include_details=True)
        full_card = next(r for r in full["results"] if r["location_id"] == "route:app.example.test:/design/*/edit")
        self.assertEqual(full_card["csp_headers"][0]["csp_posture"]["verdict"], "strict")
        pkt = query.packet(self.index, location_id="route:app.example.test:/design/*/edit")
        [pkt_header] = pkt["header_observations"]
        self.assertEqual(pkt_header["raw_csp"], STRICT_CSP)
        self.assertEqual(pkt_header["raw_csp_report_only"], STRICT_CSP_RO)
        self.assertEqual(pkt_header["csp_class"], "strict")
        self.assertEqual(pkt_header["csp_posture"]["verdict"], "strict")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["packet", "--root", str(self.root), "--index", str(self.index),
                           "--location-id", "route:app.example.test:/design/*/edit", "--format", "md"])
        self.assertEqual(rc, 0)
        md = out.getvalue()
        self.assertIn("## Header observations (1)", md)
        self.assertIn("Content-Security-Policy:", md)
        self.assertIn("class=`strict`", md)
        self.assertIn(STRICT_CSP, md)
        self.assertIn(STRICT_CSP_RO, md)

    def test_csp_cli_json_and_markdown(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["csp", "--root", str(self.root), "--index", str(self.index),
                           "--host", "app.example.test", "--class", "strict", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["schema_version"], schema.SCHEMA_VERSION)
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["returned"], 1)
        self.assertEqual(data["results"][0]["raw_csp"], STRICT_CSP)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cli.main(["csp", "--root", str(self.root), "--index", str(self.index),
                           "--url", "/design/DAHdu1jToE0/edit", "--format", "md"])
        self.assertEqual(rc, 0)
        md = out.getvalue()
        self.assertIn("# Surface Index CSP headers", md)
        self.assertIn("class: `strict`", md)
        self.assertIn(STRICT_CSP, md)

    def test_header_missing_source_gap_and_scope_skip(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _create_fixture(root)
            header_file = root / "recon/headers/header_observations.jsonl"
            _write_jsonl(header_file, [
                {"url": "https://app.example.test/design/DAHdu1jToE0/edit", "csp": STRICT_CSP},
                {"url": "https://evil.invalid/x", "csp": "script-src 'self'"},
            ])
            (root / "context/in-scope.txt").write_text("https://*.example.test\n", encoding="utf-8")
            result = build.build_index(root, root / "out", program="fixture", update_latest=False)
            con = sqlite3.connect(result["sqlite"])
            urls = [row[0] for row in con.execute("select url from header_observations")]
            con.close()
            self.assertEqual(urls, ["https://app.example.test/design/DAHdu1jToE0/edit"])
            gaps = (root / "out/gaps.jsonl").read_text(encoding="utf-8")
            self.assertIn("header_observations_out_of_scope", gaps)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            result = build.build_index(root, root / "out", program="fixture", update_latest=False)
            gaps = [json.loads(line) for line in
                    (root / "out/gaps.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
            self.assertTrue(any(g["kind"] == "missing_or_unloaded_source"
                                and g["source_id"] == "headers.observations" for g in gaps))
            self.assertEqual(result["counts"]["header_observations"], 0)

    def test_schema_version_staleness_and_old_snapshot_guard(self):
        snap = self.root / "recon/surface_index/20261220T000000Z"
        build.build_index(self.root, snap, program="fixture", update_latest=True)
        first = query.ensure_index(self.root)
        self.assertEqual(first, snap / "surface_index.sqlite")
        con = sqlite3.connect(first)
        con.execute("update meta set value='surface_index/1' where key='schema_version'")
        con.commit()
        con.close()
        self.assertIn(f"schema_version:surface_index/1->{schema.SCHEMA_VERSION}",
                      query._stale_reasons(first, self.root))
        refreshed = query.ensure_index(self.root)
        self.assertNotEqual(refreshed, first)
        con = sqlite3.connect(refreshed)
        self.assertEqual(con.execute("select value from meta where key='schema_version'").fetchone()[0],
                         schema.SCHEMA_VERSION)
        con.close()
        old = self.root / "recon/surface_index/old-v1"
        old.mkdir(parents=True, exist_ok=True)
        old_db = old / "surface_index.sqlite"
        old_db.write_bytes(refreshed.read_bytes())
        con = sqlite3.connect(old_db)
        con.executescript("""
            DROP TABLE header_observations;
            CREATE TABLE behaviors_old (
                behavior_id TEXT PRIMARY KEY, name TEXT, kinds_json TEXT, summary TEXT,
                urls_json TEXT, tags_json TEXT, anchors_json TEXT, path TEXT, timestamp TEXT,
                agent TEXT, run_id TEXT
            );
            INSERT INTO behaviors_old SELECT behavior_id, name, kinds_json, summary, urls_json,
                tags_json, anchors_json, path, timestamp, agent, run_id FROM behaviors;
            DROP TABLE behaviors;
            ALTER TABLE behaviors_old RENAME TO behaviors;
            UPDATE meta SET value='surface_index/1' WHERE key='schema_version';
            PRAGMA user_version = 1;
        """)
        con.commit()
        con.close()
        self.assertEqual(query.query_csp_headers(old_db)["results"], [])
        locs = query.query_locations(old_db, view="general", limit=10)
        self.assertFalse(any(r.get("csp_headers") for r in locs["results"]))
        pkt = query.packet(old_db, seed="/design/DAHdu1jToE0/edit")
        self.assertEqual(pkt["header_observations"], [])
        self.assertIn("behaviors", pkt)
        brief = query.brief(old_db)
        self.assertIsNone(brief["counts"]["header_observations"])
        self.assertEqual(brief["csp_class_counts"], {})
        self.assertIn(f"schema_version:surface_index/1->{schema.SCHEMA_VERSION}",
                      query._stale_reasons(old_db, self.root))
        self.assertEqual(query.ensure_index(self.root, str(old_db), refresh=True), old_db)

    def test_behavior_raw_control_ingested_and_packet_markdown(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _create_fixture(root)
            raw = "script-src 'nonce-AbC+/=' 'strict-dynamic';\n```html\n<img src=x>\n"
            card_dir = root / "recon/maps/_behaviors/csp-card"
            card_dir.mkdir(parents=True, exist_ok=True)
            (card_dir / "control.json").write_text(
                json.dumps({"id": "csp-card", "name": "CSP card", "raw_control": raw}), encoding="utf-8")
            broken = root / "recon/maps/_behaviors/broken-card"
            broken.mkdir(parents=True, exist_ok=True)
            (broken / "control.json").write_text("{not json", encoding="utf-8")
            behaviors_file = root / "recon/maps/application_behaviors.jsonl"
            existing = [json.loads(line) for line in behaviors_file.read_text(encoding="utf-8").splitlines() if line.strip()]
            existing.extend([
                {"id": "csp-card", "name": "CSP card", "kinds": ["control", "csp"],
                 "summary": "raw control card", "urls": ["https://app.example.test/design/DAHdu1jToE0/edit"],
                 "tags": ["control", "csp"], "path": "_behaviors/csp-card/index.md",
                 "timestamp": "2026-12-20T00:00:00Z"},
                {"id": "broken-card", "name": "Broken card", "kinds": ["control"],
                 "summary": "corrupt card", "urls": ["https://app.example.test/design/DAHdu1jToE0/edit"],
                 "tags": ["control"], "path": "_behaviors/broken-card/index.md",
                 "timestamp": "2026-12-20T00:00:00Z"},
            ])
            _write_jsonl(behaviors_file, existing)
            result = build.build_index(root, root / "out", program="fixture", update_latest=False)
            index = Path(result["sqlite"])
            con = sqlite3.connect(index)
            rows = {row[0]: row[1] for row in con.execute("select behavior_id, raw_control from behaviors")}
            con.close()
            self.assertEqual(rows["csp-card"], raw)
            self.assertIsNone(rows["broken-card"])
            self.assertIsNone(rows["fixture-behavior"])
            export = [json.loads(line) for line in
                      (root / "out/behaviors.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
            exported = next(row for row in export if row["behavior_id"] == "csp-card")
            self.assertEqual(exported["raw_control"], raw)
            pkt = query.packet(index, seed="/design/DAHdu1jToE0/edit")
            pkt_behavior = next(b for b in pkt["behaviors"] if b["behavior_id"] == "csp-card")
            self.assertEqual(pkt_behavior["raw_control"], raw)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cli.main(["packet", "--root", str(root), "--index", str(index),
                               "--seed", "/design/DAHdu1jToE0/edit", "--format", "md"])
            self.assertEqual(rc, 0)
            md = out.getvalue()
            self.assertIn("Raw control:", md)
            self.assertIn("````\n" + raw + "````", md)

    def test_source_loader_missing_sources_do_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            data, statuses = sources.load_all(Path(td))
            self.assertTrue(statuses)
            self.assertTrue(any(s["loaded"] == 0 for s in statuses))
            header_status = next(s for s in statuses if s["source_id"] == "headers.observations")
            self.assertEqual(header_status["loaded"], 0)
            self.assertTrue(header_status["error"])


class SurfaceIngestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ids = _create_surface_fixture(self.root)
        self.out = self.root / "out"
        self.result = build.build_index(self.root, self.out, program="fixture", update_latest=False)
        self.index = self.out / "surface_index.sqlite"
        self.route_lid = "route:app.example.test:/design/*/edit"
        self.root_lid = f"surface:{self.ids['root_id']}"
        self.sub_lid = f"surface:{self.ids['sub_id']}"
        self.billing_lid = f"surface:{self.ids['billing_id']}"
        self.email_lid = f"dom_control:{self.ids['ctrl_email_id']}"
        self.label_lid = f"dom_control:{self.ids['ctrl_label_id']}"
        self.selector_lid = f"dom_control:{self.ids['ctrl_selector_id']}"

    def tearDown(self):
        self.tmp.cleanup()

    def test_sources_loaded_with_counts(self):
        data, statuses = sources.load_all(self.root)
        self.assertEqual(len(data["app_surface_nodes"]), self.ids["surface_rows"])
        self.assertEqual(len(data["app_dom_controls"]), self.ids["control_rows"])
        node_status = next(s for s in statuses if s["source_id"] == "app.surface_nodes")
        ctrl_status = next(s for s in statuses if s["source_id"] == "app.dom_controls")
        self.assertEqual(node_status["exists_flag"], 1)
        self.assertEqual(node_status["loaded"], 1)
        self.assertEqual(node_status["records"], self.ids["surface_rows"])
        self.assertEqual(ctrl_status["exists_flag"], 1)
        self.assertEqual(ctrl_status["loaded"], 1)
        self.assertEqual(ctrl_status["records"], self.ids["control_rows"])

    def test_surface_and_control_locations_fields_dedupe(self):
        con = sqlite3.connect(self.index)
        con.row_factory = sqlite3.Row
        try:
            root = con.execute("select * from locations where location_id=?", (self.root_lid,)).fetchone()
            self.assertIsNotNone(root)
            self.assertEqual(root["kind"], "surface")
            self.assertEqual(root["host"], "app.example.test")
            self.assertEqual(root["path"], "/design/DAHdu1jToE0/edit")
            self.assertEqual(root["path_key"], "/design/*/edit")
            self.assertEqual(root["operation"], "root")
            self.assertEqual(root["auth_state"], "user:blue")
            self.assertEqual(root["name"], "Editor page latest")
            self.assertEqual(root["freshness"], "2026-12-22T12:00:00Z")
            root_details = json.loads(root["details_json"])["app.surface_nodes"]
            self.assertEqual(root_details["build"], "build-latest")
            self.assertEqual(root_details["notes"], "latest root")
            self.assertEqual(root_details["observed_by"], {"agent_id": "coord", "run_id": "run-2"})
            self.assertEqual(root_details["state_key"], "root")
            self.assertEqual(root_details["loaded_js_chunks"],
                             ["https://static.app.example.test/web/abc123.js"])
            self.assertEqual(root_details["route_id"], "R1")
            self.assertEqual(
                con.execute("select count(*) from locations where location_id=?",
                            (self.root_lid,)).fetchone()[0],
                1,
            )

            sub = con.execute("select * from locations where location_id=?", (self.sub_lid,)).fetchone()
            self.assertEqual(sub["operation"], "invite-dialog")
            self.assertEqual(sub["auth_state"], "user:admin")
            self.assertEqual(sub["path_key"], "/design/*/edit")
            sub_details = json.loads(sub["details_json"])["app.surface_nodes"]
            self.assertEqual(sub_details["parent_id"], self.ids["root_id"])
            self.assertEqual(sub_details["trigger"], ["click Invite people"])
            self.assertEqual(sub_details["snapshot_path"], "recon/maps/_app/snapshots/invite.json")

            self.assertIsNotNone(
                con.execute("select 1 from locations where location_id=?", (self.billing_lid,)).fetchone()
            )
            self.assertIsNotNone(
                con.execute(
                    "select 1 from locations where location_id=?",
                    (f"surface:{self.ids['orphan_node_id']}",),
                ).fetchone()
            )
            outside = con.execute(
                "select count(*) from locations where host='evil.invalid' or location_id like 'surface:SN-invalid%'"
            ).fetchone()[0]
            self.assertEqual(outside, 0)

            email = con.execute("select * from locations where location_id=?", (self.email_lid,)).fetchone()
            self.assertIsNotNone(email)
            self.assertEqual(email["kind"], "dom_control")
            self.assertEqual(email["host"], "app.example.test")
            self.assertEqual(email["path"], "/design/DAHdu1jToE0/edit")
            self.assertEqual(email["path_key"], "/design/*/edit")
            self.assertEqual(email["auth_state"], "user:admin")
            self.assertEqual(email["operation"], "dom_control")
            self.assertEqual(email["name"], "email")
            self.assertEqual(email["freshness"], "2026-12-22T12:01:30Z")
            email_details = json.loads(email["details_json"])["app.dom_controls"]
            self.assertEqual(email_details["label"], "Invite by email (latest)")
            self.assertFalse(email_details["visible"])
            self.assertEqual(email_details["selector"], 'form > input[name="email"]')
            self.assertEqual(email_details["frame"], "top")
            self.assertEqual(email_details["shadow_path"], [])
            self.assertEqual(email_details["input_type"], "email")
            self.assertEqual(email_details["role"], "textbox")
            self.assertEqual(email_details["constraints"]["maxlength"], 320)
            self.assertEqual(email_details["surface_node_id"], self.ids["sub_id"])
            self.assertEqual(
                con.execute("select count(*) from locations where location_id=?",
                            (self.email_lid,)).fetchone()[0],
                1,
            )

            fields = con.execute(
                "select * from fields where location_id=? order by name", (self.email_lid,)
            ).fetchall()
            self.assertEqual(len(fields), 1)
            field = fields[0]
            self.assertEqual(field["name"], "email")
            self.assertEqual(field["location_kind"], "dom")
            self.assertEqual(field["attacker_controlled"], 1)
            constraints = json.loads(field["constraints_json"])
            self.assertIn({"name": "required", "value": True}, constraints)
            self.assertIn({"name": "maxlength", "value": 320}, constraints)
            self.assertTrue(json.loads(field["hints_json"])["dom_input"])

            label = con.execute(
                "select l.*, f.name as field_name from locations l join fields f on f.location_id=l.location_id "
                "where l.location_id=?", (self.label_lid,)
            ).fetchone()
            self.assertEqual(label["auth_state"], "user:blue")
            self.assertEqual(label["field_name"], "Open invite dialog")
            selector = con.execute(
                "select l.*, f.name as field_name from locations l join fields f on f.location_id=l.location_id "
                "where l.location_id=?", (self.selector_lid,)
            ).fetchone()
            self.assertEqual(selector["field_name"], 'div[role="textbox"]')
            selector_details = json.loads(selector["details_json"])["app.dom_controls"]
            self.assertEqual(selector_details["aria"]["aria_label"], "Message body")
            self.assertEqual(selector_details["frame"], "https://app.example.test/embed")
            self.assertEqual(selector_details["shadow_path"], ["open", "shadow-root"])

            orphan_lid = f"dom_control:{self.ids['orphan_control_id']}"
            self.assertIsNone(
                con.execute("select 1 from locations where location_id=?", (orphan_lid,)).fetchone()
            )
            self.assertEqual(
                con.execute("select count(*) from locations where location_id like 'dom_control:DC-nope%'").fetchone()[0],
                0,
            )
        finally:
            con.close()

    def test_edges_chunks_and_gaps(self):
        con = sqlite3.connect(self.index)
        try:
            edges = set(con.execute(
                "select src_kind, src_id, relation, dst_kind, dst_id from edges"
            ).fetchall())
            self.assertIn(("route", self.route_lid, "has_surface", "surface", self.root_lid), edges)
            self.assertIn(("route", self.route_lid, "has_surface", "surface", self.sub_lid), edges)
            self.assertIn(("surface", self.root_lid, "parent_of", "surface", self.sub_lid), edges)
            abc = "js_chunk:static.app.example.test:/web/abc123.js"
            def456 = "js_chunk:static.app.example.test:/web/def456.js"
            billing_chunk = "js_chunk:static.app.example.test:/web/billing.js"
            self.assertIn(("surface", self.root_lid, "loads_js_chunk", "js_chunk", abc), edges)
            self.assertNotIn(("surface", self.root_lid, "loads_js_chunk", "js_chunk", def456), edges)
            self.assertIn(("surface", self.sub_lid, "loads_js_chunk", "js_chunk", def456), edges)
            self.assertIn(("surface", self.billing_lid, "loads_js_chunk", "js_chunk", billing_chunk), edges)
            self.assertIn(("surface", self.sub_lid, "contains_control", "dom_control", self.email_lid), edges)
            self.assertIn(("surface", self.root_lid, "contains_control", "dom_control", self.label_lid), edges)
            self.assertIn(("surface", self.root_lid, "contains_control", "dom_control", self.selector_lid), edges)

            created_chunk = con.execute(
                "select kind, host, path_key, details_json from locations where location_id=?",
                (billing_chunk,),
            ).fetchone()
            self.assertEqual(created_chunk[0], "js_chunk")
            self.assertEqual(created_chunk[1], "static.app.example.test")
            self.assertEqual(created_chunk[2], "/web/billing.js")
            self.assertIn("app.surface_nodes", json.loads(created_chunk[3]))
        finally:
            con.close()

        gaps = [json.loads(line) for line in
                (self.out / "gaps.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
        by_kind = {g["kind"]: g for g in gaps}
        for kind in (
            "surface_nodes_invalid", "surface_nodes_out_of_scope",
            "surface_nodes_missing_parent", "surface_nodes_without_route",
            "surface_chunks_invalid", "dom_controls_invalid", "dom_controls_orphaned",
        ):
            self.assertIn(kind, by_kind)
        def gap_details(kind):
            return json.loads(by_kind[kind]["details_json"])
        self.assertEqual(gap_details("surface_nodes_invalid")["skipped"], 1)
        self.assertEqual(gap_details("surface_nodes_out_of_scope")["skipped"], 1)
        self.assertEqual(gap_details("surface_nodes_missing_parent")["rows"], 1)
        self.assertEqual(gap_details("dom_controls_invalid")["skipped"], 1)
        self.assertEqual(gap_details("dom_controls_orphaned")["skipped"], 1)

    def test_xss_query_includes_surfaces_and_controls(self):
        data = query.query_locations(self.index, view="xss", limit=100)
        by_id = {r["location_id"]: r for r in data["results"]}
        for lid in (self.root_lid, self.sub_lid, self.billing_lid,
                    self.email_lid, self.selector_lid):
            self.assertIn(lid, by_id)
        self.assertIn("surface_location", by_id[self.root_lid]["candidate_reasons"])
        self.assertIn("dom_control_location", by_id[self.email_lid]["candidate_reasons"])

        dom_input_lid = "dom:app.example.test:/design/*/edit:search-input"
        self.assertIn(dom_input_lid, by_id)
        self.assertIn("dom_input_location", by_id[dom_input_lid]["candidate_reasons"])

        if self.route_lid in by_id:
            ids = [r["location_id"] for r in data["results"]]
            self.assertLess(ids.index(self.route_lid), ids.index(self.root_lid))

        controls = query.query_locations(self.index, view="xss", kind="dom_control", limit=50)
        self.assertEqual({r["location_id"] for r in controls["results"]},
                         {self.email_lid, self.selector_lid})
        # A button opens a state; it is not an input, so only the general view lists it.
        general = query.query_locations(self.index, view="general", kind="dom_control", limit=50)
        self.assertIn(self.label_lid, {r["location_id"] for r in general["results"]})
        surfaces = query.query_locations(self.index, view="general", kind="surface", limit=50)
        self.assertTrue({self.root_lid, self.sub_lid, self.billing_lid} <=
                        {r["location_id"] for r in surfaces["results"]})

    def test_packet_seed_by_surface_control_and_url(self):
        pkt = query.packet(self.index, seed=self.ids["root_id"])
        self.assertEqual(pkt["location"]["location_id"], self.root_lid)
        related = set(pkt["related_location_ids"])
        for lid in (self.sub_lid, self.route_lid, self.email_lid, self.label_lid,
                    self.selector_lid,
                    "js_chunk:static.app.example.test:/web/abc123.js",
                    "js_chunk:static.app.example.test:/web/def456.js"):
            self.assertIn(lid, related)
        relations = {e["relation"] for e in pkt["edges"]}
        self.assertTrue({"has_surface", "parent_of", "loads_js_chunk", "contains_control"} <= relations)

        prefixed = query.packet(self.index, seed=f"surface:{self.ids['root_id']}")
        self.assertEqual(prefixed["location"]["location_id"], self.root_lid)

        ctrl_pkt = query.packet(self.index, seed=self.ids["ctrl_email_id"])
        self.assertEqual(ctrl_pkt["location"]["location_id"], self.email_lid)
        self.assertEqual([f["name"] for f in ctrl_pkt["fields"]], ["email"])
        self.assertEqual(ctrl_pkt["fields"][0]["attacker_controlled"], 1)
        self.assertIn(self.sub_lid, set(ctrl_pkt["related_location_ids"]))
        self.assertIn(self.root_lid, set(ctrl_pkt["related_location_ids"]))
        self.assertIn(self.route_lid, set(ctrl_pkt["related_location_ids"]))
        self.assertTrue(any(
            e["src_id"] == self.sub_lid and e["relation"] == "contains_control"
            and e["dst_id"] == self.email_lid
            for e in ctrl_pkt["edges"]
        ))

        url_pkt = query.packet(self.index, seed="https://app.example.test/design/DAHdu1jToE0/edit")
        self.assertEqual(url_pkt["location"]["location_id"], self.route_lid)
        url_related = set(url_pkt["related_location_ids"])
        for lid in (self.root_lid, self.sub_lid, self.email_lid, self.label_lid):
            self.assertIn(lid, url_related)
        self.assertTrue(any(
            e["relation"] == "contains_control" and e["dst_id"] == self.email_lid
            for e in url_pkt["edges"]
        ))

        billing_pkt = query.packet(self.index, seed="https://app.example.test/settings/billing")
        self.assertEqual(billing_pkt["location"]["location_id"], self.billing_lid)

        path_pkt = query.packet(self.index, seed="/design/DAHdu1jToE0/edit")
        self.assertEqual(path_pkt["location"]["location_id"], self.route_lid)
        self.assertIn(self.root_lid, set(path_pkt["related_location_ids"]))
        billing_path_pkt = query.packet(self.index, seed="/settings/billing")
        self.assertEqual(billing_path_pkt["location"]["location_id"], self.billing_lid)


if __name__ == "__main__":
    unittest.main()
