#!/usr/bin/env python3
"""Deterministic tests for the derived Surface Index (offline, temp fixture)."""
from __future__ import annotations

import contextlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from agents.surface_index import build, cli, query, schema, sources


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
    _write_jsonl(root / "recon/map/endpoint_map.jsonl", [
        {"host": "app.example.test", "route": "/design/DAHdu1jToE0/edit", "lanes": ["web"], "source": "fixture"}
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
                     "edges.jsonl", "behaviors.jsonl", "observations.jsonl", "coverage_surfaces.jsonl",
                     "coverage_assessments.jsonl", "gaps.jsonl"):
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

    def test_source_loader_missing_sources_do_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            data, statuses = sources.load_all(Path(td))
            self.assertTrue(statuses)
            self.assertTrue(any(s["loaded"] == 0 for s in statuses))


if __name__ == "__main__":
    unittest.main()
