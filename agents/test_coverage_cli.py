"""Subprocess contract for dedicated coverage commands and legacy aliases."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent


class _CoverageCliBase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.common = ["--program", "sample", "--family", "web_bounty", "--lane", "web",
                       "--root", self.tmp.name]
        (Path(self.tmp.name) / "web_bounty/sample/web").mkdir(parents=True)  # discover needs an existing lane
        # assess requires an attributed agent; subprocesses inherit this identity.
        environment = mock.patch.dict(os.environ, {"ME_AGENT": "coverage-test"})
        environment.start()
        self.addCleanup(environment.stop)

    def invoke(self, owner: str, command: str, *options: str) -> dict:
        result = subprocess.run(
            [sys.executable, str(REPO_ROOT / "agents" / owner), command, *self.common, *options],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)


class CoverageCliTests(_CoverageCliBase):
    def test_both_cli_names_accept_new_and_legacy_review_alias_with_canonical_output(self) -> None:
        surface_id = self.invoke("coverage.py", "discover", "--kind", "route", "--host", "shop.example",
                                 "--surface-key", "GET /search", "--class-name", "xss",
                                 "--source-ref", "map/routes.jsonl", "--run-id", "map-1")["surface_ids"][0]
        self.assertEqual(self.invoke("me_ledger.py", "surface-brief")["counts"], {"no_assessment": 1})
        for owner, command, status in (("coverage.py", "assess", "bounded_review"),
                                       ("me_ledger.py", "surface-assess", "exhausted")):
            assessed = self.invoke(owner, command, "--surface-id", surface_id,
                                   "--class-name", "xss", "--expected-fingerprint", "",
                                   "--status", status, "--reason", "specific renderer reviewed",
                                   "--boundary", "search text renderer", "--axis", "encoding",
                                   "--reopen-when", "a new results build",
                                   "--evidence-ref", "A-123")
            self.assertEqual(assessed["status"], "bounded_review")
        self.assertEqual(self.invoke("coverage.py", "brief")["counts"], {"bounded_review": 1})
        self.assertEqual([event["status"] for event in self.invoke("me_ledger.py", "surface-history",
                         "--surface-id", surface_id, "--class-name", "xss")["events"]],
                         ["bounded_review", "bounded_review"])

    def test_dedicated_commands_share_state_and_json_contract_with_legacy(self) -> None:
        discovered = self.invoke("coverage.py", "discover", "--kind", "route", "--host", "shop.example",
                                 "--surface-key", "/account", "--class-name", "xss",
                                 "--source-ref", "map/routes.jsonl", "--run-id", "map-1",
                                 "--fingerprint", "v1")
        self.assertEqual(discovered["discovered"], 1)
        surface_id = discovered["surface_ids"][0]
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "xss"),
                         self.invoke("me_ledger.py", "surface-brief", "--class-name", "xss"))
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "xss")["counts"],
                         {"no_assessment": 1})
        assessed = self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "xss",
                               "--status", "blocked", "--expected-fingerprint", "v1",
                               "--evidence-ref", "A-123", "--reason", "fixture missing",
                               "--reopen-when", "owned fixture available", "--run-id", "review-1")
        self.assertEqual(assessed["status"], "blocked")
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "xss")["counts"],
                         {"blocked": 1})
        self.assertEqual(self.invoke("coverage.py", "history", "--surface-id", surface_id,
                                     "--class-name", "xss"),
                         self.invoke("me_ledger.py", "surface-history", "--surface-id", surface_id,
                                     "--class-name", "xss"))
        self.assertEqual(self.invoke("coverage.py", "history", "--surface-id", surface_id,
                                     "--class-name", "xss")["events"][0]["evidence_refs"], ["A-123"])
        # Legacy discovery and assessment remain writers to the same dedicated index.
        self.assertEqual(self.invoke("me_ledger.py", "surface-discover", "--kind", "route",
                                     "--host", "shop.example", "--surface-key", "/checkout",
                                     "--class-name", "idor", "--source-ref", "map/routes.jsonl",
                                     "--run-id", "map-2")["discovered"], 1)
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "idor")["counts"],
                         {"no_assessment": 1})
        self.invoke("me_ledger.py", "surface-assess", "--surface-id", surface_id, "--class-name", "xss",
                    "--status", "in_progress", "--expected-fingerprint", "v1", "--evidence-ref", "A-124",
                    "--reason", "fixture available", "--run-id", "review-2")
        self.assertEqual([event["status"] for event in self.invoke(
            "coverage.py", "history", "--surface-id", surface_id, "--class-name", "xss")["events"]],
            ["blocked", "in_progress"])

    def test_xss_canary_plan_imports_fields_as_untested_without_canaries(self) -> None:
        source = Path(self.tmp.name) / "candidate-urls.jsonl"
        source.write_text(json.dumps({"url": "https://shop.example/search?q=hat&sort=asc&session_token=secret"})
                          + "\n" + json.dumps({"url": "https://shop.example/profile", "method": "POST",
                                                  "json_fields": {"name": "Ada"}}) + "\n")
        plan_dir = Path(self.tmp.name) / "plan"
        script = REPO_ROOT / "skills/xss/scripts/xss_canary_mapper.py"
        planned = subprocess.run([sys.executable, str(script), "plan", "--input", str(source),
                                  "--out-dir", str(plan_dir), "--run-id", "map-1"],
                                 cwd=REPO_ROOT, capture_output=True, text=True)
        self.assertEqual(planned.returncode, 0, planned.stderr)
        imported = self.invoke("coverage.py", "discover", "--xss-canary-sources",
                               str(plan_dir / "sources.jsonl"), "--source-ref",
                               "recon/xss/map-1/sources.jsonl")
        self.assertEqual(imported["discovered"], 3)
        brief = self.invoke("coverage.py", "brief", "--class-name", "xss")
        self.assertEqual(brief["counts"], {"no_assessment": 3})
        self.assertEqual({item["input_key"] for item in brief["items"]}, {"query:q", "query:sort", "json:name"})
        self.assertEqual({item["surface_key"] for item in brief["items"]}, {"GET /search", "POST /profile"})
        self.assertEqual({item["consumer"] for item in brief["items"]}, {""})
        self.assertTrue(all(item["source_ref"].startswith("recon/xss/map-1/sources.jsonl:")
                            for item in brief["items"]))
        self.assertEqual(self.invoke("coverage.py", "discover", "--xss-canary-sources",
                                     str(plan_dir / "sources.jsonl"), "--source-ref",
                                     "recon/xss/map-1/sources.jsonl")["surface_ids"], imported["surface_ids"])
        serialized = json.dumps(brief)
        self.assertNotIn("GHOST_XSS", serialized)
        self.assertNotIn("session_token", serialized)
        self.assertNotIn("hat", serialized)

    def test_evidence_audit_links_canonical_attempt_and_mapstore_without_copying_facts(self) -> None:
        from agents.attempts import append_attempt, resolve_attempts_path
        from agents.map_store import MapStore

        run_id = "probe-1"
        path = resolve_attempts_path("sample", family="web_bounty", lane="web",
                                     root_override=self.tmp.name, run_id=run_id)
        attempt = append_attempt(path, {"timestamp": "2026-10-14T00:00:00Z", "tool": "xss_probe",
                                        "target": "https://shop.example/search", "outcome": "warm",
                                        "stop_reason": "browser consumer pending", "detail": "sensitive-probe-detail"})
        maps = MapStore("sample", family="web_bounty", lane="web", root=self.tmp.name)
        observation = maps.write(surface="xss", body="Sensitive reusable fact", scope="surface",
                                 title="Encoding in search", agent="test", run_id=run_id)
        attempt_ref = f"attempt:{run_id}:{attempt['attempt_id']}"
        map_ref = "map:" + observation.relative_to(maps.maps_root).as_posix()
        surface_id = self.invoke("coverage.py", "discover", "--kind", "route", "--host", "shop.example",
                                 "--surface-key", "GET /search", "--input-key", "query:q", "--class-name", "xss",
                                 "--source-ref", "recon/xss/sources.jsonl:1", "--run-id", "mapper-1")["surface_ids"][0]
        rejected = subprocess.run([sys.executable, str(REPO_ROOT / "agents/coverage.py"), "assess",
                                   *self.common, "--surface-id", surface_id, "--class-name", "xss",
                                   "--status", "in_progress", "--expected-fingerprint", "",
                                   "--reason", "browser consumer remains open", "--evidence-ref",
                                   "attempt:probe-1:A-missing"], cwd=REPO_ROOT, capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("evidence reference", rejected.stderr)
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "xss")["counts"],
                         {"no_assessment": 1})
        self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "xss",
                    "--status", "in_progress", "--expected-fingerprint", "",
                    "--reason", "browser consumer remains open", "--evidence-ref", attempt_ref,
                    "--evidence-ref", map_ref, "--evidence-ref", attempt["attempt_id"])
        audited = self.invoke("coverage.py", "verify", "--surface-id", surface_id, "--class-name", "xss")
        self.assertEqual({row["ref"]: row["status"] for row in audited["references"]},
                         {attempt_ref: "resolved", map_ref: "resolved", attempt["attempt_id"]: "unverified"})
        self.assertNotIn("Sensitive reusable fact", json.dumps(audited))
        self.assertNotIn("sensitive-probe-detail", json.dumps(audited))
        maps.update_status(path=observation.relative_to(maps.maps_root).as_posix(),
                           status="archived", reason="historical evidence retained", agent="test")
        self.assertEqual(self.invoke("coverage.py", "verify", "--surface-id", surface_id,
                                     "--class-name", "xss")["references"][1]["status"], "resolved")
        from agents.coverage_evidence import verify_references
        other_lane = verify_references("sample", family="web_bounty", lane="api",
                                       root_override=self.tmp.name, refs=[attempt_ref, map_ref])
        self.assertEqual([row["status"] for row in other_lane], ["missing", "missing"])
        with maps.index_path.open("a", encoding="utf-8") as handle:
            handle.write("{broken-json\n")
        corrupt = verify_references("sample", family="web_bounty", lane="web",
                                    root_override=self.tmp.name,
                                    refs=[map_ref, "map:absent/index.md"])
        self.assertEqual([row["status"] for row in corrupt], ["resolved", "unverified"])

    def test_non_object_attempt_line_cannot_prove_typed_id_absent(self) -> None:
        from agents.coverage_evidence import verify_references
        from agents.attempts import resolve_attempts_path

        path = resolve_attempts_path("sample", family="web_bounty", lane="web",
                                     root_override=self.tmp.name, run_id="probe-1")
        path.parent.mkdir(parents=True, exist_ok=True)
        row = {"attempt_id": "A-present", "timestamp": "2026-10-14T00:00:00Z", "tool": "probe",
               "target": "https://shop.example/", "outcome": "inert", "stop_reason": "encoded"}
        path.write_text(json.dumps(row) + "\n[]\n", encoding="utf-8")
        refs = ["attempt:probe-1:A-present", "attempt:probe-1:A-absent"]
        self.assertEqual([row["status"] for row in verify_references(
            "sample", family="web_bounty", lane="web", root_override=self.tmp.name, refs=refs)],
            ["resolved", "unverified"])

    def test_attempt_row_no_reader_can_see_does_not_back_a_review(self) -> None:
        from agents.attempts import read_attempts, resolve_attempts_path

        path = resolve_attempts_path("sample", family="web_bounty", lane="web",
                                     root_override=self.tmp.name, run_id="probe-1")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"attempt_id":"A-partial","outcome":"blocked","payload_family":"x"}\n', encoding="utf-8")
        self.assertEqual(read_attempts(path), [])
        surface_id = self.invoke("coverage.py", "discover", "--kind", "route", "--host", "shop.example",
                                 "--surface-key", "GET /search", "--class-name", "xss",
                                 "--source-ref", "map/routes.jsonl", "--run-id", "map-1")["surface_ids"][0]
        rejected = subprocess.run([sys.executable, str(REPO_ROOT / "agents/coverage.py"), "assess",
                                   *self.common, "--surface-id", surface_id, "--class-name", "xss",
                                   "--status", "bounded_review", "--expected-fingerprint", "", "--reason", "encoded",
                                   "--boundary", "search text renderer", "--axis", "encoding",
                                   "--reopen-when", "a new build", "--evidence-ref", "attempt:probe-1:A-partial"],
                                  cwd=REPO_ROOT, capture_output=True, text=True)
        self.assertEqual(rejected.returncode, 2)
        self.assertIn("scripts/append_attempt.py", rejected.stderr)
        self.assertEqual(self.invoke("coverage.py", "brief")["counts"], {"no_assessment": 1})

    def test_verify_and_brief_do_not_migrate_older_coverage_database(self) -> None:
        discovered = self.invoke("coverage.py", "discover", "--kind", "route", "--host", "shop.example",
                                 "--surface-key", "GET /search", "--class-name", "xss",
                                 "--source-ref", "map/old.jsonl", "--run-id", "map-old")
        surface_id = discovered["surface_ids"][0]
        self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "xss",
                    "--status", "in_progress", "--expected-fingerprint", "",
                    "--reason", "consumer remains open", "--evidence-ref", "A-legacy")
        db_path = Path(discovered["coverage_path"])
        with sqlite3.connect(db_path) as db:
            db.execute("DROP TABLE surface_sources")
        audited = self.invoke("coverage.py", "verify", "--surface-id", surface_id, "--class-name", "xss")
        self.assertEqual(audited["references"], [{"ref": "A-legacy", "status": "unverified"}])
        brief = self.invoke("coverage.py", "brief", "--class-name", "xss")
        self.assertEqual(brief["items"][0]["sources"],
                         [{"source_ref": "map/old.jsonl", "run_id": "map-old"}])
        with sqlite3.connect(db_path) as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='surface_sources'").fetchone())

    def test_colliding_mapper_inputs_preserve_both_source_provenance(self) -> None:
        inventory = Path(self.tmp.name) / "sources.jsonl"
        base = {"run_id": "map-1", "method": "GET", "vector": "query", "field": "q"}
        inventory.write_text(json.dumps({**base, "source_id": "s1", "url": "https://shop.example/search?q=one"})
                             + "\n" + json.dumps({**base, "source_id": "s2",
                                                    "url": "https://shop.example/search?q=two"}) + "\n")
        imported = self.invoke("coverage.py", "discover", "--xss-canary-sources", str(inventory),
                               "--source-ref", "recon/xss/map-1/sources.jsonl")
        self.assertEqual(imported["discovered"], 1)
        item = self.invoke("coverage.py", "brief", "--class-name", "xss")["items"][0]
        self.assertEqual({source["source_ref"] for source in item["sources"]},
                         {"recon/xss/map-1/sources.jsonl:s1", "recon/xss/map-1/sources.jsonl:s2"})
        self.assertEqual({source["run_id"] for source in item["sources"]}, {"map-1"})
        surface_id = imported["surface_ids"][0]
        self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "xss",
                    "--status", "in_progress", "--expected-fingerprint", "",
                    "--reason", "consumer not yet confirmed", "--evidence-ref", "A-legacy")
        self.invoke("coverage.py", "discover", "--xss-canary-sources", str(inventory),
                    "--source-ref", "recon/xss/map-2/sources.jsonl")
        revisited = self.invoke("coverage.py", "brief", "--class-name", "xss")["items"][0]
        self.assertEqual(revisited["status"], "in_progress")
        self.assertEqual(revisited["source_count"], 4)
        self.assertEqual(len(revisited["sources"]), 4)

    def test_xss_unversioned_adapter_reopens_exhaustion_on_new_mapper_run(self) -> None:
        inventory = Path(self.tmp.name) / "sources.jsonl"
        source = {"source_id": "s1", "run_id": "map-1", "method": "GET", "vector": "query",
                  "field": "q", "url": "https://shop.example/search?q=seed", "canary": "GHOST_XSS_private"}
        inventory.write_text(json.dumps(source) + "\n", encoding="utf-8")
        options = ("--xss-canary-sources", str(inventory), "--source-ref", "recon/xss/sources.jsonl")
        surface_id = self.invoke("coverage.py", "discover", *options)["surface_ids"][0]
        self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "xss",
                    "--status", "bounded_review", "--expected-fingerprint", "", "--reason", "reviewed",
                    "--boundary", "one renderer", "--axis", "quote", "--evidence-ref", "A-1",
                    "--reopen-when", "a new results build")
        self.invoke("coverage.py", "discover", *options)
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "xss")["counts"],
                         {"bounded_review": 1})
        inventory.write_text(json.dumps({**source, "run_id": "map-2"}) + "\n", encoding="utf-8")
        self.invoke("coverage.py", "discover", *options)
        brief = self.invoke("coverage.py", "brief", "--class-name", "xss")
        self.assertEqual(brief["counts"], {"stale": 1})
        self.assertEqual(brief["items"][0]["prior_status"], "bounded_review")
        self.assertEqual({row["run_id"] for row in brief["items"][0]["sources"]}, {"map-1", "map-2"})
        self.assertNotIn("GHOST_XSS", json.dumps(brief))

    def test_xss_canary_import_rolls_back_on_secret_bearing_path(self) -> None:
        inventory = Path(self.tmp.name) / "sources.jsonl"
        base = {"source_id": "s1", "run_id": "map-1", "method": "GET",
                "vector": "query", "field": "q", "canary": "GHOST_XSS_private"}
        inventory.write_text(json.dumps({**base, "url": "https://shop.example/search?q=safe"}) + "\n"
                             + json.dumps({**base, "source_id": "s2",
                                           "url": "https://shop.example/password=private?q=safe"}) + "\n")
        result = subprocess.run([sys.executable, str(REPO_ROOT / "agents/coverage.py"), "discover",
                                 *self.common, "--xss-canary-sources", str(inventory),
                                 "--source-ref", "recon/xss/map-1/sources.jsonl"],
                                cwd=REPO_ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("private", result.stderr)
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "xss")["total"], 0)

    def test_jsonl_inventory_and_validation_errors_preserve_legacy_contract(self) -> None:
        inventory = Path(self.tmp.name) / "inventory.jsonl"
        inventory.write_text(json.dumps({"kind": "graphql_argument", "host": "api.example",
                                         "surface_key": "Checkout.placeOrder", "class_names": ["xss", "idor"],
                                         "source_ref": "map/graphql.jsonl", "run_id": "map-1"}) + "\n")
        imported = self.invoke("coverage.py", "discover", "--input-jsonl", str(inventory))
        self.assertEqual(imported["discovered"], 1)
        self.assertEqual(self.invoke("coverage.py", "brief", "--limit", "1")["next_offset"], 1)
        self.assertEqual(self.invoke("coverage.py", "brief", "--limit", "1", "--offset", "1")["total"], 2)
        for owner, command in (("coverage.py", "assess"), ("me_ledger.py", "surface-assess")):
            result = subprocess.run(
                [sys.executable, str(REPO_ROOT / "agents" / owner), command, *self.common,
                 "--surface-id", imported["surface_ids"][0], "--class-name", "xss", "--status", "blocked",
                 "--expected-fingerprint", "", "--evidence-ref", "A-1", "--reason", "fixture missing"],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["error"], "blocked assessment requires reopen_when")

    def test_live_mapper_to_attempt_map_and_coverage_handoff(self) -> None:
        """A real loopback response and mapper output flow into lane-local evidence."""
        from agents.attempts import append_attempt, resolve_attempts_path
        from agents.map_store import MapStore

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                value = parse_qs(urlsplit(self.path).query).get("q", [""])[0]
                body = f"<h1>{value}</h1>".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]
        source = Path(self.tmp.name) / "fixture-urls.txt"
        source.write_text(f"http://127.0.0.1:{port}/search?q=seed\n"
                          f"http://127.0.0.1:{port}/unvisited?memo=seed\n")
        plan = Path(self.tmp.name) / "plan"
        script = REPO_ROOT / "skills/xss/scripts/xss_canary_mapper.py"

        def mapper(*options: str) -> dict:
            process = subprocess.run([sys.executable, str(script), *options], cwd=REPO_ROOT,
                                     text=True, capture_output=True)
            self.assertEqual(process.returncode, 0, process.stderr)
            return json.loads(process.stdout)

        mapper("plan", "--input", str(source), "--out-dir", str(plan), "--run-id", "lab-1")
        discovered = self.invoke("coverage.py", "discover", "--xss-canary-sources",
                                 str(plan / "sources.jsonl"), "--source-ref", "recon/xss/lab-1/sources.jsonl")
        self.assertEqual(discovered["discovered"], 2)
        before = self.invoke("coverage.py", "brief", "--class-name", "xss", "--limit", "1")
        self.assertEqual(before["counts"], {"no_assessment": 2})
        self.assertEqual(before["next_offset"], 1)
        fetched = mapper("fetch", "--planned", str(plan / "planned_requests.jsonl"),
                         "--out-dir", str(plan), "--allow-host", "127.0.0.1",
                         "--max-requests", "1", "--rate-delay", "0")
        self.assertEqual(fetched["responses"], 1)
        responses = [json.loads(line) for line in (plan / "responses.jsonl").read_text().splitlines()]
        self.assertIn("GHOST_XSS_lab-1_", responses[0]["body"])
        scanned = mapper("scan", "--sources", str(plan / "sources.jsonl"),
                         "--response", str(plan / "responses.jsonl"), "--out-dir", str(plan))
        self.assertEqual(scanned["sinks"], 1)
        sinks = [json.loads(line) for line in (plan / "sinks.jsonl").read_text().splitlines()]
        self.assertEqual(len(sinks), 1)
        sink = sinks[0]
        sources = [json.loads(line) for line in (plan / "sources.jsonl").read_text().splitlines()]
        selected_source = next(source for source in sources if source["field"] == "q")
        self.assertEqual(sink["source_id"], selected_source["source_id"])
        self.assertEqual(sink["response_id"], responses[0]["response_id"])
        self.assertEqual(sink["context"], "html_text")
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "xss")["counts"],
                         {"no_assessment": 2})  # A scan is not an agent review.

        run_id = "probe-lab-1"
        attempt_path = resolve_attempts_path("sample", family="web_bounty", lane="web",
                                             root_override=self.tmp.name, run_id=run_id)
        attempt = append_attempt(attempt_path, {"timestamp": "2026-10-15T00:00:00Z",
                                                "tool": "xss_canary_mapper.fetch", "target": sink["response_url"],
                                                "outcome": sink["context"],
                                                "stop_reason": "browser consumer not reviewed",
                                                "detail": (f"source={sink['source_id']} response={sink['response_id']} "
                                                           f"sink={sink['sink_id']}")})
        maps = MapStore("sample", family="web_bounty", lane="web", root=self.tmp.name)
        observation = maps.write(surface="xss", body=(f"{sink['context']} reflection: "
                                                     f"source={sink['source_id']} response={sink['response_id']} "
                                                     f"sink={sink['sink_id']}; no execution proof"),
                                 scope="surface", title="Local search reflection", agent="test", run_id=run_id)
        persisted_attempt = json.loads(attempt_path.read_text().splitlines()[0])
        self.assertEqual(persisted_attempt["attempt_id"], attempt["attempt_id"])
        self.assertEqual(persisted_attempt["target"], sink["response_url"])
        self.assertIn(sink["sink_id"], persisted_attempt["detail"])
        self.assertTrue(observation.is_file())
        self.assertIn(sink["source_id"], observation.read_text())
        self.assertIn(sink["response_id"], observation.read_text())
        self.assertIn(observation.relative_to(maps.maps_root).as_posix(), maps.index_path.read_text())
        attempt_ref = f"attempt:{run_id}:{attempt['attempt_id']}"
        map_ref = "map:" + observation.relative_to(maps.maps_root).as_posix()
        question = next(item for item in self.invoke("coverage.py", "brief", "--class-name", "xss")["items"]
                        if item["input_key"] == "query:q")
        assessed = self.invoke("coverage.py", "assess", "--surface-id", question["surface_id"],
                               "--class-name", "xss", "--expected-fingerprint", "", "--status", "in_progress",
                               "--reason", "reflection observed; browser consumer unreviewed",
                               "--evidence-ref", attempt_ref, "--evidence-ref", map_ref, "--run-id", run_id)
        self.assertEqual(assessed["status"], "in_progress")
        audited = self.invoke("coverage.py", "verify", "--surface-id", question["surface_id"],
                              "--class-name", "xss")
        self.assertEqual([row["status"] for row in audited["references"]], ["resolved", "resolved"])
        general = self.invoke("coverage.py", "brief")
        self.assertEqual(general["counts"], {"in_progress": 1, "no_assessment": 1})
        sibling = next(item for item in general["items"] if item["input_key"] == "query:memo")
        self.assertEqual(sibling["status"], "no_assessment")
        self.assertEqual(self.invoke("coverage.py", "history", "--surface-id", sibling["surface_id"],
                                     "--class-name", "xss")["events"], [])
        self.assertNotIn("GHOST_XSS_lab-1_", json.dumps(general))
        self.assertEqual(self.invoke("coverage.py", "brief", "--class-name", "idor")["total"], 0)

        other = ["--program", "sample", "--family", "web_bounty", "--lane", "api", "--root", self.tmp.name]
        result = subprocess.run([sys.executable, str(REPO_ROOT / "agents/coverage.py"), "brief", *other],
                                cwd=REPO_ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["total"], 0)

    def test_general_and_class_briefs_are_independent_across_platform_lanes(self) -> None:
        """The same backend route is a separate client-perspective decision."""
        from agents.attempts import append_attempt, resolve_attempts_path
        from agents.coverage_evidence import verify_references
        from agents.surface_coverage import SurfaceCoverageStore

        lanes = [("web_bounty", "web"), ("web_bounty", "api"),
                 ("binaries", "apk"), ("binaries", "exe"), ("binaries", "mac")]
        stores = {(family, lane): SurfaceCoverageStore("sample", family=family, lane=lane,
                                                       root_override=self.tmp.name)
                  for family, lane in lanes}
        for store in stores.values():
            store.discover_many([{"kind": "route", "host": "api.example",
                                  "surface_key": "GET /records", "input_key": "record_id",
                                  "source_ref": "recon/operations.jsonl", "run_id": "map-1",
                                  "class_names": ["idor", "xss"], "fingerprint": "v1"}])
        self.assertEqual(len({store.path for store in stores.values()}), len(lanes))
        web = stores[("web_bounty", "web")]
        web_idor = web.brief(class_name="idor")["items"][0]
        path = resolve_attempts_path("sample", family="web_bounty", lane="web",
                                     root_override=self.tmp.name, run_id="auth-1")
        attempt = append_attempt(path, {"timestamp": "2026-10-15T00:00:00Z",
                                        "tool": "auth_comparison", "target": "api.example/records",
                                        "outcome": "comparison pending", "stop_reason": "second role unavailable"})
        ref = f"attempt:auth-1:{attempt['attempt_id']}"
        web.assess(web_idor["surface_id"], class_name="idor", status="in_progress",
                   expected_fingerprint="v1", evidence_refs=[ref],
                   reason="one role reviewed; comparison remains open", run_id="auth-1")
        self.assertEqual(web.brief()["counts"], {"in_progress": 1, "no_assessment": 1})
        self.assertEqual(web.brief(class_name="xss")["counts"], {"no_assessment": 1})
        for (family, lane), store in stores.items():
            if (family, lane) == ("web_bounty", "web"):
                continue
            self.assertEqual(store.brief()["counts"], {"no_assessment": 2}, (family, lane))
            self.assertEqual(store.brief(class_name="idor")["counts"], {"no_assessment": 1})
            self.assertEqual(store.brief(class_name="xss")["counts"], {"no_assessment": 1})
            self.assertEqual(verify_references("sample", family=family, lane=lane,
                                               root_override=self.tmp.name, refs=[ref])[0]["status"], "missing")

    def test_live_coverage_never_rewrites_legacy_coverage_json(self) -> None:
        """Legacy static/ad-hoc coverage migration is a separate future task."""
        ledgers = Path(self.tmp.name) / "web_bounty/sample/web/ledgers"
        ledgers.mkdir(parents=True)
        legacy = ledgers / "coverage.json"
        original = b'{"version":1,"rows":[{"status":"exhausted","surface":"legacy"}]}\n'
        legacy.write_bytes(original)
        discovered = self.invoke("coverage.py", "discover", "--kind", "route", "--host", "api.example",
                                 "--surface-key", "GET /orders", "--class-name", "idor",
                                 "--source-ref", "recon/api/orders.jsonl", "--run-id", "map-1")
        surface_id = discovered["surface_ids"][0]
        self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "idor",
                    "--expected-fingerprint", "", "--status", "in_progress",
                    "--evidence-ref", "A-legacy", "--reason", "second role not reviewed")
        self.assertEqual(self.invoke("coverage.py", "brief")["counts"], {"in_progress": 1})
        self.assertEqual(self.invoke("coverage.py", "verify", "--surface-id", surface_id,
                                     "--class-name", "idor")["references"][0]["status"], "unverified")
        self.assertEqual(legacy.read_bytes(), original)
        self.assertFalse((ledgers / "shared_brain").exists())


class CoverageCliContractTests(_CoverageCliBase):
    """Papercut regressions for the coverage.py command contract."""

    def run_cli(self, command: str, *options: str, common: list[str] | None = None,
                env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, str(REPO_ROOT / "agents/coverage.py"), command,
                               *(self.common if common is None else common), *options],
                              cwd=REPO_ROOT, capture_output=True, text=True, check=False, env=env)

    def discover_one(self, *options: str) -> str:
        return self.invoke("coverage.py", "discover", "--kind", "route", "--host", "shop.example",
                           "--surface-key", "GET /search", "--input-key", "query:q", "--class-name", "xss",
                           "--source-ref", "map/routes.jsonl", "--run-id", "map-1", *options)["surface_ids"][0]

    def test_family_and_lane_are_required_and_an_absent_store_is_flagged(self) -> None:
        self.discover_one()
        result = self.run_cli("brief", common=["--program", "sample", "--root", self.tmp.name])
        self.assertEqual(result.returncode, 2)
        self.assertIn("--family", json.loads(result.stdout)["error"])
        other = self.run_cli("brief", common=["--program", "sample", "--family", "web_bounty",
                                              "--lane", "api", "--root", self.tmp.name])
        self.assertEqual(other.returncode, 0, other.stderr)
        brief = json.loads(other.stdout)
        self.assertEqual((brief["family"], brief["lane"], brief["ledger_exists"], brief["total"]),
                         ("web_bounty", "api", False, 0))
        self.assertEqual(other.stderr, "")  # Stays parseable under `2>&1 | jq`.
        self.assertTrue(self.invoke("coverage.py", "brief")["ledger_exists"])

    def test_discover_refuses_a_program_or_lane_that_does_not_exist(self) -> None:
        for program, lane in (("smaple", "web"), ("sample", "wbe")):
            result = self.run_cli("discover", "--kind", "route", "--host", "shop.example", "--surface-key", "GET /",
                                  "--source-ref", "map.jsonl", "--run-id", "m1",
                                  common=["--program", program, "--family", "web_bounty", "--lane", lane,
                                          "--root", self.tmp.name])
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertIn("program lane not found", json.loads(result.stdout)["error"])
            self.assertFalse((Path(self.tmp.name) / "web_bounty" / program / lane).exists())

    def test_brief_unclassified_lists_surfaces_and_refuses_a_class(self) -> None:
        self.discover_one()
        self.invoke("coverage.py", "discover", "--kind", "route", "--host", "shop.example",
                    "--surface-key", "GET /help", "--source-ref", "map/routes.jsonl", "--run-id", "map-1")
        listed = self.invoke("coverage.py", "brief", "--unclassified")
        self.assertEqual([row["surface_key"] for row in listed["items"]], ["GET /help"])
        self.assertEqual(self.run_cli("brief", "--unclassified", "--class-name", "xss").returncode, 2)

    def test_repeated_class_name_registers_every_class(self) -> None:
        surface_id = self.discover_one("--class-name", "upload")
        brief = self.invoke("coverage.py", "brief", "--surface-id", surface_id)
        self.assertEqual(sorted(item["class_name"] for item in brief["items"]), ["upload", "xss"])

    def test_value_errors_reach_stdout_and_stderr_as_json(self) -> None:
        surface_id = self.discover_one()
        result = self.run_cli("assess", "--surface-id", surface_id, "--class-name", "xss", "--status",
                              "in_progress", "--expected-fingerprint", "", "--reason", "open")
        self.assertEqual(result.returncode, 2)
        expected = {"ok": False, "error": "assessment requires at least one evidence reference"}
        self.assertEqual(json.loads(result.stdout), expected)
        self.assertEqual(json.loads(result.stderr), expected)

    def test_brief_surface_id_returns_identity_fingerprint_and_class_rows(self) -> None:
        surface_id = self.discover_one("--fingerprint", "v1", "--consumer", "results-page")
        for number in range(3):  # Unrelated rows that a class page would sort before it.
            self.invoke("coverage.py", "discover", "--kind", "route", "--host", "shop.example",
                        "--surface-key", f"GET /a{number}", "--class-name", "xss",
                        "--source-ref", "map/routes.jsonl", "--run-id", "map-1")
        brief = self.invoke("coverage.py", "brief", "--surface-id", surface_id)
        self.assertEqual(brief["total"], 1)
        self.assertEqual(brief["surface"], {"surface_id": surface_id, "kind": "route", "host": "shop.example",
                                            "surface_key": "GET /search", "input_key": "query:q",
                                            "consumer": "results-page", "fingerprint": "v1",
                                            "run_id": "map-1", "source_ref": "map/routes.jsonl"})
        self.assertIsNone(self.invoke("coverage.py", "brief", "--surface-id", "S-absent")["surface"])

    def test_history_and_verify_need_only_event_id_and_verify_shows_stored_status(self) -> None:
        surface_id = self.discover_one()
        event_id = self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "xss",
                               "--status", "bounded_review", "--expected-fingerprint", "",
                               "--reason", "renderer reviewed", "--boundary", "search results text",
                               "--axis", "quote", "--evidence-ref", "A-1", "--agent", "bunny-hunter:w1",
                               "--reopen-when", "a new results build",
                               "--run-id", "review-1")["event_id"]
        history = self.invoke("coverage.py", "history", "--event-id", str(event_id))
        self.assertEqual((history["surface_id"], history["class_name"]), (surface_id, "xss"))
        self.assertEqual([event["event_id"] for event in history["events"]], [event_id])
        verified = self.invoke("coverage.py", "verify", "--event-id", str(event_id))
        self.assertEqual((verified["surface_id"], verified["class_name"], verified["status"],
                          verified["agent"], verified["boundary"], verified["run_id"]),
                         (surface_id, "xss", "bounded_review", "bunny-hunter:w1", "search results text",
                          "review-1"))
        self.assertEqual(verified["references"], [{"ref": "A-1", "status": "unverified"}])
        mismatch = self.run_cli("verify", "--event-id", str(event_id), "--surface-id", surface_id,
                                "--class-name", "idor")
        self.assertEqual(mismatch.returncode, 2)
        self.assertIn(f"records {surface_id}/xss", json.loads(mismatch.stdout)["error"])
        self.assertEqual(self.run_cli("history").returncode, 2)

    def test_assess_requires_an_attributed_agent_in_role_form(self) -> None:
        surface_id = self.discover_one()
        options = ("--surface-id", surface_id, "--class-name", "xss", "--status", "in_progress",
                   "--expected-fingerprint", "", "--reason", "open", "--evidence-ref", "A-1")
        unattributed = self.run_cli("assess", *options,
                                    env={k: v for k, v in os.environ.items() if k != "ME_AGENT"})
        self.assertEqual(unattributed.returncode, 2)
        self.assertIn("--agent is required", json.loads(unattributed.stdout)["error"])
        freeform = self.run_cli("assess", *options, "--agent", "bunny-hunter h7 (model)")
        self.assertEqual(freeform.returncode, 2)
        self.assertIn("role:worker-id", json.loads(freeform.stdout)["error"])
        self.assertEqual(self.invoke("coverage.py", "assess", *options)["status"], "in_progress")
        self.assertEqual(self.invoke("coverage.py", "history", "--surface-id", surface_id,
                                     "--class-name", "xss")["events"][0]["agent"], "coverage-test")

    def test_assess_accepts_brief_mapper_run_value_and_names_the_expected_fingerprint(self) -> None:
        surface_id = self.discover_one()
        options = ("--surface-id", surface_id, "--class-name", "xss", "--status", "in_progress",
                   "--reason", "open", "--evidence-ref", "A-1")
        self.invoke("coverage.py", "assess", *options, "--expected-fingerprint", "")
        assessed = self.invoke("coverage.py", "brief", "--surface-id", surface_id)["items"][0]
        self.assertEqual((assessed["fingerprint"], assessed["assessed_fingerprint"]), ("", "@mapper-run:map-1"))
        self.invoke("coverage.py", "assess", *options, "--expected-fingerprint", "@mapper-run:map-1")
        self.discover_one("--fingerprint", "v2")
        stale = self.run_cli("assess", *options, "--expected-fingerprint", "@mapper-run:map-1")
        self.assertEqual(stale.returncode, 2)
        error = json.loads(stale.stdout)["error"]
        self.assertIn("current mapped fingerprint 'v2'", error)
        self.assertIn("brief field 'fingerprint'", error)

    def test_reviewed_version_is_stored_apart_from_the_concurrency_fingerprint(self) -> None:
        surface_id = self.discover_one("--fingerprint", "runtime-old")
        event_id = self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "xss",
                               "--status", "in_progress", "--expected-fingerprint", "runtime-old",
                               "--reviewed-version", "build-2026.11.26", "--reason", "open",
                               "--evidence-ref", "A-1")["event_id"]
        item = self.invoke("coverage.py", "brief", "--surface-id", surface_id)["items"][0]
        self.assertEqual((item["assessed_fingerprint"], item["reviewed_version"]),
                         ("runtime-old", "build-2026.11.26"))
        self.assertEqual(self.invoke("coverage.py", "verify", "--event-id", str(event_id))["reviewed_version"],
                         "build-2026.11.26")

    def test_unprefixed_refs_become_typed_when_provable_and_are_reported_otherwise(self) -> None:
        from agents.attempts import append_attempt, resolve_attempts_path
        from agents.map_store import MapStore

        path = resolve_attempts_path("sample", family="web_bounty", lane="web",
                                     root_override=self.tmp.name, run_id="probe-1")
        attempt = append_attempt(path, {"timestamp": "2026-12-05T00:00:00Z", "tool": "probe",
                                        "target": "https://shop.example/search", "outcome": "open",
                                        "stop_reason": "consumer pending"})
        maps = MapStore("sample", family="web_bounty", lane="web", root=self.tmp.name)
        observation = maps.write(surface="xss", body="fact", scope="surface", title="Search encoding",
                                 agent="test", run_id="probe-1")
        surface_id = self.discover_one()
        assessed = self.invoke("coverage.py", "assess", "--surface-id", surface_id, "--class-name", "xss",
                               "--status", "in_progress", "--expected-fingerprint", "", "--reason", "open",
                               "--run-id", "probe-1", "--evidence-ref", attempt["attempt_id"],
                               "--evidence-ref", str(observation), "--evidence-ref", "A-elsewhere")
        map_ref = "map:" + observation.relative_to(maps.maps_root).as_posix()
        self.assertEqual(assessed["evidence_refs"],
                         [f"attempt:probe-1:{attempt['attempt_id']}", map_ref, "A-elsewhere"])
        self.assertEqual(assessed["unverified_refs"], ["A-elsewhere"])
        self.assertIn("attempt:<attempt-run-id>:<A-id>", assessed["warning"])
        merged = self.run_cli("assess", "--surface-id", surface_id, "--class-name", "xss", "--status",
                              "in_progress", "--expected-fingerprint", "", "--reason", "open",
                              "--evidence-ref", "A-elsewhere")
        self.assertEqual(merged.stderr, "")
        self.assertEqual(json.loads(merged.stdout)["unverified_refs"], ["A-elsewhere"])
        statuses = [row["status"] for row in self.invoke("coverage.py", "verify", "--event-id",
                                                         str(assessed["event_id"]))["references"]]
        self.assertEqual(statuses, ["resolved", "resolved", "unverified"])

    def test_discover_warns_about_a_respelled_existing_surface(self) -> None:
        first = self.invoke("coverage.py", "discover", "--kind", "rpc_method", "--host", "app.example",
                            "--surface-key", "_stream/ripple-stream/syncHistoryV2", "--input-key", "serA",
                            "--class-name", "access-control", "--source-ref", "map/rpc.jsonl", "--run-id", "map-1")
        self.assertNotIn("near_matches", first)
        respelled = self.invoke("coverage.py", "discover", "--kind", "websocket_rpc_method",
                                "--host", "app.example", "--surface-key",
                                "wss://app.example/_stream rsocket REQUEST_CHANNEL ripple-stream/syncHistoryV2",
                                "--input-key", "cursor", "--class-name", "access-control",
                                "--source-ref", "map/rpc.jsonl", "--run-id", "map-1")
        self.assertEqual(respelled["near_matches"][0]["matches"][0]["surface_id"], first["surface_ids"][0])
        sibling = self.invoke("coverage.py", "discover", "--kind", "rpc_method", "--host", "app.example",
                              "--surface-key", "_stream/ripple-stream/syncHistoryV2", "--input-key", "serB",
                              "--class-name", "access-control", "--source-ref", "map/rpc.jsonl",
                              "--run-id", "map-1")
        self.assertNotIn(first["surface_ids"][0], json.dumps(sibling.get("near_matches", [])))
        subroute = self.invoke("coverage.py", "discover", "--kind", "rpc_method", "--host", "app.example",
                               "--surface-key", "_stream/ripple-stream/syncHistoryV2/batch",
                               "--class-name", "access-control", "--source-ref", "map/rpc.jsonl",
                               "--run-id", "map-1")
        self.assertNotIn("near_matches", subroute)

    def test_discover_does_not_flag_different_http_methods_on_one_path(self) -> None:
        options = ("--host", "shop.example", "--class-name", "access-control",
                   "--source-ref", "map/routes.jsonl", "--run-id", "map-1")
        read = self.invoke("coverage.py", "discover", "--kind", "route", "--surface-key", "GET /api/orders",
                           *options)
        write = self.invoke("coverage.py", "discover", "--kind", "route", "--surface-key", "POST /api/orders",
                            *options)
        self.assertNotIn("near_matches", write)
        respelled = self.invoke("coverage.py", "discover", "--kind", "route",
                                "--surface-key", "GET api orders listing", *options)
        self.assertEqual([match["surface_id"] for match in respelled["near_matches"][0]["matches"]],
                         read["surface_ids"])


if __name__ == "__main__":
    unittest.main()
