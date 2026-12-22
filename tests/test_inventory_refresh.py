#!/usr/bin/env python3
"""Tests for automatic incremental inventory refresh and Surface Index hook."""
from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from mitmproxy import connection, http
from mitmproxy.io import FlowWriter

from agents import inventory_refresh
from agents.surface_index import cli, query

HTML = {"Content-Type": "text/html; charset=utf-8"}


def _flow(url: str, *, status: int = 200, body: bytes = b"",
          request_headers: dict | None = None, response_headers: dict | None = None,
          client_id: str = "client-1", timestamp: float = 1000.0) -> http.HTTPFlow:
    request = http.Request.make("GET", url, headers=request_headers or {})
    request.timestamp_start = timestamp
    request.timestamp_end = timestamp + 0.01
    response = http.Response.make(status, body, headers=response_headers or {})
    client = connection.Client(
        peername=("127.0.0.1", 1234), sockname=("127.0.0.1", 8080), id=client_id,
    )
    flow = http.HTTPFlow(client, connection.Server(address=("example.test", 443)))
    flow.request = request
    flow.response = response
    return flow


def _write_flows(path: Path, flows: list[http.HTTPFlow]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        writer = FlowWriter(handle)
        for flow in flows:
            writer.add(flow)


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


def _flow_bytes(flows: list[http.HTTPFlow]) -> bytes:
    buffer = io.BytesIO()
    writer = FlowWriter(buffer)
    for flow in flows:
        writer.add(flow)
    return buffer.getvalue()


def _web_flows():
    return [
        _flow(
            "https://app.example.test/page",
            body=b"<script src='https://static.example.test/static/app.js'></script>",
            response_headers=HTML, timestamp=1000.0, client_id="client-1",
        ),
        _flow(
            "https://static.example.test/static/app.js", body=b"console.log('app');",
            request_headers={"Referer": "https://app.example.test/page"},
            timestamp=1001.0, client_id="client-1",
        ),
    ]


def _proxy_chunk_config(root: Path) -> dict:
    return {
        "version": 1,
        "steps": [
            {
                "id": "proxy",
                "kind": "proxy_provenance",
                "flows": ["flows"],
                "output": "recon/js/proxy_routes.tsv",
                "cache": "recon/js/proxy_cache.sqlite",
                "page_host_suffixes": ["example.test"],
                "chunk_host_suffixes": ["example.test"],
                "workers": 1,
            },
            {
                "id": "chunks",
                "kind": "js_chunk_locations",
                "route_chunks": ["recon/js/proxy_routes.tsv"],
                "output": "recon/js/chunk_locations.jsonl",
            },
        ],
    }


class InventoryRefreshTests(unittest.TestCase):
    def _make_lane(self, root: Path):
        _write_json(root / "context/target_profile.json", {"program": "fixture"})
        _write_flows(root / "flows/capture.mitm", _web_flows())
        _write_json(root / "recon/inventory_refresh.json", _proxy_chunk_config(root))

    def test_missing_config_is_disabled_noop(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            report = inventory_refresh.run_refresh(root)
            self.assertFalse(report["enabled"])
            self.assertEqual(report["status"], "disabled")
            self.assertFalse(report["changed"])
            self.assertEqual(report["steps"], [])
            self.assertFalse((root / "recon/inventory_refresh_state.json").exists())
            self.assertFalse((root / "recon/inventory_refresh.lock").exists())
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = inventory_refresh.main(["run", "--root", str(root), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "disabled")
            self.assertFalse((root / "recon").exists())

    def test_config_validation_reports_errors_and_resolves_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "recon/inventory_refresh.json"
            cfg.parent.mkdir(parents=True, exist_ok=True)
            cfg.write_text("{not json", encoding="utf-8")
            with self.assertRaises(inventory_refresh.InventoryConfigError):
                inventory_refresh.load_config(root)
            report = inventory_refresh.run_refresh(root)
            self.assertEqual(report["status"], "config_error")
            self.assertIn("config", report["warnings"][0].lower())

            for bad in (
                {"version": 2, "steps": []},
                {"version": 1, "steps": "nope"},
                {"version": 1, "steps": [{"kind": "unknown"}]},
                {"version": 1, "steps": [{"kind": "proxy_provenance", "flows": ["x"]}]},
                {"version": 1, "steps": [{"kind": "command", "argv": []}]},
            ):
                _write_json(cfg, bad)
                with self.assertRaises(inventory_refresh.InventoryConfigError):
                    inventory_refresh.load_config(root)

            absolute = str(root / "abs-output.tsv")
            _write_json(cfg, {
                "version": 1,
                "steps": [
                    {
                        "id": "rel",
                        "kind": "proxy_provenance",
                        "flows": ["flows"],
                        "output": "recon/rel.tsv",
                        "cache": "recon/cache.sqlite",
                        "known_chunks": ["recon/known.jsonl"],
                        "page_host_suffix": "example.test",
                    },
                    {
                        "id": "abs",
                        "kind": "command",
                        "argv": [sys.executable, "-c", "pass", "{root}"],
                        "inputs": ["inputs/*.txt"],
                        "outputs": [absolute],
                    },
                ],
            })
            config = inventory_refresh.load_config(root)
            self.assertIsNotNone(config)
            rel, command = config["steps"]
            self.assertEqual(rel["output"], root / "recon/rel.tsv")
            self.assertEqual(rel["flows"], [root / "flows"])
            self.assertEqual(rel["cache"], root / "recon/cache.sqlite")
            self.assertEqual(rel["known_chunks"], [root / "recon/known.jsonl"])
            self.assertEqual(rel["page_host_suffixes"], ["example.test"])
            self.assertEqual(command["outputs"], [Path(absolute)])
            self.assertEqual(command["inputs"], [root / "inputs/*.txt"])
            self.assertEqual(command["argv"][-1], str(root.resolve()))

    def test_proxy_chunk_refresh_query_auto_refresh_and_no_change_reuse(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_lane(root)
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cli.main([
                    "query", "--root", str(root), "--kind", "js_chunk", "--json",
                ])
            self.assertEqual(rc, 0, stderr.getvalue())
            self.assertEqual(stderr.getvalue(), "")
            data = json.loads(stdout.getvalue())
            chunk_ids = {row["location_id"] for row in data["results"]}
            self.assertEqual(chunk_ids, {"js_chunk:static.example.test:/static/app.js"})
            latest = root / "recon/surface_index/LATEST"
            latest_before = latest.read_text(encoding="utf-8")
            index_before = query.ensure_index(root)
            proxy_tsv = root / "recon/js/proxy_routes.tsv"
            chunk_jsonl = root / "recon/js/chunk_locations.jsonl"
            self.assertTrue(proxy_tsv.is_file())
            self.assertTrue(chunk_jsonl.is_file())
            first_index_stat = index_before.stat()
            first_proxy_stat = proxy_tsv.stat()
            first_chunk_stat = chunk_jsonl.stat()

            stdout2, stderr2 = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout2), contextlib.redirect_stderr(stderr2):
                rc2 = cli.main([
                    "query", "--root", str(root), "--kind", "js_chunk", "--json",
                ])
            self.assertEqual(rc2, 0)
            self.assertEqual(stderr2.getvalue(), "")
            self.assertIn("static.example.test", stdout2.getvalue())
            self.assertEqual(latest.read_text(encoding="utf-8"), latest_before)
            self.assertEqual(index_before.stat().st_mtime_ns, first_index_stat.st_mtime_ns)
            self.assertEqual(proxy_tsv.stat().st_mtime_ns, first_proxy_stat.st_mtime_ns)
            self.assertEqual(chunk_jsonl.stat().st_mtime_ns, first_chunk_stat.st_mtime_ns)
            report = inventory_refresh.run_refresh(root)
            self.assertEqual(report["status"], "success")
            self.assertFalse(report["changed"])
            self.assertEqual([step["status"] for step in report["steps"]],
                             ["skipped", "skipped"])
            state = json.loads((root / "recon/inventory_refresh_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["steps"]["proxy"]["status"], "success")
            self.assertTrue(state["steps"]["proxy"]["input_signature"])
            self.assertTrue(state["steps"]["proxy"]["output_signature"])
            self.assertEqual(state["steps"]["chunks"]["status"], "success")

            # Growing the capture resumes the proxy cache and rebuilds chunk sources.
            with (root / "flows/capture.mitm").open("ab") as handle:
                writer = FlowWriter(handle)
                writer.add(_flow(
                    "https://app.example.test/second",
                    body=b"<script src='https://static.example.test/static/second.js'></script>",
                    response_headers=HTML, timestamp=1002.0, client_id="client-2",
                ))
            stderr3 = io.StringIO()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr3):
                refreshed = query.ensure_index(root)
            self.assertEqual(stderr3.getvalue(), "")
            self.assertNotEqual(refreshed, index_before)
            self.assertNotEqual(latest.read_text(encoding="utf-8"), latest_before)
            state = json.loads((root / "recon/inventory_refresh_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["steps"]["proxy"]["summary"]["cache_resumed"], 1)
            self.assertTrue(state["steps"]["chunks"]["changed"])
            rows = query.query_locations(refreshed, kind="js_chunk", limit=50)
            self.assertEqual(
                {row["location_id"] for row in rows["results"]},
                {
                    "js_chunk:static.example.test:/static/app.js",
                    "js_chunk:static.example.test:/static/second.js",
                },
            )

    def test_forced_run_reruns_steps_and_reports_changed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_lane(root)
            first = inventory_refresh.run_refresh(root)
            self.assertEqual(first["status"], "success")
            self.assertTrue(first["changed"])
            forced = inventory_refresh.run_refresh(root, force=True)
            self.assertEqual(forced["status"], "success")
            self.assertFalse(forced["changed"])
            self.assertEqual([step["status"] for step in forced["steps"]],
                             ["success", "success"])
            self.assertFalse(any(step["status"] == "skipped" for step in forced["steps"]))
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = inventory_refresh.main([
                    "run", "--root", str(root), "--force", "--json",
                ])
            self.assertEqual(code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "success")
            self.assertTrue(payload["force"])

    def test_command_step_captures_output_runs_on_change_and_fails_safely(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_json(root / "context/target_profile.json", {"program": "fixture"})
            source = root / "inputs/source.txt"
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text("one\n", encoding="utf-8")
            script = (
                "import json, os, pathlib, sys\n"
                "root = pathlib.Path(sys.argv[1])\n"
                "assert str(root) == os.getcwd()\n"
                "value = pathlib.Path('inputs/source.txt').read_text().strip()\n"
                "out = pathlib.Path('recon/js/chunk_locations.jsonl')\n"
                "out.parent.mkdir(parents=True, exist_ok=True)\n"
                "row = {'route_url': 'https://app.example.test/' + value,\n"
                "       'chunk_url': 'https://static.example.test/static/' + value + '.js'}\n"
                "out.write_text(json.dumps(row) + '\\n', encoding='utf-8')\n"
                "print('STEP_STDOUT_MARKER')\n"
                "print('STEP_STDERR_MARKER', file=sys.stderr)\n"
            )
            _write_json(root / "recon/inventory_refresh.json", {
                "version": 1,
                "steps": [{
                    "id": "cmd",
                    "kind": "command",
                    "argv": [sys.executable, "-c", script, "{root}"],
                    "inputs": ["inputs/source.txt"],
                    "outputs": ["recon/js/chunk_locations.jsonl"],
                    "timeout_seconds": 30,
                }],
            })
            report = inventory_refresh.run_refresh(root)
            self.assertEqual(report["status"], "success")
            self.assertTrue(report["changed"])
            step = report["steps"][0]
            self.assertEqual(step["status"], "success")
            self.assertEqual(step["summary"]["exit_code"], 0)
            self.assertIn("STEP_STDOUT_MARKER", step["summary"]["stdout"])
            self.assertIn("STEP_STDERR_MARKER", step["summary"]["stderr"])
            out_path = root / "recon/js/chunk_locations.jsonl"
            self.assertIn("/one", out_path.read_text(encoding="utf-8"))
            out_stat = out_path.stat()

            skipped = inventory_refresh.run_refresh(root)
            self.assertEqual(skipped["steps"][0]["status"], "skipped")
            self.assertEqual(out_path.stat().st_mtime_ns, out_stat.st_mtime_ns)

            source.write_text("two\n", encoding="utf-8")
            rerun = inventory_refresh.run_refresh(root)
            self.assertEqual(rerun["status"], "success")
            self.assertTrue(rerun["changed"])
            self.assertIn("/two", out_path.read_text(encoding="utf-8"))

            # Query auto-refresh keeps captured command stdout out of query JSON.
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cli.main([
                    "query", "--root", str(root), "--kind", "js_chunk", "--json",
                ])
            self.assertEqual(rc, 0)
            self.assertNotIn("STEP_STDOUT_MARKER", stdout.getvalue())
            self.assertEqual(stderr.getvalue(), "")
            data = json.loads(stdout.getvalue())
            self.assertEqual({row["location_id"] for row in data["results"]},
                             {"js_chunk:static.example.test:/static/two.js"})

            # Nonzero exit is a retried error with bounded diagnostics and does not
            # block Surface Index queries.
            _write_json(root / "recon/inventory_refresh.json", {
                "version": 1,
                "steps": [{
                    "id": "boom",
                    "kind": "command",
                    "argv": [sys.executable, "-c",
                             "import sys; print('BADSTDOUT'); sys.stderr.write('BOOM'); sys.exit(4)"],
                    "inputs": [],
                    "outputs": [],
                    "timeout_seconds": 30,
                }],
            })
            failed = inventory_refresh.run_refresh(root)
            self.assertEqual(failed["status"], "completed_with_errors")
            self.assertEqual(failed["steps"][0]["status"], "error")
            self.assertIn("exited with 4", failed["steps"][0]["error"])
            self.assertIn("BOOM", failed["steps"][0]["error"])
            self.assertEqual(failed["steps"][0]["summary"]["stdout"], "BADSTDOUT\n")
            self.assertEqual(failed["steps"][0]["summary"]["stderr"], "BOOM")
            retried = inventory_refresh.run_refresh(root)
            self.assertEqual(retried["steps"][0]["status"], "error")

            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cli.main([
                    "query", "--root", str(root), "--kind", "js_chunk", "--json",
                ])
            self.assertEqual(rc, 0)
            self.assertIn("inventory_refresh", stderr.getvalue())
            self.assertIn("boom", stderr.getvalue())
            self.assertIn("static.example.test", stdout.getvalue())
            data = json.loads(stdout.getvalue())
            self.assertEqual({row["location_id"] for row in data["results"]},
                             {"js_chunk:static.example.test:/static/two.js"})

    def test_invalid_config_and_step_errors_warn_without_blocking_query(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_json(root / "context/target_profile.json", {"program": "fixture"})
            self._make_lane(root)
            index = query.ensure_index(root)
            self.assertTrue(index.is_file())
            latest = (root / "recon/surface_index/LATEST").read_text(encoding="utf-8")
            (root / "recon/inventory_refresh.json").write_text("{broken", encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cli.main([
                    "query", "--root", str(root), "--kind", "js_chunk", "--json",
                ])
            self.assertEqual(rc, 0)
            self.assertIn("config", stderr.getvalue().lower())
            data = json.loads(stdout.getvalue())
            self.assertEqual({row["location_id"] for row in data["results"]},
                             {"js_chunk:static.example.test:/static/app.js"})
            self.assertEqual((root / "recon/surface_index/LATEST").read_text(encoding="utf-8"), latest)
            self.assertFalse(query._stale_reasons(index, root))

            (root / "recon/inventory_refresh.json").write_text(json.dumps({
                "version": 1,
                "steps": [{
                    "id": "missing-flow",
                    "kind": "proxy_provenance",
                    "flows": ["does-not-exist"],
                    "output": "recon/js/never.tsv",
                }],
            }), encoding="utf-8")
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cli.main([
                    "query", "--root", str(root), "--kind", "js_chunk", "--json",
                ])
            self.assertEqual(rc, 0)
            self.assertIn("missing-flow", stderr.getvalue())
            self.assertEqual({row["location_id"] for row in json.loads(stdout.getvalue())["results"]},
                             {"js_chunk:static.example.test:/static/app.js"})

    def test_no_refresh_and_explicit_index_skip_inventory_refresh(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_lane(root)
            index = query.ensure_index(root)
            proxy_tsv = root / "recon/js/proxy_routes.tsv"
            chunk_jsonl = root / "recon/js/chunk_locations.jsonl"
            proxy_before = proxy_tsv.read_text(encoding="utf-8")
            chunks_before = chunk_jsonl.read_text(encoding="utf-8")
            latest_before = (root / "recon/surface_index/LATEST").read_text(encoding="utf-8")
            state_before = (root / "recon/inventory_refresh_state.json").read_text(encoding="utf-8")
            with (root / "flows/capture.mitm").open("ab") as handle:
                FlowWriter(handle).add(_flow(
                    "https://app.example.test/no-refresh",
                    body=b"<script src='https://static.example.test/static/skipped.js'></script>",
                    response_headers=HTML, timestamp=1003.0, client_id="client-3",
                ))

            no_refresh = query.ensure_index(root, refresh=False)
            self.assertEqual(no_refresh, index)
            self.assertEqual(proxy_tsv.read_text(encoding="utf-8"), proxy_before)
            self.assertEqual(chunk_jsonl.read_text(encoding="utf-8"), chunks_before)
            self.assertEqual((root / "recon/surface_index/LATEST").read_text(encoding="utf-8"),
                             latest_before)
            self.assertEqual((root / "recon/inventory_refresh_state.json").read_text(encoding="utf-8"),
                             state_before)

            explicit = query.ensure_index(root, str(index), refresh=True)
            self.assertEqual(explicit, index)
            self.assertEqual(proxy_tsv.read_text(encoding="utf-8"), proxy_before)
            self.assertEqual(chunk_jsonl.read_text(encoding="utf-8"), chunks_before)

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cli.main([
                    "query", "--root", str(root), "--kind", "js_chunk",
                    "--no-refresh", "--json",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(stderr.getvalue(), "")
            self.assertNotIn("skipped.js", stdout.getvalue())
            self.assertEqual(proxy_tsv.read_text(encoding="utf-8"), proxy_before)

            refreshed = query.ensure_index(root)
            self.assertNotEqual(refreshed, index)
            self.assertIn("skipped.js", chunk_jsonl.read_text(encoding="utf-8"))

    def test_status_cli_reports_configured_and_run_state(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_lane(root)
            inventory_refresh.run_refresh(root)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = inventory_refresh.main(["status", "--root", str(root), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["status"], "configured")
            self.assertEqual([step["id"] for step in payload["steps"]], ["proxy", "chunks"])
            self.assertEqual([step["status"] for step in payload["steps"]],
                             ["success", "success"])

    def test_input_signature_tracks_key_membership_and_order(self):
        header = "route\tevidence_kind\tchunk_url\tsha256\n"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            a_tsv = root / "a.tsv"
            b_tsv = root / "b.tsv"
            a_tsv.write_text(
                header + f"https://app.example.test/a\tentry_closure\t"
                f"https://static.example.test/a.js\t{'a' * 64}\n",
                encoding="utf-8",
            )
            b_tsv.write_text(
                header + f"https://app.example.test/b\tentry_closure\t"
                f"https://static.example.test/b.js\t{'b' * 64}\n",
                encoding="utf-8",
            )
            cfg = root / "recon/inventory_refresh.json"

            def write_config(route_chunks, chunk_origin):
                _write_json(cfg, {
                    "version": 1,
                    "steps": [{
                        "id": "chunks",
                        "kind": "js_chunk_locations",
                        "route_chunks": route_chunks,
                        "chunk_origin": chunk_origin,
                        "output": "recon/js/chunk_locations.jsonl",
                    }],
                })

            write_config(["a.tsv"], ["b.tsv"])
            first = inventory_refresh.run_refresh(root)
            self.assertEqual(first["status"], "success")
            self.assertTrue(first["changed"])
            output = root / "recon/js/chunk_locations.jsonl"
            self.assertIn("/a", output.read_text(encoding="utf-8"))

            # Same concatenated paths, but moving a path between labeled keys
            # changes the step semantics and must not be skipped.
            write_config(["b.tsv"], ["a.tsv"])
            second = inventory_refresh.run_refresh(root)
            self.assertEqual(second["steps"][0]["status"], "success")
            self.assertTrue(second["changed"])
            self.assertIn("/b", output.read_text(encoding="utf-8"))

            third = inventory_refresh.run_refresh(root)
            self.assertEqual(third["steps"][0]["status"], "skipped")

    def test_known_chunks_order_reruns_proxy_step(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_flows(root / "flows/capture.mitm", [
                _flow(
                    "https://app.example.test/page",
                    body=b"<script src='https://static.example.test/static/known.js'></script>",
                    response_headers=HTML, timestamp=1000.0, client_id="client-1",
                ),
            ])
            chunk = "https://static.example.test/static/known.js"
            _write_json(root / "known1.jsonl", {
                "chunk_url": chunk, "chunk_sha256": "a" * 64,
            })
            _write_json(root / "known2.jsonl", {
                "chunk_url": chunk, "chunk_sha256": "b" * 64,
            })
            cfg = root / "recon/inventory_refresh.json"

            def write_config(known_chunks):
                _write_json(cfg, {
                    "version": 1,
                    "steps": [{
                        "id": "proxy",
                        "kind": "proxy_provenance",
                        "flows": ["flows"],
                        "output": "recon/js/proxy.tsv",
                        "known_chunks": known_chunks,
                        "page_host_suffixes": ["example.test"],
                        "chunk_host_suffixes": ["example.test"],
                        "workers": 1,
                    }],
                })

            write_config(["known1.jsonl", "known2.jsonl"])
            first = inventory_refresh.run_refresh(root)
            self.assertEqual(first["steps"][0]["status"], "success")
            output = root / "recon/js/proxy.tsv"
            self.assertIn("a" * 64, output.read_text(encoding="utf-8"))

            write_config(["known2.jsonl", "known1.jsonl"])
            second = inventory_refresh.run_refresh(root)
            self.assertEqual(second["steps"][0]["status"], "success")
            self.assertTrue(second["changed"])
            self.assertIn("b" * 64, output.read_text(encoding="utf-8"))

            third = inventory_refresh.run_refresh(root)
            self.assertEqual(third["steps"][0]["status"], "skipped")

    def test_output_signature_mismatch_reruns_step(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_lane(root)
            first = inventory_refresh.run_refresh(root)
            self.assertEqual(first["status"], "success")
            chunk_jsonl = root / "recon/js/chunk_locations.jsonl"
            proxy_tsv = root / "recon/js/proxy_routes.tsv"
            self.assertIn("static/app.js", chunk_jsonl.read_text(encoding="utf-8"))

            chunk_jsonl.write_text("corrupted jsonl\n", encoding="utf-8")
            second = inventory_refresh.run_refresh(root)
            self.assertEqual(second["steps"][1]["status"], "success")
            self.assertTrue(second["changed"])
            repaired = chunk_jsonl.read_text(encoding="utf-8")
            self.assertIn("static/app.js", repaired)

            proxy_tsv.write_text("corrupted tsv\n", encoding="utf-8")
            third = inventory_refresh.run_refresh(root)
            self.assertEqual(third["steps"][0]["status"], "success")
            self.assertTrue(third["changed"])
            self.assertIn("static/app.js", proxy_tsv.read_text(encoding="utf-8"))

    def test_proxy_failed_flow_is_error_retried_and_recovers(self):
        first_flow = _flow(
            "https://app.example.test/one",
            body=b"<script src='/static/a.js'></script>",
            response_headers=HTML, timestamp=1000.0, client_id="client-1",
        )
        second_flow = _flow(
            "https://app.example.test/two",
            body=b"<script src='/static/b.js'></script>",
            response_headers=HTML, timestamp=1001.0, client_id="client-2",
        )
        first_bytes = _flow_bytes([first_flow])
        second_bytes = _flow_bytes([second_flow])
        split = max(1, len(second_bytes) // 2)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "flows/capture.mitm"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(first_bytes + second_bytes[:split])
            _write_json(root / "recon/inventory_refresh.json", {
                "version": 1,
                "steps": [{
                    "id": "proxy",
                    "kind": "proxy_provenance",
                    "flows": ["flows"],
                    "output": "recon/js/proxy_routes.tsv",
                    "cache": "recon/js/proxy_cache.sqlite",
                    "page_host_suffixes": ["example.test"],
                    "chunk_host_suffixes": ["example.test"],
                    "workers": 1,
                }],
            })
            failed = inventory_refresh.run_refresh(root)
            self.assertEqual(failed["status"], "completed_with_errors")
            step = failed["steps"][0]
            self.assertEqual(step["status"], "error")
            self.assertIn("failed", step["error"])
            self.assertTrue(any("flow file(s) failed" in warning
                                for warning in step["warnings"]))
            self.assertTrue((root / "recon/js/proxy_routes.tsv").is_file())
            state = json.loads(
                (root / "recon/inventory_refresh_state.json").read_text(encoding="utf-8")
            )
            self.assertEqual(state["steps"]["proxy"]["status"], "error")
            self.assertEqual(state["steps"]["proxy"]["summary"]["status"],
                             "completed_with_failures")

            retried = inventory_refresh.run_refresh(root)
            retry_step = retried["steps"][0]
            self.assertEqual(retry_step["status"], "error")
            self.assertEqual(retry_step["summary"]["cache_hits"], 0)
            self.assertEqual(retry_step["summary"]["cache_resumed"], 1)

            with path.open("ab") as handle:
                handle.write(second_bytes[split:])
            recovered = inventory_refresh.run_refresh(root)
            self.assertEqual(recovered["status"], "success")
            recovered_step = recovered["steps"][0]
            self.assertEqual(recovered_step["status"], "success")
            self.assertEqual(recovered_step["summary"]["status"], "completed")
            self.assertEqual(recovered_step["summary"]["cache_resumed"], 1)
            output_text = (root / "recon/js/proxy_routes.tsv").read_text(encoding="utf-8")
            self.assertIn("static/a.js", output_text)
            self.assertIn("static/b.js", output_text)
            self.assertEqual(
                inventory_refresh.run_refresh(root)["steps"][0]["status"],
                "skipped",
            )

    def test_non_utf8_config_state_and_expanduser_failures_are_handled(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "recon/inventory_refresh.json"
            cfg.parent.mkdir(parents=True, exist_ok=True)
            cfg.write_bytes(b'{"version": 1, "steps": []}\xff\xfe')
            with self.assertRaises(inventory_refresh.InventoryConfigError):
                inventory_refresh.load_config(root)
            report = inventory_refresh.run_refresh(root)
            self.assertEqual(report["status"], "config_error")
            self.assertIn("config", report["warnings"][0].lower())
            status = inventory_refresh.status_report(root)
            self.assertEqual(status["status"], "config_error")

            _write_json(cfg, {
                "version": 1,
                "steps": [{
                    "id": "bad-home",
                    "kind": "proxy_provenance",
                    "flows": ["~definitely_no_such_user_for_bbh_test/flows"],
                    "output": "out.tsv",
                }],
            })
            with self.assertRaises(inventory_refresh.InventoryConfigError):
                inventory_refresh.load_config(root)
            report = inventory_refresh.run_refresh(root)
            self.assertEqual(report["status"], "config_error")

            _write_json(cfg, {"version": 1, "steps": []})
            bad_state = root / "recon/inventory_refresh_state.json"
            bad_state.write_bytes(b"\xff\xfe")
            status_bad = inventory_refresh.status_report(root)
            self.assertTrue(any("unreadable refresh state" in warning
                                for warning in status_bad["warnings"]))
            run_report = inventory_refresh.run_refresh(root)
            self.assertEqual(run_report["status"], "success")
            self.assertTrue(any("unreadable refresh state" in warning
                                for warning in run_report["warnings"]))
            json.loads(bad_state.read_text(encoding="utf-8"))

    def test_literal_and_glob_inputs_under_metachar_lane_root(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "lane[1]"
            (root / "inputs").mkdir(parents=True)
            source = root / "inputs/source.txt"
            source.write_text("one", encoding="utf-8")
            script = (
                "import pathlib, sys\n"
                "value = pathlib.Path('inputs/source.txt').read_text(encoding='utf-8')\n"
                "pathlib.Path(sys.argv[1]).write_text(value, encoding='utf-8')\n"
            )
            _write_json(root / "recon/inventory_refresh.json", {
                "version": 1,
                "steps": [
                    {
                        "id": "literal",
                        "kind": "command",
                        "argv": [sys.executable, "-c", script, "recon/literal.txt"],
                        "inputs": ["inputs/source.txt"],
                        "outputs": ["recon/literal.txt"],
                        "timeout_seconds": 30,
                    },
                    {
                        "id": "glob",
                        "kind": "command",
                        "argv": [sys.executable, "-c", script, "recon/glob.txt"],
                        "inputs": ["inputs/*.txt"],
                        "outputs": ["recon/glob.txt"],
                        "timeout_seconds": 30,
                    },
                ],
            })
            first = inventory_refresh.run_refresh(root)
            self.assertEqual(first["status"], "success")
            self.assertTrue(first["changed"])
            self.assertEqual((root / "recon/literal.txt").read_text(encoding="utf-8"), "one")
            self.assertEqual((root / "recon/glob.txt").read_text(encoding="utf-8"), "one")

            source.write_text("two-longer", encoding="utf-8")
            second = inventory_refresh.run_refresh(root)
            self.assertEqual(second["status"], "success")
            self.assertEqual([step["status"] for step in second["steps"]],
                             ["success", "success"])
            self.assertTrue(second["changed"])
            self.assertEqual((root / "recon/literal.txt").read_text(encoding="utf-8"),
                             "two-longer")
            self.assertEqual((root / "recon/glob.txt").read_text(encoding="utf-8"),
                             "two-longer")

            third = inventory_refresh.run_refresh(root)
            self.assertEqual([step["status"] for step in third["steps"]],
                             ["skipped", "skipped"])

    def test_text_run_and_status_include_warnings(self):
        first_flow = _flow(
            "https://app.example.test/one",
            body=b"<script src='/static/a.js'></script>",
            response_headers=HTML,
        )
        second_flow = _flow(
            "https://app.example.test/two",
            body=b"<script src='/static/b.js'></script>",
            response_headers=HTML,
        )
        second_bytes = _flow_bytes([second_flow])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "flows/capture.mitm"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(
                _flow_bytes([first_flow]) + second_bytes[:max(1, len(second_bytes) // 2)]
            )
            _write_json(root / "recon/inventory_refresh.json", {
                "version": 1,
                "steps": [{
                    "id": "proxy",
                    "kind": "proxy_provenance",
                    "flows": ["flows"],
                    "output": "recon/js/proxy_routes.tsv",
                    "workers": 1,
                }],
            })
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = inventory_refresh.main(["run", "--root", str(root)])
            self.assertEqual(code, 1)
            self.assertIn("flow file(s) failed", stdout.getvalue())
            self.assertIn("warning:", stdout.getvalue())

            status_out = io.StringIO()
            with contextlib.redirect_stdout(status_out):
                status_code = inventory_refresh.main(["status", "--root", str(root)])
            self.assertEqual(status_code, 0)
            self.assertIn("flow file(s) failed", status_out.getvalue())

            root.joinpath("recon/inventory_refresh_state.json").write_bytes(b"\xff\xfe")
            state_out = io.StringIO()
            with contextlib.redirect_stdout(state_out):
                inventory_refresh.main(["status", "--root", str(root)])
            self.assertIn("unreadable refresh state", state_out.getvalue())


if __name__ == "__main__":
    unittest.main()
