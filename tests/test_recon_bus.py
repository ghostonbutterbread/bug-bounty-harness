#!/usr/bin/env python3
"""Tests for agents.recon.bus."""

from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agents.recon.bus as M
from agents.recon import promote_run


def args(**overrides):
    defaults = {
        "program": "demo",
        "kind": "url",
        "value": [],
        "input": [],
        "stdin": False,
        "run_id": "test-run",
        "liveness": "unknown",
        "httpx_bin": None,
        "uro_bin": None,
        "shared_base": None,
        "no_index": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


class AllowAllScope:
    def __init__(self, **_: object):
        pass

    def is_empty(self) -> bool:
        return False

    def is_in_scope(self, _: str) -> bool:
        return True

    def is_wildcard_scope(self, _: str) -> bool:
        return True

    def allows_port(self, _host: str, _port: int) -> bool:
        return True


class ReconBusTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.original_shared = M.SHARED_BASE
        M.SHARED_BASE = Path(self.tmp.name) / "Shared" / "web_bounty"
        self.scope_patcher = patch.object(M, "ScopeValidator", AllowAllScope)
        self.scope_patcher.start()
        self.addCleanup(self.scope_patcher.stop)

    def tearDown(self):
        M.SHARED_BASE = self.original_shared

    def aggregate(self, *parts: str) -> Path:
        return M.SHARED_BASE / "demo" / "web" / "recon" / "aggregated" / Path(*parts)

    def recon(self, *parts: str) -> Path:
        return M.SHARED_BASE / "demo" / "web" / "recon" / Path(*parts)

    def test_query_normalizes_alias_and_returns_aggregate_metadata(self):
        path = self.aggregate("params.txt")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("https://example.com/search?q=1\n", encoding="utf-8")

        result = M.query(argparse.Namespace(program="demo", artifact="params.txt", shared_base=None))

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["artifact"], "params")
        self.assertEqual(result["path"], str(path))
        self.assertEqual(result["line_count"], 1)
        self.assertEqual(result["bytes"], path.stat().st_size)

    def test_query_missing_artifact_is_explicit(self):
        result = M.query(argparse.Namespace(program="demo", artifact="urls", shared_base=None))

        self.assertEqual(result["status"], "missing")
        self.assertEqual(result["exit_code"], 1)
        self.assertEqual(result["path"], str(self.aggregate("urls.txt")))

    def test_cli_query_uses_harness_shared_base_and_prints_path_only(self):
        shared_base = Path(self.tmp.name) / "mounted-shared"
        path = shared_base / "demo" / "web" / "recon" / "aggregated" / "params.txt"
        path.parent.mkdir(parents=True)
        path.write_text("https://example.com/search?q=1\n", encoding="utf-8")
        env = {**os.environ, "HARNESS_SHARED_BASE": str(shared_base)}

        completed = subprocess.run(
            [sys.executable, "scripts/recon_bus.py", "query", "demo", "--artifact", "param", "--format", "path"],
            cwd=PROJECT_ROOT,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), str(path))

    def test_append_url_records_only_urls_by_default(self):
        result = M.append(
            args(
                value=[
                    "https://example.com/a",
                    "https://example.com/a",
                    "https://example.com/b",
                ]
            )
        )

        self.assertEqual(result["primary"]["new"], 2)
        self.assertEqual(
            self.aggregate("urls.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/a", "https://example.com/b"],
        )
        self.assertFalse(self.aggregate("alive.txt").exists())
        self.assertEqual(
            self.recon("urls", "urls.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/a", "https://example.com/b"],
        )

    def test_append_known_alive_updates_alive_and_urls(self):
        result = M.append(
            args(
                kind="url",
                liveness="known",
                value=["https://example.com/alive"],
            )
        )

        self.assertEqual(result["primary"]["new"], 1)
        self.assertEqual(result["alive"]["new"], 1)
        self.assertEqual(
            self.aggregate("urls.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/alive"],
        )
        self.assertEqual(
            self.aggregate("alive.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/alive"],
        )

    def test_kind_alive_updates_alive_and_urls(self):
        result = M.append(args(kind="alive", value=["https://example.com/live"]))

        self.assertEqual(result["primary"]["new"], 1)
        self.assertEqual(result["urls"]["new"], 1)
        self.assertEqual(
            self.aggregate("alive.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/live"],
        )
        self.assertEqual(
            self.aggregate("urls.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/live"],
        )

    def test_probe_runs_httpx_only_on_new_delta(self):
        M.append(args(value=["https://example.com/already"]))
        fake_httpx = self.make_fake_httpx()

        result = M.append(
            args(
                run_id="probe-run",
                liveness="probe",
                httpx_bin=str(fake_httpx),
                value=[
                    "https://example.com/already",
                    "https://example.com/new",
                ],
            )
        )

        self.assertEqual(result["primary"]["new"], 1)
        self.assertEqual(result["httpx"]["count"], 1)
        self.assertEqual(
            self.aggregate("alive.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/new"],
        )
        delta = self.aggregate("runs", "probe-run", "delta", "urls.txt")
        self.assertEqual(delta.read_text(encoding="utf-8").splitlines(), ["https://example.com/new"])

    def test_param_append_updates_raw_and_regenerates_params(self):
        result = M.append(
            args(
                kind="param",
                value=[
                    "https://example.com/search?b=2&a=1",
                    "https://example.com/search?a=1&b=2",
                ],
            )
        )

        self.assertEqual(result["primary"]["new"], 2)
        self.assertTrue(self.aggregate("params_raw.txt").exists())
        self.assertTrue(self.aggregate("params.txt").exists())
        self.assertEqual(
            self.recon("params", "params_raw.txt").read_text(encoding="utf-8").splitlines(),
            [
                "https://example.com/search?b=2&a=1",
                "https://example.com/search?a=1&b=2",
            ],
        )

    def test_param_regeneration_replaces_existing_params_view(self):
        fake_uro = self.make_fake_uro_appender()
        self.aggregate("params.txt").parent.mkdir(parents=True, exist_ok=True)
        self.aggregate("params.txt").write_text("https://example.com/stale?old=1\n", encoding="utf-8")

        M.append(
            args(
                kind="param",
                uro_bin=str(fake_uro),
                value=["https://example.com/fresh?x=1"],
            )
        )

        self.assertEqual(
            self.aggregate("params.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/fresh?x=1"],
        )

    def test_param_append_rejects_bare_parameter_names(self):
        with self.assertRaisesRegex(ValueError, "full HTTP\\(S\\) URLs"):
            M.append(args(kind="param", value=["access_token", "https://example.com/search?q=1"]))

        self.assertFalse(self.aggregate("params_raw.txt").exists())
        self.assertFalse(self.aggregate("params.txt").exists())

    def test_repair_params_keeps_urls_and_quarantines_bare_names(self):
        raw = self.aggregate("params_raw.txt")
        raw.parent.mkdir(parents=True, exist_ok=True)
        raw.write_text(
            "access_token\nhttps://example.com/search?q=1\nclient_id\n",
            encoding="utf-8",
        )

        result = M.repair_params(argparse.Namespace(program="demo", shared_base=None, uro_bin=str(self.make_fake_uro_appender())))

        self.assertEqual(result["kept_urls"], 1)
        self.assertEqual(result["quarantined_non_urls"], 2)
        self.assertEqual(raw.read_text(encoding="utf-8").splitlines(), ["https://example.com/search?q=1"])
        self.assertEqual(self.aggregate("params.txt").read_text(encoding="utf-8").splitlines(), ["https://example.com/search?q=1"])
        quarantine = M.recon_root("demo") / "quarantine" / "non_url_param_candidates.txt"
        self.assertEqual(quarantine.read_text(encoding="utf-8").splitlines(), ["access_token", "client_id"])

    def test_host_writes_hosts_store(self):
        result = M.append(args(kind="host", value=["app.example.com"]))

        self.assertEqual(result["primary"]["new"], 1)
        self.assertEqual(
            self.aggregate("hosts.txt").read_text(encoding="utf-8").splitlines(),
            ["app.example.com"],
        )

    def test_non_url_inventory_does_not_update_url_index(self):
        result = M.append(args(kind="dir", value=["/admin"], no_index=False))
        host_result = M.append(args(kind="host", run_id="host-run", value=["app.example.com"], no_index=False))

        self.assertEqual(result["indexed"], [])
        self.assertEqual(host_result["indexed"], [])
        self.assertFalse(self.recon("url_index", "url_index.sqlite").exists())

    def test_url_inventory_updates_url_index(self):
        result = M.append(args(value=["https://example.com/indexed"], no_index=False))

        self.assertEqual(len(result["indexed"]), 1)
        self.assertTrue(self.recon("url_index", "url_index.sqlite").exists())

    def test_stdin_input_appends_values(self):
        with patch.object(sys, "stdin", io.StringIO("https://example.com/stdin\n")):
            result = M.append(args(stdin=True))

        self.assertEqual(result["primary"]["new"], 1)
        self.assertEqual(
            self.aggregate("urls.txt").read_text(encoding="utf-8").splitlines(),
            ["https://example.com/stdin"],
        )

    def test_index_failure_leaves_partial_manifest(self):
        with patch.object(M, "index_delta", side_effect=RuntimeError("sqlite locked")):
            result = M.append(args(run_id="index-failure-run", value=["https://example.com/a"]))

        self.assertEqual(result["status"], "partial_index_failed")
        manifest = self.aggregate("runs", "index-failure-run", "manifest.json")
        self.assertIn('"status": "partial_index_failed"', manifest.read_text(encoding="utf-8"))

    def test_generated_run_ids_are_not_second_granular(self):
        first = M.utc_stamp()
        second = M.utc_stamp()

        self.assertNotEqual(first, second)
        self.assertRegex(first, r"^\d{8}T\d{12}Z$")

    def test_promote_run_promotes_ports_to_services_inventory(self):
        run_root = Path(self.tmp.name) / "tool-run"
        normalized = run_root / "normalized"
        normalized.mkdir(parents=True)
        (normalized / "ports.txt").write_text(
            "api.example.com:8443\nhttps://www.example.com:10443\nedge.example.com:9443/tcp\n",
            encoding="utf-8",
        )
        (run_root / "raw").mkdir()
        (run_root / "raw" / "naabu.jsonl").write_text(
            '{"host":"api.example.com","port":8443}\n{"ip":"edge.example.com","port":9443}\n',
            encoding="utf-8",
        )

        result = promote_run.promote_run(
            argparse.Namespace(
                program="demo",
                run_root=str(run_root),
                shared_base=str(M.SHARED_BASE),
                no_index=True,
            )
        )

        self.assertIn("port", result["discovered"])
        self.assertEqual(result["services"]["normalized_count"], 3)
        self.assertEqual(
            self.aggregate("ports.txt").read_text(encoding="utf-8").splitlines(),
            [
                "api.example.com:8443",
                "edge.example.com:9443",
                "www.example.com:10443",
            ],
        )
        self.assertEqual(
            self.recon("services", "ports.txt").read_text(encoding="utf-8").splitlines(),
            [
                "api.example.com:8443",
                "edge.example.com:9443",
                "www.example.com:10443",
            ],
        )

    def test_promote_run_ignores_httpx_console_and_preserves_valid_urls(self):
        run_root = Path(self.tmp.name) / "noisy-run"
        (run_root / "raw").mkdir(parents=True)
        alive = run_root / "raw" / "httpx.txt"
        alive.write_text("[INF] httpx banner\n _  _  _\nhttps://example.com/live [200] [nginx]\n", encoding="utf-8")
        urls = run_root / "raw" / "urls.txt"
        urls.write_text("[INF] banner\nhttps://example.com/path\n", encoding="utf-8")
        result = promote_run.promote_run(argparse.Namespace(
            program="demo", run_root=str(run_root), shared_base=str(M.SHARED_BASE),
            no_index=True, probe_urls=False,
        ))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.aggregate("alive.txt").read_text().splitlines(), ["https://example.com/live"])
        self.assertEqual(self.aggregate("urls.txt").read_text().splitlines(),
                         ["https://example.com/live", "https://example.com/path"])
        self.assertEqual(result["coverage"][str(alive)]["ignored_non_url"], 2)

    def test_promote_run_excludes_internal_logs_even_when_manifest_declares_them(self):
        run_root = Path(self.tmp.name) / "status-run"
        output = run_root / "dirs_status" / "200" / "found.txt"
        output.parent.mkdir(parents=True)
        output.write_text("https://example.com/admin\n", encoding="utf-8")
        log = run_root / "dirs_status" / "_logs" / "alive.txt"
        log.parent.mkdir()
        log.write_text("ASCII BANNER\n", encoding="utf-8")
        (run_root / "manifest.json").write_text('{"output": "dirs_status/_logs/alive.txt"}')
        result = promote_run.promote_run(argparse.Namespace(
            program="demo", run_root=str(run_root), shared_base=str(M.SHARED_BASE),
            no_index=True, probe_urls=False,
        ))
        self.assertNotIn(str(log), result["discovered"].get("alive", []))
        self.assertEqual(result["excluded_internal_logs"], [str(log)])
        self.assertIn(str(output), result["discovered"]["dir"])
        self.assertFalse(self.aggregate("alive.txt").exists())
        self.assertEqual(self.aggregate("dirs.txt").read_text().splitlines(), ["https://example.com/admin"])

    def test_promote_run_excludes_absolute_manifest_log_with_relative_run_root(self):
        run_root = Path(self.tmp.name) / "relative-status-run"
        log = run_root / "custom" / "_logs" / "alive.txt"
        log.parent.mkdir(parents=True)
        log.write_text("https://example.com/not-alive\n", encoding="utf-8")
        (run_root / "manifest.json").write_text(json.dumps({"output": str(log)}), encoding="utf-8")
        result = promote_run.promote_run(argparse.Namespace(
            program="demo", run_root=os.path.relpath(run_root), shared_base=str(M.SHARED_BASE),
            no_index=True, probe_urls=False,
        ))
        self.assertEqual(result["excluded_internal_logs"], [str(log)])
        self.assertFalse(self.aggregate("alive.txt").exists())

    def test_promote_run_excludes_manifest_symlink_to_internal_log(self):
        run_root = Path(self.tmp.name) / "linked-status-run"
        log = run_root / "custom" / "_logs" / "alive.txt"
        log.parent.mkdir(parents=True)
        log.write_text("https://example.com/not-alive\n", encoding="utf-8")
        link = run_root / "custom" / "alive.txt"
        link.symlink_to(log)
        (run_root / "manifest.json").write_text(json.dumps({"output": "custom/alive.txt"}), encoding="utf-8")
        result = promote_run.promote_run(argparse.Namespace(
            program="demo", run_root=str(run_root), shared_base=str(M.SHARED_BASE),
            no_index=True, probe_urls=False,
        ))
        self.assertEqual(result["excluded_internal_logs"], [str(link)])
        self.assertFalse(self.aggregate("alive.txt").exists())

    def test_promote_run_excludes_direct_symlink_outside_run(self):
        run_root = Path(self.tmp.name) / "external-link-run"
        run_root.mkdir()
        external = Path(self.tmp.name) / "other-run-alive.txt"
        external.write_text("https://example.com/not-this-run\n", encoding="utf-8")
        link = run_root / "alive.txt"
        link.symlink_to(external)
        result = promote_run.promote_run(argparse.Namespace(
            program="demo", run_root=str(run_root), shared_base=str(M.SHARED_BASE),
            no_index=True, probe_urls=False,
        ))
        self.assertEqual(result["discovered"], {})
        self.assertEqual(result["excluded_internal_logs"], [str(link)])
        self.assertFalse(self.aggregate("alive.txt").exists())

    def test_promote_run_excludes_direct_output_directory_symlink_to_logs(self):
        run_root = Path(self.tmp.name) / "linked-raw-run"
        log_dir = run_root / "custom" / "_logs"
        log_dir.mkdir(parents=True)
        (log_dir / "urls.txt").write_text("https://example.com/not-a-url-queue\n", encoding="utf-8")
        (run_root / "raw").symlink_to(log_dir, target_is_directory=True)
        result = promote_run.promote_run(argparse.Namespace(
            program="demo", run_root=str(run_root), shared_base=str(M.SHARED_BASE),
            no_index=True, probe_urls=False,
        ))
        self.assertEqual(result["discovered"], {})
        self.assertEqual(result["excluded_internal_logs"], [str(run_root / "raw" / "urls.txt")])
        self.assertFalse(self.aggregate("urls.txt").exists())

    def test_promote_run_reports_malformed_url_with_source_location(self):
        run_root = Path(self.tmp.name) / "bad-run"
        run_root.mkdir()
        (run_root / "alive.txt").write_text("http://[broken\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, r"alive.txt:1.*Invalid IPv6 URL"):
            promote_run.promote_run(argparse.Namespace(
                program="demo", run_root=str(run_root), shared_base=str(M.SHARED_BASE),
                no_index=True, probe_urls=False,
            ))
        self.assertFalse(self.aggregate("alive.txt").exists())

    def test_promote_run_filters_console_in_param_and_js_without_losing_urls(self):
        run_root = Path(self.tmp.name) / "mixed-run"
        run_root.mkdir()
        (run_root / "params_raw.txt").write_text(
            "[INF] collecting\nhttps://example.com/search?q=1\n", encoding="utf-8")
        (run_root / "jsfiles.txt").write_text(
            " __ banner __\nhttps://example.com/app.js\n", encoding="utf-8")
        result = promote_run.promote_run(argparse.Namespace(
            program="demo", run_root=str(run_root), shared_base=str(M.SHARED_BASE),
            no_index=True, probe_urls=False,
        ))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.aggregate("params_raw.txt").read_text().splitlines(),
                         ["https://example.com/search?q=1"])
        self.assertEqual(self.aggregate("jsfiles.txt").read_text().splitlines(),
                         ["https://example.com/app.js"])
        self.assertEqual(self.aggregate("urls.txt").read_text().splitlines(),
                         ["https://example.com/search?q=1", "https://example.com/app.js"])
        self.assertEqual(result["coverage"][str(run_root / "params_raw.txt")]["ignored_non_url"], 1)

    def test_cli_append_probes_urls_by_default_and_treats_alive_as_known(self):
        parser = M.build_parser()
        url_args = parser.parse_args(["append", "demo", "--kind", "url", "--value", "https://example.com/a"])
        alive_args = parser.parse_args(["append", "demo", "--kind", "alive", "--value", "https://example.com/a"])

        self.assertEqual(url_args.liveness, "probe")
        self.assertEqual(alive_args.liveness, "probe")
        result = M.append(alive_args)
        self.assertEqual(result["liveness"], "known")

    def test_scope_gate_quarantines_and_rejects_out_of_scope_routable_values(self):
        class ExactOnlyScope(AllowAllScope):
            def is_in_scope(self, _: str) -> bool:
                return "in-scope.example" in _

            def is_wildcard_scope(self, _: str) -> bool:
                return False

        with patch.object(M, "ScopeValidator", ExactOnlyScope):
            with self.assertRaisesRegex(SystemExit, "out-of-scope"):
                M.append(args(kind="alive", value=["https://outside.example/"]))
            with self.assertRaisesRegex(SystemExit, "out-of-scope"):
                M.append(args(kind="wild", value=["*.in-scope.example"]))
            with self.assertRaisesRegex(SystemExit, "out-of-scope"):
                M.append(args(kind="dir", value=["https://outside.example/admin"]))

        self.assertEqual(
            self.recon("quarantine", "out_of_scope_alive.txt").read_text(encoding="utf-8").splitlines(),
            ["https://outside.example/"],
        )
        self.assertEqual(
            self.recon("quarantine", "out_of_scope_wild.txt").read_text(encoding="utf-8").splitlines(),
            ["*.in-scope.example"],
        )
        self.assertFalse(self.aggregate("alive.txt").exists())
        self.assertFalse(self.aggregate("wild.txt").exists())

    def test_out_of_scope_values_are_quarantined_and_the_rest_is_appended(self):
        self.scope_patcher.stop()
        self.addCleanup(self.scope_patcher.start)
        scopes = M.SHARED_BASE.parent / "scopes" / "demo"
        scopes.mkdir(parents=True)
        (scopes / "in-scope.txt").write_text("*.example.com\n", encoding="utf-8")
        with patch("sys.stderr", new_callable=io.StringIO) as stderr, patch("sys.stdout", new_callable=io.StringIO) as stdout:
            code = M.main(["append", "demo", "--kind", "js", "--no-index",
                           "--value", "https://app.example.com/a.js", "--value", "https://cdn.other.test/b.js"])
        self.assertEqual(code, 0)
        quarantine = self.recon("quarantine", "out_of_scope_js.txt")
        self.assertEqual(quarantine.read_text(encoding="utf-8").splitlines(), ["https://cdn.other.test/b.js"])
        self.assertEqual(self.aggregate("jsfiles.txt").read_text(encoding="utf-8").splitlines(), ["https://app.example.com/a.js"])
        self.assertEqual(json.loads(stdout.getvalue())["quarantined"], {"count": 1, "path": str(quarantine)})
        self.assertIn(f"1 out-of-scope js value(s) NOT appended, quarantined at {quarantine}", stderr.getvalue())
        # Nothing under aggregated/ (run copies included) may name the refused value.
        for path in self.aggregate().rglob("*"):
            if path.is_file():
                self.assertNotIn("cdn.other.test", path.read_text(encoding="utf-8"), path)

    def test_hosts_granted_by_url_or_with_one_excluded_path_are_kept(self):
        self.scope_patcher.stop()
        self.addCleanup(self.scope_patcher.start)
        scopes = M.SHARED_BASE.parent / "scopes" / "demo"
        scopes.mkdir(parents=True)
        (scopes / "in-scope.txt").write_text("https://app.example.com\n*.shop.test\n", encoding="utf-8")
        (scopes / "out-of-scope.txt").write_text("https://www.shop.test/blog\ndev.shop.test\n", encoding="utf-8")
        with patch("sys.stderr", new_callable=io.StringIO):
            M.append(args(kind="host", value=["app.example.com", "www.shop.test", "dev.shop.test", "other.test"]))
        self.assertEqual(self.aggregate("hosts.txt").read_text(encoding="utf-8").splitlines(), ["app.example.com", "www.shop.test"])
        self.assertEqual(
            self.recon("quarantine", "out_of_scope_host.txt").read_text(encoding="utf-8").splitlines(),
            ["dev.shop.test", "other.test"],
        )

    def test_find_tool_checks_user_tool_directories_when_path_is_minimal(self):
        home = Path(self.tmp.name) / "home"
        binary = home / "go" / "bin" / "httpx"
        binary.parent.mkdir(parents=True)
        binary.write_text("#!/bin/sh\n", encoding="utf-8")
        binary.chmod(binary.stat().st_mode | 0o111)
        with patch.object(M.Path, "home", return_value=home), patch.object(M.shutil, "which", return_value=None):
            self.assertEqual(M.find_tool("httpx"), str(binary))

    def test_cli_exits_non_zero_on_a_partial_result(self):
        broken = {"ran": True, "success": False, "error": "httpx failed", "output": "", "count": 0}
        argv = ["append", "demo", "--kind", "url", "--no-index", "--value", "https://example.com/a"]
        with patch("sys.stdout", new_callable=io.StringIO) as stdout, patch.object(M, "run_httpx", return_value=broken):
            self.assertEqual(M.main(argv), 1)
        self.assertEqual(json.loads(stdout.getvalue())["status"], "partial_probe_failed")
        with patch("sys.stdout", new_callable=io.StringIO), patch.object(M, "run_httpx", side_effect=self.fake_httpx):
            self.assertEqual(M.main(argv), 0)

    def test_probe_keeps_the_per_host_pace(self):
        batch = Path(self.tmp.name) / "batch.txt"
        batch.write_text("https://example.com/a\n", encoding="utf-8")
        done = subprocess.CompletedProcess([], 0, stdout="https://example.com/a\n", stderr="")
        with patch.object(M.subprocess, "run", return_value=done) as run:
            M.run_httpx(batch, Path(self.tmp.name) / "out.txt", httpx_bin=str(self.make_fake_httpx()))
        command = run.call_args.args[0]
        # httpx waits for an open stdin to close, which under an agent never happens.
        self.assertIs(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        for flag in ("-rl", "-t"):
            self.assertLessEqual(int(command[command.index(flag) + 1]), M.DEFAULT_TARGET_RPS)

    def test_probe_failure_retains_pending_delta_for_retry(self):
        def failed_httpx(input_path: Path, output_path: Path, *, httpx_bin: str | None = None, rps: float = 15.0) -> dict[str, object]:
            return {"ran": True, "success": False, "error": "temporary failure", "output": str(output_path), "count": 0}

        with patch.object(M, "run_httpx", side_effect=failed_httpx):
            failed = M.append(args(liveness="probe", value=["https://example.com/retry"]))
        self.assertEqual(failed["status"], "partial_probe_failed")
        self.assertEqual(self.aggregate("pending_probe.txt").read_text(encoding="utf-8").splitlines(), ["https://example.com/retry"])

        with patch.object(M, "run_httpx", side_effect=self.fake_httpx):
            recovered = M.append(args(run_id="retry-run", liveness="probe", value=[]))
        self.assertEqual(recovered["status"], "ok")
        self.assertEqual(self.aggregate("pending_probe.txt").read_text(encoding="utf-8"), "")
        self.assertEqual(self.aggregate("alive.txt").read_text(encoding="utf-8").splitlines(), ["https://example.com/retry"])

    def test_a_probe_drops_waiting_urls_that_are_out_of_scope_now(self):
        self.scope_patcher.stop()
        self.addCleanup(self.scope_patcher.start)
        scopes = M.SHARED_BASE.parent / "scopes" / "demo"
        scopes.mkdir(parents=True)
        (scopes / "in-scope.txt").write_text("*.example.com\n", encoding="utf-8")
        M.write_lines(self.aggregate("pending_probe.txt"), ["https://old.example.com/a", "https://app.example.com/b"])
        (scopes / "out-of-scope.txt").write_text("old.example.com\n", encoding="utf-8")

        with patch.object(M, "run_httpx", side_effect=self.fake_httpx):
            result = M.append(args(liveness="probe", value=["https://app.example.com/c"]))

        self.assertEqual(self.aggregate("alive.txt").read_text(encoding="utf-8").splitlines(),
                         ["https://app.example.com/b", "https://app.example.com/c"])
        self.assertEqual(result["pending_quarantined"]["count"], 1)
        self.assertEqual(self.recon("quarantine", "out_of_scope_url.txt").read_text(encoding="utf-8").splitlines(),
                         ["https://old.example.com/a"])

    def test_probe_uses_the_programs_own_limit_when_it_is_lower(self):
        conf = M.SHARED_BASE / "demo" / "web" / "rate_limit.conf"
        self.assertEqual(M.probe_rps("demo"), M.DEFAULT_TARGET_RPS)
        conf.parent.mkdir(parents=True)
        for body, rps, flags in (("default=5\n", 5, ["-rl", "5", "-t", "5"]), ("default=0.5\n", 0.5, ["-rlm", "30", "-t", "1"]),
                                 ("default=50\n", M.DEFAULT_TARGET_RPS, ["-rl", "15", "-t", "15"])):
            conf.write_text(body, encoding="utf-8")
            batch = Path(self.tmp.name) / "batch.txt"
            batch.write_text("https://example.com/a\n", encoding="utf-8")
            done = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            with patch.object(M.subprocess, "run", return_value=done) as run:
                M.run_httpx(batch, Path(self.tmp.name) / "out.txt", httpx_bin=str(self.make_fake_httpx()), rps=M.probe_rps("demo"))
            self.assertEqual(M.probe_rps("demo"), rps)
            command = run.call_args.args[0]
            self.assertEqual(command[command.index("-l") - 4:command.index("-l")], flags)

    def test_scope_is_read_where_the_puller_saves_it(self):
        from agents.scope_seed_files import scopes_base

        for name in ("shared/web_bounty", "custom"):
            base = Path(self.tmp.name) / name
            with patch.dict(os.environ, {"HARNESS_SHARED_BASE": str(base)}), patch.object(M, "SHARED_BASE", base):
                self.assertEqual(M.scopes_root(), scopes_base())

    def test_hosts_and_wildcards_use_separate_aggregates(self):
        M.append(args(kind="host", value=["api.example.com"]))
        M.append(args(kind="wild", value=["*.example.com"]))
        self.assertEqual(self.aggregate("hosts.txt").read_text(encoding="utf-8").splitlines(), ["api.example.com"])
        self.assertEqual(self.aggregate("wild.txt").read_text(encoding="utf-8").splitlines(), ["*.example.com"])

    def fake_httpx(self, input_path: Path, output_path: Path, *, httpx_bin: str | None = None, rps: float = 15.0) -> dict[str, object]:
        lines = M.read_file_lines(input_path)
        M.write_lines(output_path, lines)
        return {"ran": True, "success": True, "output": str(output_path), "count": len(lines)}

    def make_fake_httpx(self) -> Path:
        path = Path(self.tmp.name) / "httpx"
        path.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            "args = sys.argv\n"
            "source = Path(args[args.index('-l') + 1])\n"
            "for line in source.read_text().splitlines():\n"
            "    if line.strip():\n"
            "        print(line.strip())\n",
            encoding="utf-8",
        )
        path.chmod(path.stat().st_mode | 0o111)
        return path

    def make_fake_uro_appender(self) -> Path:
        path = Path(self.tmp.name) / "uro"
        path.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "from pathlib import Path\n"
            "output = Path(sys.argv[sys.argv.index('-o') + 1])\n"
            "with output.open('a', encoding='utf-8') as handle:\n"
            "    for line in sys.stdin:\n"
            "        if line.strip():\n"
            "            handle.write(line.strip() + '\\n')\n",
            encoding="utf-8",
        )
        path.chmod(path.stat().st_mode | 0o111)
        return path


if __name__ == "__main__":
    unittest.main()
