#!/usr/bin/env python3
"""Unit tests for url_ingest.py — URL Ingestor + Review Tracker."""

import contextlib
import io
import unittest
import tempfile
import os
import sys
import sqlite3
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

# Mock SHARED_BASE to a temp directory for tests
TEMP_SHARED = Path(tempfile.mkdtemp())

import agents.url_ingest as M


class TestNormalizeUrl(unittest.TestCase):
    def test_basic(self):
        u = M.normalize_url("HTTPS://API.Canva.COM/api/v2/widgets?sort=asc&limit=10")
        self.assertEqual(u, "https://api.canva.com/api/v2/widgets?limit=10&sort=asc")

    def test_param_order_sorted(self):
        u = M.normalize_url("https://example.com/abc?z=1&a=2&m=5")
        self.assertEqual(u, "https://example.com/abc?a=2&m=5&z=1")

    def test_strips_fragment(self):
        u = M.normalize_url("https://example.com/page#section")
        self.assertEqual(u, "https://example.com/page")

    def test_default_scheme(self):
        u = M.normalize_url("example.com/path")
        self.assertTrue(u.startswith("https://"))


class TestUrlHashes(unittest.TestCase):
    def test_url_hash_deterministic(self):
        url = "https://api.canva.com/api/v2/widgets?limit=10&sort=asc"
        h1 = M.url_hashes(url)
        h2 = M.url_hashes(url)
        self.assertEqual(h1, h2)

    def test_url_hash_differs_for_different_urls(self):
        h1 = M.url_hashes("https://a.com")
        h2 = M.url_hashes("https://b.com")
        self.assertNotEqual(h1[0], h2[0])  # url_hash differs

    def test_param_hash_same_for_same_param_keys(self):
        h1 = M.url_hashes("https://a.com?x=1&y=2")
        h2 = M.url_hashes("https://a.com?y=3&x=4")
        self.assertEqual(h1[2], h2[2])  # param_hash same (same keys)

    def test_param_hash_differs_for_different_param_keys(self):
        h1 = M.url_hashes("https://a.com?x=1")
        h2 = M.url_hashes("https://a.com?x=1&y=2")
        self.assertNotEqual(h1[2], h2[2])


class TestIngestRoundtrip(unittest.TestCase):
    def setUp(self):
        self.program = "testprog"
        self.db_path = TEMP_SHARED / self.program / "web" / "recon" / "url_index" / "url_index.sqlite"
        M.SHARED_BASE = TEMP_SHARED
        M.init_db(self.program)
        # Ingest filters by default: keep every test off real saved scopes and
        # the network. Tests that need their own scope or puller patch over this.
        for patcher in (
            patch.object(M.ScopeValidator, "SCOPES_BASE", TEMP_SHARED / "empty-scopes"),
            patch.object(M.ScopeValidator, "LEGACY_RECON_BASE", TEMP_SHARED / "empty-legacy"),
            patch.object(M.subprocess, "run", return_value=M.subprocess.CompletedProcess([], 1, "", "no network")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self):
        if self.db_path.exists():
            self.db_path.unlink()

    def _last_import(self, columns="urls_accepted, urls_rejected, scope_mode, scope_source"):
        with M.get_conn(self.program) as conn:
            return conn.execute(f"SELECT {columns} FROM imports ORDER BY id DESC LIMIT 1").fetchone()

    def test_default_is_auto_and_falls_back_to_unfiltered_after_failed_pull(self):
        source = TEMP_SHARED / "default-auto.txt"
        source.write_text("https://unknown.example.test/a\n")
        with patch.object(M.subprocess, "run", return_value=M.subprocess.CompletedProcess([], 1, "", "mock")) as run:
            M.ingest(self.program, source_file=str(source))
        self.assertEqual([call.args[0][-1] for call in run.call_args_list], list(M.PULLSCOPE_PLATFORMS))
        self.assertEqual(tuple(self._last_import()), (1, 0, "no_scope_after_pull", "no_scope_after_pull"))

    def test_default_filters_with_saved_scope_without_pulling(self):
        scopes = TEMP_SHARED / "default-saved-scopes"
        (scopes / self.program).mkdir(parents=True, exist_ok=True)
        (scopes / self.program / "in-scope.txt").write_text("*.in.example.test\n")
        source = TEMP_SHARED / "default-saved.txt"
        source.write_text("https://a.in.example.test/x\nhttps://out.example.test/y\n")
        with patch.object(M.ScopeValidator, "SCOPES_BASE", scopes), patch.object(M.subprocess, "run") as run:
            M.ingest(self.program, source_file=str(source))
        run.assert_not_called()
        self.assertEqual(tuple(self._last_import()), (1, 1, "saved_scope", "saved_scope"))
        with M.get_conn(self.program) as conn:
            self.assertEqual([r[0] for r in conn.execute("SELECT host FROM urls")], ["a.in.example.test"])

    def test_failed_pull_is_not_retried_within_window_and_note_says_so(self):
        source = TEMP_SHARED / "backoff.txt"
        source.write_text("https://open.example.test/a\n")
        failing = M.subprocess.CompletedProcess([], 1, "", "mock")
        with patch.object(M.subprocess, "run", return_value=failing) as run:
            M.ingest(self.program, source_file=str(source))
            M.ingest(self.program, source_file=str(source))
            M.ingest(self.program, source_file=str(source))
        self.assertEqual(run.call_count, len(M.PULLSCOPE_PLATFORMS))
        mode, origin, note, accepted = self._last_import("scope_mode, scope_source, scope_note, urls_accepted")
        self.assertEqual((mode, origin, accepted), ("no_scope_pull_skipped", "no_scope_pull_skipped", 1))
        self.assertIn("skipped scope pull", note)
        self.assertIn("retry after", note)

    def test_timed_out_pull_counts_as_failed_pull(self):
        source = TEMP_SHARED / "pull-timeout.txt"
        source.write_text("https://open.example.test/a\n")
        with patch.object(M.subprocess, "run", side_effect=M.subprocess.TimeoutExpired(["x"], 90)) as run:
            M.ingest(self.program, source_file=str(source))
            M.ingest(self.program, source_file=str(source))
        self.assertEqual(run.call_count, len(M.PULLSCOPE_PLATFORMS))
        mode, origin, accepted = self._last_import("scope_mode, scope_source, urls_accepted")
        self.assertEqual((mode, origin, accepted), ("no_scope_pull_skipped", "no_scope_pull_skipped", 1))

    def test_failed_pull_is_retried_after_window(self):
        source = TEMP_SHARED / "backoff-expired.txt"
        source.write_text("https://open.example.test/a\n")
        failing = M.subprocess.CompletedProcess([], 1, "", "mock")
        with patch.object(M.subprocess, "run", return_value=failing) as run:
            M.ingest(self.program, source_file=str(source))
            old = (M.datetime.now(M.timezone.utc) - M.SCOPE_PULL_RETRY_AFTER - M.timedelta(minutes=1)).isoformat()
            with M.get_conn(self.program) as conn:
                conn.execute("UPDATE imports SET imported_at = ?", (old,))
                conn.commit()
            M.ingest(self.program, source_file=str(source))
        self.assertEqual(run.call_count, 2 * len(M.PULLSCOPE_PLATFORMS))
        self.assertEqual(self._last_import("scope_source")[0], "no_scope_after_pull")

    def test_skipped_imports_do_not_extend_the_window(self):
        source = TEMP_SHARED / "backoff-no-extend.txt"
        source.write_text("https://open.example.test/a\n")
        failing = M.subprocess.CompletedProcess([], 1, "", "mock")
        with patch.object(M.subprocess, "run", return_value=failing) as run:
            M.ingest(self.program, source_file=str(source))
            old = (M.datetime.now(M.timezone.utc) - M.SCOPE_PULL_RETRY_AFTER - M.timedelta(minutes=1)).isoformat()
            with M.get_conn(self.program) as conn:
                conn.execute("UPDATE imports SET imported_at = ?", (old,))
                # A skipped import made after the failure must not count.
                conn.execute(
                    "INSERT INTO imports (source_file, program, scope_mode, scope_source, imported_at) "
                    "VALUES ('x', ?, 'no_scope_after_pull', 'no_scope_pull_skipped', ?)",
                    (self.program, M.datetime.now(M.timezone.utc).isoformat()),
                )
                conn.commit()
            M.ingest(self.program, source_file=str(source))
        self.assertEqual(run.call_count, 2 * len(M.PULLSCOPE_PLATFORMS))

    def test_scope_saved_during_backoff_is_used_immediately(self):
        scopes = TEMP_SHARED / "backoff-later-scopes"
        source = TEMP_SHARED / "backoff-later.txt"
        source.write_text("https://a.in.example.test/x\nhttps://out.example.test/y\n")
        failing = M.subprocess.CompletedProcess([], 1, "", "mock")
        with patch.object(M.ScopeValidator, "SCOPES_BASE", scopes), patch.object(
            M.subprocess, "run", return_value=failing
        ) as run:
            M.ingest(self.program, source_file=str(source))
            (scopes / self.program).mkdir(parents=True, exist_ok=True)
            (scopes / self.program / "in-scope.txt").write_text("*.in.example.test\n")
            M.ingest(self.program, source_file=str(source))
        self.assertEqual(run.call_count, len(M.PULLSCOPE_PLATFORMS))
        self.assertEqual(tuple(self._last_import()), (1, 1, "saved_scope", "saved_scope"))

    def test_off_implicitly_never_runs_scope_puller(self):
        source = TEMP_SHARED / "off-no-pull.txt"
        source.write_text("https://unknown.example.test/a\n")
        with patch.object(M.ScopeValidator, "SCOPES_BASE", TEMP_SHARED / "empty-scopes"), patch.object(
            M.ScopeValidator, "LEGACY_RECON_BASE", TEMP_SHARED / "empty-legacy"
        ), patch.object(M.subprocess, "run", return_value=M.subprocess.CompletedProcess([], 1, "", "mock")) as run:
            M.ingest(self.program, source_file=str(source), scope_filter="off")
        run.assert_not_called()
        with M.get_conn(self.program) as conn:
            row = conn.execute(
                "SELECT urls_accepted, urls_rejected, scope_mode, scope_source "
                "FROM imports ORDER BY id DESC LIMIT 1"
            ).fetchone()
        self.assertEqual(tuple(row), (1, 0, "scope_filter_off", "saved_scope"))

    def test_on_implicitly_pulls_missing_scope_and_rejects_out_of_scope(self):
        source = TEMP_SHARED / "on-pull.txt"
        source.write_text("https://in.example.test/a\nhttps://out.example.test/b\n")
        scopes = TEMP_SHARED / "on-scopes"

        def successful_pull(args, **kwargs):
            scope = scopes / self.program / "in-scope.txt"
            scope.parent.mkdir(parents=True, exist_ok=True)
            scope.write_text("in.example.test\n")
            return M.subprocess.CompletedProcess(args, 0, "", "")

        with patch.object(M.ScopeValidator, "SCOPES_BASE", scopes), patch.object(
            M.ScopeValidator, "LEGACY_RECON_BASE", TEMP_SHARED / "empty-legacy"
        ), patch.object(M.subprocess, "run", side_effect=successful_pull) as run:
            M.ingest(self.program, source_file=str(source), scope_filter="on")
        self.assertEqual(run.call_count, 1)
        with M.get_conn(self.program) as conn:
            row = conn.execute(
                "SELECT urls_accepted, urls_rejected, scope_mode, scope_source FROM imports"
            ).fetchone()
            hosts = [row[0] for row in conn.execute("SELECT host FROM urls")]
        self.assertEqual(tuple(row), (1, 1, "pulled_scope", "pulled_scope"))
        self.assertEqual(hosts, ["in.example.test"])

    def test_ingest_repull_options_use_mode_defaults_and_honor_overrides(self):
        source = TEMP_SHARED / "mode-matrix.txt"
        source.write_text("https://unknown.example.test/a\n")
        cases = [
            ({}, 3, "no_scope_after_pull", "no_scope_after_pull"),
            ({"scope_filter": "off", "repull_scope": False}, 0, "scope_filter_off", "saved_scope"),
            ({"scope_filter": "off", "repull_scope": True}, 3, "scope_filter_off", "no_scope_after_pull"),
            ({"scope_filter": "auto"}, 3, "no_scope_after_pull", "no_scope_after_pull"),
            ({"scope_filter": "auto", "repull_scope": True}, 3, "no_scope_after_pull", "no_scope_after_pull"),
            ({"scope_filter": "auto", "repull_scope": False}, 0, "no_saved_scope", "saved_scope"),
            ({"scope_filter": "on"}, 3, "no_scope_after_pull", "no_scope_after_pull"),
            ({"scope_filter": "on", "repull_scope": True}, 3, "no_scope_after_pull", "no_scope_after_pull"),
            ({"scope_filter": "on", "repull_scope": False}, 0, "no_saved_scope", "saved_scope"),
            ({"scope_filter": "unknown"}, 3, "no_scope_after_pull", "no_scope_after_pull"),
            ({"scope_filter": "OFF"}, 3, "no_scope_after_pull", "no_scope_after_pull"),
            ({"scope_filter": None}, 3, "no_scope_after_pull", "no_scope_after_pull"),
        ]
        for kwargs, count, mode, origin in cases:
            with self.subTest(kwargs=kwargs), patch.object(
                M.ScopeValidator, "SCOPES_BASE", TEMP_SHARED / "empty-scopes"
            ), patch.object(M.ScopeValidator, "LEGACY_RECON_BASE", TEMP_SHARED / "empty-legacy"), patch.object(
                M.subprocess, "run", return_value=M.subprocess.CompletedProcess([], 1, "", "mock")
            ) as run:
                with M.get_conn(self.program) as conn:
                    # Each case starts outside the failed-pull retry window.
                    conn.execute("DELETE FROM imports")
                    conn.commit()
                M.ingest(self.program, source_file=str(source), **kwargs)
                self.assertEqual(run.call_count, count)
                if count:
                    self.assertEqual([call.args[0][-1] for call in run.call_args_list], list(M.PULLSCOPE_PLATFORMS))
                with M.get_conn(self.program) as conn:
                    row = conn.execute(
                        "SELECT urls_accepted, urls_rejected, scope_mode, scope_source "
                        "FROM imports ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                self.assertEqual(tuple(row), (1, 0, mode, origin))

    def test_ingest_cli_repull_defaults_and_overrides(self):
        cases = [([], True), (["--scope-filter", "off"], False),
                 (["--scope-filter", "auto"], True),
                 (["--scope-filter", "off", "--repull-scope"], True),
                 (["--scope-filter", "auto", "--no-repull-scope"], False)]
        for flags, expected in cases:
            with self.subTest(flags=flags), patch.object(M, "ingest") as ingest, patch.object(
                sys, "argv", ["url_ingest.py", "ingest", self.program, *flags]
            ):
                M.main()
                self.assertIs(ingest.call_args.kwargs["repull_scope"], expected)

    def test_ingest_cli_rejects_non_cli_scope_modes(self):
        for mode in ("on", "unknown", "OFF"):
            with self.subTest(mode=mode), patch.object(M, "ingest") as ingest, patch.object(
                sys, "argv", ["url_ingest.py", "ingest", self.program, "--scope-filter", mode]
            ), self.assertRaises(SystemExit) as error:
                M.main()
            self.assertEqual(error.exception.code, 2)
            ingest.assert_not_called()

    def test_ingest_dedupes(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
            tf.write("https://api.canva.com/api/v2/widgets?limit=10\n")
            tf.write("https://api.canva.com/api/v2/widgets?limit=10\n")  # exact duplicate
            tf.write("https://api.canva.com/api/v2/widgets?limit=10\n")  # duplicate again
            tf.flush()
            tf_path = tf.name
        try:
            M.ingest(self.program, source_file=tf_path, run_id="test-run")
            with M.get_conn(self.program) as conn:
                count = conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0]
                self.assertEqual(count, 1)  # exact duplicates collapsed to 1
        finally:
            os.unlink(tf_path)

    def test_ingest_records_source(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
            tf.write("https://example.com/a\nhttps://example.com/b\n")
            tf.flush()
            tf_path = tf.name
        try:
            M.ingest(self.program, source_file=tf_path, run_id="test-run")
            with M.get_conn(self.program) as conn:
                rows = conn.execute(
                    "SELECT source FROM urls ORDER BY id",
                ).fetchall()
                self.assertTrue(all(r["source"] == os.path.basename(tf_path) for r in rows))
        finally:
            os.unlink(tf_path)

    def test_ingest_populates_parameter_map_from_query_urls(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
            tf.write("https://example.com/search?q=test&redirect=https://example.net/\n")
            tf.flush()
            tf_path = tf.name
        try:
            M.ingest(self.program, source_file=tf_path, run_id="param-map-run")
            with M.get_conn(self.program) as conn:
                rows = conn.execute(
                    "SELECT po.param_key, po.location, po.value_shape, po.lane_hints "
                    "FROM parameter_observations po ORDER BY po.param_key"
                ).fetchall()
            self.assertEqual([row["param_key"] for row in rows], ["q", "redirect"])
            self.assertTrue(all(row["location"] == "query" for row in rows))
            redirect = [row for row in rows if row["param_key"] == "redirect"][0]
            self.assertEqual(redirect["value_shape"], "url")
            self.assertIn("ssrf", json.loads(redirect["lane_hints"]))
        finally:
            os.unlink(tf_path)

    def test_ingest_from_stdin_commits_and_logs_import(self):
        import io
        import sys

        old_stdin = sys.stdin
        sys.stdin = io.StringIO(
            "https://stdin.example.com/a\n"
            "https://stdin.example.com/a\n"
            "https://stdin.example.com/b\n"
        )
        try:
            M.ingest(self.program, source_file=None, run_id="stdin-run")
        finally:
            sys.stdin = old_stdin

        with M.get_conn(self.program) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM urls WHERE host='stdin.example.com'"
            ).fetchone()[0]
            self.assertEqual(count, 2)
            imported = conn.execute(
                "SELECT source_file, run_id, urls_imported FROM imports "
                "WHERE source_file='stdin' ORDER BY id DESC LIMIT 1"
            ).fetchone()
            self.assertIsNotNone(imported)
            self.assertEqual(imported["run_id"], "stdin-run")
            self.assertEqual(imported["urls_imported"], 2)

    def test_ingest_scope_filter_writes_temp_files_and_rejects_out_of_scope(self):
        class DemoScope:
            def __init__(self, program: str, strict: bool = True):
                self.program = program
                self.strict = strict

            def is_empty(self):
                return False

            def scope_summary(self):
                return "example.com"

            def partition(self, urls):
                accepted = [url for url in urls if "example.com" in url]
                rejected = [url for url in urls if "example.com" not in url]
                return accepted, rejected

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
            tf.write("https://example.com/a\n")
            tf.write("https://evil.test/b\n")
            tf.flush()
            tf_path = tf.name
        try:
            with patch.object(M, "ScopeValidator", DemoScope):
                M.ingest(
                    self.program,
                    source_file=tf_path,
                    run_id="scoped-run",
                    scope_filter="auto",
                )
            with M.get_conn(self.program) as conn:
                urls = conn.execute("SELECT canonical_url FROM urls ORDER BY id").fetchall()
                self.assertEqual([row["canonical_url"] for row in urls], ["https://example.com/a"])
                imported = conn.execute(
                    "SELECT urls_read, urls_accepted, urls_rejected, scope_mode, "
                    "scoped_temp_path, rejected_temp_path FROM imports ORDER BY id DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(imported["urls_read"], 2)
                self.assertEqual(imported["urls_accepted"], 1)
                self.assertEqual(imported["urls_rejected"], 1)
                self.assertEqual(imported["scope_mode"], "saved_scope")
                self.assertTrue(Path(imported["scoped_temp_path"]).read_text().strip().endswith("example.com/a"))
                self.assertIn("evil.test", Path(imported["rejected_temp_path"]).read_text())
        finally:
            os.unlink(tf_path)

    def test_ingest_repull_failure_allows_passive_parse_but_labels_import(self):
        class EmptyScope:
            def __init__(self, program: str, strict: bool = True):
                self.program = program
                self.strict = strict

            def is_empty(self):
                return True

            def scope_summary(self):
                return "(no scope loaded)"

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
            tf.write("https://unknown.example/a\n")
            tf.flush()
            tf_path = tf.name
        try:
            with patch.object(M, "ScopeValidator", EmptyScope), patch.object(
                M, "_try_repull_scope", return_value=(False, "not found on public platforms")
            ):
                M.ingest(
                    self.program,
                    source_file=tf_path,
                    run_id="no-scope-run",
                    scope_filter="auto",
                    repull_scope=True,
                )
            with M.get_conn(self.program) as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0], 1)
                imported = conn.execute(
                    "SELECT urls_read, urls_accepted, urls_rejected, scope_mode, scope_note "
                    "FROM imports ORDER BY id DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(imported["urls_read"], 1)
                self.assertEqual(imported["urls_accepted"], 1)
                self.assertEqual(imported["urls_rejected"], 0)
                self.assertEqual(imported["scope_mode"], "no_scope_after_pull")
                self.assertIn("not found", imported["scope_note"])
        finally:
            os.unlink(tf_path)

    def test_repull_keeps_a_scope_saved_with_unparsed_exclusions(self):
        saved = MagicMock(is_empty=lambda: False)
        for code, pulled in ((0, True), (3, True), (1, False)):
            with patch.object(M, "ScopeValidator", return_value=saved), patch.object(
                M.subprocess, "run", return_value=MagicMock(returncode=code, stdout="", stderr="")
            ):
                ok, note = M._try_repull_scope(self.program)
            self.assertEqual(ok, pulled)
            self.assertEqual("no enforceable line" in note, code == 3)

    def test_each_import_keeps_its_own_reject_file(self):
        scope = MagicMock(is_empty=lambda: False, scope_summary=lambda: "saved")
        scope.partition = lambda urls: ([], urls)
        for url in ("https://one.test/", "https://two.test/"):
            source = Path(self.db_path).parent / "reject-source.txt"
            source.write_text(f"{url}\n", encoding="utf-8")
            with patch.object(M, "ScopeValidator", return_value=scope):
                M.ingest(self.program, source_file=str(source))
        with M.get_conn(self.program) as conn:
            paths = [Path(row[0]) for row in conn.execute("SELECT rejected_temp_path FROM imports ORDER BY id")]
            scoped = [Path(row[0]) for row in conn.execute("SELECT scoped_temp_path FROM imports")]
        self.addCleanup(lambda: [path.unlink(missing_ok=True) for path in (*paths, *scoped)])
        self.assertEqual([path.read_text(encoding="utf-8") for path in paths],
                         ["https://one.test/\n", "https://two.test/\n"])

    def test_ingest_scope_filter_auto_repulls_by_default(self):
        class EmptyScope:
            def __init__(self, program: str, strict: bool = True):
                self.program = program
                self.strict = strict

            def is_empty(self):
                return True

            def scope_summary(self):
                return "(no scope loaded)"

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
            tf.write("https://unknown.example/a\n")
            tf.flush()
            tf_path = tf.name
        try:
            with patch.object(M, "ScopeValidator", EmptyScope), patch.object(
                M, "_try_repull_scope", return_value=(False, "not found on public platforms")
            ) as repull:
                M.ingest(
                    self.program,
                    source_file=tf_path,
                    run_id="default-repull-run",
                    scope_filter="auto",
                )
            repull.assert_called_once_with(self.program)
            with M.get_conn(self.program) as conn:
                imported = conn.execute(
                    "SELECT scope_mode, scope_source, scope_note "
                    "FROM imports ORDER BY id DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(imported["scope_mode"], "no_scope_after_pull")
                self.assertEqual(imported["scope_source"], "no_scope_after_pull")
                self.assertIn("not found", imported["scope_note"])
        finally:
            os.unlink(tf_path)

    def test_ingest_scope_filter_can_disable_repull(self):
        class EmptyScope:
            def __init__(self, program: str, strict: bool = True):
                self.program = program
                self.strict = strict

            def is_empty(self):
                return True

            def scope_summary(self):
                return "(no scope loaded)"

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
            tf.write("https://unknown.example/a\n")
            tf.flush()
            tf_path = tf.name
        try:
            with patch.object(M, "ScopeValidator", EmptyScope), patch.object(
                M, "_try_repull_scope", return_value=(False, "should not be called")
            ) as repull:
                M.ingest(
                    self.program,
                    source_file=tf_path,
                    run_id="no-repull-run",
                    scope_filter="auto",
                    repull_scope=False,
                )
            repull.assert_not_called()
            with M.get_conn(self.program) as conn:
                imported = conn.execute(
                    "SELECT scope_mode, scope_source FROM imports ORDER BY id DESC LIMIT 1"
                ).fetchone()
                self.assertEqual(imported["scope_mode"], "no_saved_scope")
                self.assertEqual(imported["scope_source"], "saved_scope")
        finally:
            os.unlink(tf_path)

    def test_ingest_tracks_first_and_last_seen(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tf:
            tf.write("https://unique.example.com/path\n")
            tf.flush()
            tf_path = tf.name
        try:
            M.ingest(self.program, source_file=tf_path, run_id="test-run")
            with M.get_conn(self.program) as conn:
                row = conn.execute("SELECT first_seen, last_seen FROM urls").fetchone()
                self.assertIsNotNone(row["first_seen"])
                self.assertEqual(row["first_seen"], row["last_seen"])
        finally:
            os.unlink(tf_path)


class TestLegacySchemaMigration(unittest.TestCase):
    def test_init_repairs_legacy_indexes_before_mapstore_sync(self):
        program = "legacy-mapstore"
        M.SHARED_BASE = TEMP_SHARED
        db_path = M.get_db_path(program)
        with sqlite3.connect(db_path) as conn:
            conn.executescript(
                """
                CREATE TABLE urls (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, canonical_url TEXT NOT NULL,
                    url_hash TEXT NOT NULL UNIQUE, route_hash TEXT NOT NULL,
                    param_hash TEXT NOT NULL, host TEXT, path TEXT, param_keys TEXT,
                    source TEXT, first_seen TIMESTAMP NOT NULL, last_seen TIMESTAMP NOT NULL
                );
                CREATE TABLE observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, url_id INTEGER NOT NULL,
                    lane TEXT NOT NULL, status TEXT NOT NULL, agent_id TEXT, run_id TEXT,
                    evidence_path TEXT, notes TEXT, created_at TIMESTAMP NOT NULL
                );
                CREATE TABLE test_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, url_id INTEGER NOT NULL,
                    lane TEXT NOT NULL, skill TEXT NOT NULL, test_family TEXT NOT NULL,
                    technique TEXT, status TEXT NOT NULL, depth TEXT, agent_id TEXT,
                    run_id TEXT, evidence_path TEXT, request_variant TEXT,
                    response_summary TEXT, notes TEXT, started_at TIMESTAMP NOT NULL,
                    completed_at TIMESTAMP NOT NULL
                );
                CREATE TABLE imports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, source_file TEXT NOT NULL,
                    program TEXT, run_id TEXT, urls_imported INTEGER, imported_at TIMESTAMP NOT NULL
                );
                """
            )
        M.init_db(program)
        with sqlite3.connect(db_path) as conn:
            test_columns = {row[1] for row in conn.execute("PRAGMA table_info(test_runs)")}
            observation_columns = {row[1] for row in conn.execute("PRAGMA table_info(observations)")}
            parameter_table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='parameter_observations'"
            ).fetchone()
        self.assertIn("param_key", test_columns)
        self.assertIn("param_key", observation_columns)
        self.assertIsNotNone(parameter_table)


class TestMark(unittest.TestCase):
    def setUp(self):
        self.program = "testprog2"
        self.db_path = TEMP_SHARED / self.program / "web" / "recon" / "url_index" / "url_index.sqlite"
        M.SHARED_BASE = TEMP_SHARED
        M.init_db(self.program)
        # Insert a URL directly so we can mark it
        with M.get_conn(self.program) as conn:
            now = "2026-06-02T00:00:00"
            conn.execute(
                "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, "
                "host, path, param_keys, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("https://example.com/page", "a" * 64, "b" * 64, "c" * 64,
                 "example.com", "/page", "[]", "test", now, now)
            )

    def tearDown(self):
        if self.db_path.exists():
            self.db_path.unlink()

    def test_mark_inserts_observation(self):
        M.mark(self.program, "https://example.com/page",
               lane="xss", status="surface_reviewed", notes="quick scan", run_id="r1")
        with M.get_conn(self.program) as conn:
            row = conn.execute(
                "SELECT * FROM observations WHERE url_id=1 AND lane='xss'"
            ).fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["status"], "surface_reviewed")
            test = conn.execute(
                "SELECT * FROM test_runs WHERE url_id=1 AND lane='xss'"
            ).fetchone()
            self.assertIsNotNone(test)
            self.assertEqual(test["skill"], M.DEFAULT_TEST_SKILL)
            self.assertEqual(test["test_family"], M.DEFAULT_TEST_FAMILY)

    def test_mark_updates_existing_observation(self):
        M.mark(self.program, "https://example.com/page",
               lane="xss", status="surface_reviewed", run_id="r1",
               skill="user-agent-fuzz", test_family="header-behavior")
        M.mark(self.program, "https://example.com/page",
               lane="xss", status="deep_reviewed", run_id="r2",
               skill="param-fuzz", test_family="parameter-mining")
        with M.get_conn(self.program) as conn:
            count = conn.execute("SELECT COUNT(*) FROM observations WHERE url_id=1 AND lane='xss'"
                                 ).fetchone()[0]
            self.assertEqual(count, 1)
            status = conn.execute(
                "SELECT status FROM observations WHERE url_id=1 AND lane='xss'"
            ).fetchone()["status"]
            self.assertEqual(status, "deep_reviewed")
            test_count = conn.execute(
                "SELECT COUNT(*) FROM test_runs WHERE url_id=1 AND lane='xss'"
            ).fetchone()[0]
            self.assertEqual(test_count, 2)

    def test_mark_records_specific_test_metadata_append_only(self):
        M.mark(
            self.program,
            "https://example.com/page",
            lane="recon",
            status="surface_reviewed",
            skill="user-agent-fuzz",
            test_family="header-behavior",
            technique="desktop-vs-mobile-agent",
            request_variant="changed User-Agent only",
            response_summary="status and length unchanged",
            notes="No behavior delta.",
            run_id="r-ua",
            agent_id="agent-1",
        )
        M.mark(
            self.program,
            "https://example.com/page",
            lane="recon",
            status="deep_reviewed",
            skill="param-fuzz",
            test_family="parameter-mining",
            technique="known-param-wordlist",
            response_summary="extra debug parameter rejected",
            run_id="r-param",
            agent_id="agent-2",
        )

        with M.get_conn(self.program) as conn:
            rows = conn.execute(
                "SELECT skill, test_family, technique, request_variant, response_summary "
                "FROM test_runs WHERE url_id=1 ORDER BY id"
            ).fetchall()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["skill"], "user-agent-fuzz")
            self.assertEqual(rows[0]["test_family"], "header-behavior")
            self.assertEqual(rows[0]["request_variant"], "changed User-Agent only")
            self.assertEqual(rows[1]["skill"], "param-fuzz")
            self.assertEqual(rows[1]["test_family"], "parameter-mining")

    def test_mark_can_track_two_params_for_same_url_and_lane(self):
        url = "https://example.com/page?q=test&redirect=https://example.net/"
        M.mark(
            self.program,
            url,
            lane="xss",
            status="surface_reviewed",
            skill="gf",
            test_family="dynamic-filter",
            param_key="q",
            run_id="r-q",
        )
        M.mark(
            self.program,
            url,
            lane="xss",
            status="dismissed",
            skill="gf",
            test_family="dynamic-filter",
            param_key="redirect",
            run_id="r-redirect",
        )

        with M.get_conn(self.program) as conn:
            observations = conn.execute(
                "SELECT lane, param_key, status FROM observations "
                "WHERE lane='xss' ORDER BY param_key"
            ).fetchall()
            tests = conn.execute(
                "SELECT param_key, skill, test_family FROM test_runs "
                "WHERE lane='xss' ORDER BY param_key"
            ).fetchall()
        self.assertEqual(
            [(row["param_key"], row["status"]) for row in observations],
            [("q", "surface_reviewed"), ("redirect", "dismissed")],
        )
        self.assertEqual([row["param_key"] for row in tests], ["q", "redirect"])
        self.assertTrue(all(row["skill"] == "gf" for row in tests))

    def test_query_next_exact_param_ignores_other_params_tested_on_same_url(self):
        url = "https://example.com/page?q=test&redirect=https://example.net/"
        M.mark(
            self.program,
            url,
            lane="xss",
            status="surface_reviewed",
            skill="gf",
            test_family="dynamic-filter",
            param_key="q",
            run_id="r-q",
        )

        import io, sys

        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        M.query_next(
            self.program,
            lane="xss",
            skill="gf",
            test_family="dynamic-filter",
            param_key="redirect",
            limit=10,
        )
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertIn("redirect=", output)

    def _next(self, **filters):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            M.query_next(self.program, lane="xss", **{"limit": 10, **filters})
        return out.getvalue(), err.getvalue()

    def test_query_next_keeps_other_params_and_families_after_a_final_mark(self):
        url = "https://example.com/page?q=test&redirect=https://example.net/"
        M.mark(self.program, url, lane="xss", status="dismissed", skill="gf", test_family="dyn", param_key="q")
        M.mark(self.program, url, lane="xss", status="deep_reviewed", skill="xss", test_family="reflected")
        for filters in ({"param_key": "redirect"}, {"skill": "dom-xss", "test_family": "dom"}, {"test_family": "dom"}):
            self.assertIn("redirect=", self._next(**filters)[0], filters)
        for filters in ({}, {"param_key": "q"}, {"skill": "xss", "test_family": "reflected"}):
            self.assertNotIn("redirect=", self._next(**filters)[0], filters)

    def test_query_next_leaves_out_a_url_dismissed_as_a_whole(self):
        M.mark(self.program, "https://example.com/logout?x=1", lane="xss", status="dismissed")
        self.assertNotIn("logout", self._next(skill="dom-xss", test_family="dom")[0])

    def test_query_next_says_how_many_it_left_out(self):
        for number in range(5):
            M.mark(self.program, f"https://example.com/p{number}?a=1", lane="recon", status="discovered")
        out, err = self._next(limit=2, has_query=True)
        self.assertEqual(len(out.splitlines()), 2)
        self.assertIn("showing 2 of 5 candidate URLs", err)
        self.assertEqual(self._next(limit=5, has_query=True)[1], "")

    def test_query_next_has_query_counts_an_empty_value(self):
        M.mark(self.program, "https://example.com/search?q=", lane="recon", status="discovered")
        with M.get_conn(self.program) as conn:
            self.assertEqual(
                conn.execute("SELECT param_keys FROM urls WHERE path = '/search'").fetchone()[0], '["q"]')
            conn.execute("UPDATE urls SET param_keys = '[]' WHERE path = '/search'")  # as older rows have it
            conn.commit()
        self.assertIn("/search?q=", self._next(has_query=True)[0])

    def test_mark_invalid_status_rejected(self):
        # Should not raise, just prints error and returns
        self.assertIs(M.mark(self.program, "https://example.com/page",
                             lane="xss", status="invalid_status"), False)

    def test_cli_exits_non_zero_when_nothing_was_stored(self):
        for argv in (
            ["mark", self.program, "--url", "https://example.com/page", "--lane", "xss", "--status", "tested"],
            ["ingest", self.program, "--source", "/nonexistent/urls.txt", "--scope-filter", "off"],
        ):
            with patch.object(sys, "argv", ["url_ingest.py", *argv]), self.assertRaises(SystemExit) as raised:
                M.main()
            self.assertEqual(raised.exception.code, 1)

    def test_mark_new_url_auto_ingests(self):
        M.mark(self.program, "https://new.example.com/path",
               lane="ssrf", status="discovered", run_id="r1")
        with M.get_conn(self.program) as conn:
            row = conn.execute("SELECT * FROM urls WHERE host LIKE '%new.example.com%'"
                               ).fetchone()
            self.assertIsNotNone(row)


class TestStats(unittest.TestCase):
    def setUp(self):
        self.program = "testprog3"
        self.db_path = TEMP_SHARED / self.program / "web" / "recon" / "url_index" / "url_index.sqlite"
        M.SHARED_BASE = TEMP_SHARED
        M.init_db(self.program)
        with M.get_conn(self.program) as conn:
            now = "2026-06-02T00:00:00"
            conn.execute(
                "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, "
                "host, path, param_keys, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("https://x.com/a", "a" * 64, "b" * 64, "c" * 64, "x.com", "/a", "[]", "test", now, now)
            )
            conn.execute(
                "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, "
                "host, path, param_keys, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("https://x.com/b", "d" * 64, "e" * 64, "f" * 64, "x.com", "/b", "[]", "test", now, now)
            )
            conn.execute(
                "INSERT INTO observations (url_id, lane, status, created_at) VALUES (1, 'xss', 'deep_reviewed', ?)",
                (now,)
            )
            conn.execute(
                "INSERT INTO test_runs (url_id, lane, skill, test_family, status, started_at, completed_at) "
                "VALUES (1, 'xss', 'xss', 'reflected-probe', 'deep_reviewed', ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO imports (source_file, program, urls_imported, imported_at) "
                "VALUES (?, ?, ?, ?)", ("alive.txt", self.program, 2, now)
            )
            conn.commit()

    def tearDown(self):
        if self.db_path.exists():
            self.db_path.unlink()

    def test_stats_shows_total_urls(self):
        import io, sys
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        M.stats(self.program)
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertIn("Total URLs: 2", output)
        self.assertIn("xss:reflected-probe", output)

    def test_brief_shows_compact_summary(self):
        import io, sys

        M.mark(
            self.program,
            "https://x.com/search?q=test",
            lane="recon",
            status="surface_reviewed",
            skill="recon",
            test_family="brief-smoke",
        )
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        M.brief(self.program, limit=10)
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertIn("URL Index Brief", output)
        self.assertIn("x.com", output)
        self.assertIn("q:", output)


class TestAggregateRecon(unittest.TestCase):
    def setUp(self):
        self.program = "aggprog"
        M.SHARED_BASE = TEMP_SHARED
        self.program_root = TEMP_SHARED / self.program / "web" / "recon"
        self.source_root = self.program_root / "recon-ry" / "www.example.com" / "runs" / "2026-06-11" / "run1"
        self.source_root.mkdir(parents=True, exist_ok=True)
        (self.source_root / "urls.txt").write_text(
            "https://www.example.com/a\n"
            "https://www.example.com/assets/app.js\n",
            encoding="utf-8",
        )
        (self.source_root / "params_raw.txt").write_text(
            "https://www.example.com/search?q=test\n"
            "https://www.example.com/search?q=test\n",
            encoding="utf-8",
        )
        (self.source_root / "js_files.txt").write_text(
            "https://www.example.com/assets/app.js\n",
            encoding="utf-8",
        )
        (self.source_root / "live.txt").write_text(
            "https://live.example.com/\n",
            encoding="utf-8",
        )
        (self.source_root / "live-hosts.txt").write_text(
            "https://docs.example.com\n",
            encoding="utf-8",
        )
        (self.source_root / "url_seed.txt").write_text(
            "https://seed.example.com\n",
            encoding="utf-8",
        )
        (self.source_root / "baseline-wild.txt").write_text(
            "seed.example.com\n",
            encoding="utf-8",
        )
        (self.source_root / "subdomains.txt").write_text(
            "api.example.com\n",
            encoding="utf-8",
        )
        (self.source_root / "ffuf-results.tsv").write_text(
            "docs.example.com\tadmin\t200\t12\t2\t1\thttps://docs.example.com/admin\n",
            encoding="utf-8",
        )
        (self.source_root / "selected-2000.jsonl").write_text(
            '{"url":"https://www.example.com/apps/search?q=logo","source":"url-map"}\n'
            '{"url":"https://www.example.com/static/runtime.js","source":"url-map"}\n',
            encoding="utf-8",
        )

    def tearDown(self):
        import shutil

        shutil.rmtree(TEMP_SHARED / self.program, ignore_errors=True)

    def test_aggregate_writes_central_files_deltas_and_imports(self):
        from unittest.mock import Mock

        with patch.object(M.subprocess, "run", return_value=Mock(returncode=1)):
            manifest = M.aggregate_recon(
                self.program,
                source_roots=[str(self.source_root)],
                run_id="agg-run",
                ingest_outputs=True,
                scope_filter="off",
            )

        aggregate_dir = self.program_root / "aggregated"
        self.assertEqual(Path(manifest["aggregate_dir"]), aggregate_dir)
        self.assertTrue((aggregate_dir / "urls.txt").exists())
        self.assertTrue((aggregate_dir / "alive.txt").exists())
        self.assertTrue((aggregate_dir / "params_raw.txt").exists())
        self.assertTrue((aggregate_dir / "params.txt").exists())
        self.assertTrue((aggregate_dir / "jsfiles.txt").exists())
        self.assertTrue((aggregate_dir / "runs" / "agg-run" / "delta" / "urls.txt").exists())
        self.assertIn(
            "https://www.example.com/search?q=test",
            (aggregate_dir / "params.txt").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "https://live.example.com/",
            (aggregate_dir / "alive.txt").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "https://docs.example.com",
            (aggregate_dir / "alive.txt").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "https://seed.example.com",
            (aggregate_dir / "urls.txt").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "api.example.com",
            (aggregate_dir / "wild.txt").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "https://docs.example.com/admin",
            (aggregate_dir / "dirs.txt").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "https://www.example.com/apps/search?q=logo",
            (aggregate_dir / "params_raw.txt").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "https://www.example.com/assets/app.js",
            (aggregate_dir / "jsfiles.txt").read_text(encoding="utf-8"),
        )
        self.assertIn(
            "https://www.example.com/static/runtime.js",
            (aggregate_dir / "jsfiles.txt").read_text(encoding="utf-8"),
        )

        with M.get_conn(self.program) as conn:
            total = conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0]
            imports = conn.execute("SELECT COUNT(*) FROM imports").fetchone()[0]
        self.assertGreaterEqual(total, 3)
        self.assertGreaterEqual(imports, 1)

    def test_aggregate_cli_prefers_input_and_keeps_source_root_alias(self):
        for flag in ("--input", "--source-root"):
            with self.subTest(flag=flag):
                with patch.object(M, "aggregate_recon") as aggregate:
                    with patch.object(
                        sys,
                        "argv",
                        [
                            "url_ingest.py",
                            "aggregate",
                            self.program,
                            flag,
                            str(self.source_root),
                            "--run-id",
                            f"cli-{flag.lstrip('-')}",
                            "--no-ingest",
                        ],
                    ):
                        M.main()

                    aggregate.assert_called_once()
                    kwargs = aggregate.call_args.kwargs
                    self.assertEqual(kwargs["source_roots"], [str(self.source_root)])
                    self.assertFalse(kwargs["ingest_outputs"])

    def test_aggregate_cli_defaults_to_auto_filter_with_repull(self):
        cases = [([], "auto", True), (["--scope-filter", "off"], "off", False),
                 (["--no-repull-scope"], "auto", False),
                 (["--scope-filter", "off", "--repull-scope"], "off", True)]
        for flags, mode, repull in cases:
            with self.subTest(flags=flags), patch.object(M, "aggregate_recon") as aggregate, patch.object(
                sys, "argv", ["url_ingest.py", "aggregate", self.program, "--no-ingest", *flags]
            ):
                M.main()
                self.assertEqual(aggregate.call_args.kwargs["scope_filter"], mode)
                self.assertIs(aggregate.call_args.kwargs["repull_scope"], repull)

    def test_aggregate_default_filters_imports_and_pulls_once_for_open_scope(self):
        from unittest.mock import Mock

        with patch.object(M.ScopeValidator, "SCOPES_BASE", TEMP_SHARED / "agg-empty-scopes"), patch.object(
            M.ScopeValidator, "LEGACY_RECON_BASE", TEMP_SHARED / "agg-empty-legacy"
        ), patch.object(M.subprocess, "run", return_value=Mock(returncode=1)), patch.object(
            M, "_try_repull_scope", return_value=(False, "mock: no scope")
        ) as pull:
            manifest = M.aggregate_recon(self.program, source_roots=[str(self.source_root)], run_id="agg-default")
        self.assertEqual(pull.call_count, 1)
        modes = [row["scope_mode"] for row in manifest["imports"]]
        self.assertGreater(len(modes), 1)
        # Imports run in order: the first pulls and fails, the rest skip.
        self.assertEqual(sorted(set(modes)), ["no_scope_after_pull", "no_scope_pull_skipped"])
        self.assertEqual(modes.count("no_scope_after_pull"), 1)


class TestQueryStatus(unittest.TestCase):
    def setUp(self):
        self.program = "testprog4"
        self.db_path = TEMP_SHARED / self.program / "web" / "recon" / "url_index" / "url_index.sqlite"
        M.SHARED_BASE = TEMP_SHARED
        M.init_db(self.program)
        with M.get_conn(self.program) as conn:
            now = "2026-06-02T00:00:00"
            conn.execute(
                "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, "
                "host, path, param_keys, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("https://target.com/api/v2/users?id=1", "aaa", "bbb", "ccc",
                 "target.com", "/api/v2/users", '["id"]', "alive.txt", now, now)
            )
            conn.execute(
                "INSERT INTO observations (url_id, lane, status, created_at) "
                "VALUES (1, 'idor', 'deep_reviewed', ?)", (now,)
            )
            conn.commit()

    def tearDown(self):
        if self.db_path.exists():
            self.db_path.unlink()

    def test_status_returns_all_lanes(self):
        import io, sys
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        M.query_status(self.program, limit=10)
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertIn("target.com", output)
        self.assertIn("[idor]", output)

    def test_status_by_lane(self):
        import io, sys
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        M.query_status(self.program, lane="idor", limit=10)
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertIn("deep_reviewed", output)

    def test_status_shows_a_url_reviewed_only_in_another_lane(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            M.query_status(self.program, lane="ssrf", limit=10)
        self.assertIn("https://target.com/api/v2/users?id=1", out.getvalue())
        self.assertIn("discovered (no ssrf observations yet)", out.getvalue())
        self.assertNotIn("[idor]", out.getvalue())

    def test_next_excludes_matching_test_family_only(self):
        with M.get_conn(self.program) as conn:
            now = "2026-06-02T00:00:00"
            conn.execute(
                "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, "
                "host, path, param_keys, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("https://target.com/api/v2/search?q=1", "ddd", "eee", "fff",
                 "target.com", "/api/v2/search", '["q"]', "alive.txt", now, now)
            )
            conn.execute(
                "INSERT INTO test_runs (url_id, lane, skill, test_family, status, started_at, completed_at) "
                "VALUES (1, 'recon', 'user-agent-fuzz', 'header-behavior', 'surface_reviewed', ?, ?)",
                (now, now),
            )
            conn.commit()

        import io, sys
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        M.query_next(
            self.program,
            lane="recon",
            skill="param-fuzz",
            test_family="parameter-mining",
            limit=10,
        )
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertIn("api/v2/users", output)
        self.assertIn("api/v2/search", output)

        sys.stdout = io.StringIO()
        M.query_next(
            self.program,
            lane="recon",
            skill="user-agent-fuzz",
            test_family="header-behavior",
            limit=10,
        )
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertNotIn("api/v2/users", output)
        self.assertIn("api/v2/search", output)

    def test_next_param_preset_filters_by_parameter_keys(self):
        with M.get_conn(self.program) as conn:
            now = "2026-06-02T00:00:00"
            conn.execute(
                "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, "
                "host, path, param_keys, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("https://target.com/search?q=test", "111", "222", "333",
                 "target.com", "/search", '["q"]', "alive.txt", now, now)
            )
            conn.execute(
                "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, "
                "host, path, param_keys, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("https://target.com/oembed?url=https://target.com/x", "444", "555", "666",
                 "target.com", "/oembed", '["url"]', "alive.txt", now, now)
            )
            conn.execute(
                "INSERT INTO urls (canonical_url, url_hash, route_hash, param_hash, "
                "host, path, param_keys, source, first_seen, last_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("https://target.com/plain", "777", "888", "999",
                 "target.com", "/plain", "[]", "alive.txt", now, now)
            )
            conn.commit()

        import io, sys
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()
        M.query_next(
            self.program,
            lane="xss",
            skill="xss",
            test_family="reflected-probe",
            param_preset="xss",
            limit=10,
        )
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertIn("/search?q=test", output)
        self.assertNotIn("/oembed", output)
        self.assertNotIn("/plain", output)

        sys.stdout = io.StringIO()
        M.query_next(
            self.program,
            lane="ssrf",
            skill="ssrf",
            test_family="url-fetcher-probe",
            param_preset="ssrf",
            limit=10,
        )
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        self.assertIn("/oembed?url=", output)
        self.assertNotIn("/search?q=test", output)
        self.assertNotIn("/plain", output)


if __name__ == "__main__":
    unittest.main(verbosity=2)
