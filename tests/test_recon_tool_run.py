#!/usr/bin/env python3
"""Tests for agents.recon.tool_run."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agents.recon.tool_run as M


class ReconToolRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.shared_base = Path(self.tmp.name) / "Shared" / "web_bounty"
        scope = self.shared_base.parent / "scopes" / "flourish" / "in-scope.txt"
        scope.parent.mkdir(parents=True, exist_ok=True)
        scope.write_text("example.com\n*.example.com\n", encoding="utf-8")

    def test_infers_tool_and_captures_stdout_stderr(self):
        result = self.invoke(
            [
                "flourish",
                "--shared-base",
                str(self.shared_base),
                "--run-id",
                "stdout-run",
                "--no-promote",
                "--",
                sys.executable,
                "-c",
                "import sys; print('hello'); print('warn', file=sys.stderr)",
            ]
        )

        self.assertEqual(result, 0)
        run_dir = self.run_dir("flourish", Path(sys.executable).name, "stdout-run")
        self.assertEqual((run_dir / "stdout.txt").read_text(encoding="utf-8"), "hello\n")
        self.assertEqual((run_dir / "stderr.txt").read_text(encoding="utf-8"), "warn\n")
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["tool"], Path(sys.executable).name)
        self.assertEqual(manifest["status"], "ok")
        self.assertEqual(manifest["promotion"]["status"], "disabled")

    def test_explicit_tool_override_and_command_generated_file(self):
        result = self.invoke(
            [
                "flourish",
                "--shared-base",
                str(self.shared_base),
                "--tool",
                "custom-tool",
                "--run-id",
                "file-run",
                "--no-promote",
                "--",
                sys.executable,
                "-c",
                "from pathlib import Path; Path('out.txt').write_text('owned file\\n')",
            ]
        )

        self.assertEqual(result, 0)
        run_dir = self.run_dir("flourish", "custom-tool", "file-run")
        self.assertEqual((run_dir / "out.txt").read_text(encoding="utf-8"), "owned file\n")
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertIn("out.txt", manifest["generated_files"])

    def test_failed_command_still_writes_manifest_and_outputs(self):
        result = self.invoke(
            [
                "flourish",
                "--shared-base",
                str(self.shared_base),
                "--tool",
                "failing",
                "--run-id",
                "fail-run",
                "--no-promote",
                "--",
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('bad\\n'); raise SystemExit(7)",
            ]
        )

        self.assertEqual(result, 7)
        run_dir = self.run_dir("flourish", "failing", "fail-run")
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["status"], "failed")
        self.assertEqual(manifest["exit_code"], 7)
        self.assertEqual((run_dir / "stderr.txt").read_text(encoding="utf-8"), "bad\n")

    def test_promotes_generated_normalized_outputs_by_default(self):
        result = self.invoke(
            [
                "flourish",
                "--shared-base",
                str(self.shared_base),
                "--tool",
                "producer",
                "--run-id",
                "promote-run",
                "--no-index",
                "--no-probe",
                "--",
                sys.executable,
                "-c",
                (
                    "from pathlib import Path; "
                    "Path('normalized').mkdir(); "
                    "Path('normalized/urls.txt').write_text('https://example.com/from-tool\\n')"
                ),
            ]
        )

        self.assertEqual(result, 0)
        run_dir = self.run_dir("flourish", "producer", "promote-run")
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["promotion"]["status"], "ok")
        self.assertEqual(manifest["promotion"]["mode"], "in-process")
        self.assertIs(manifest["promoted"], True)
        self.assertIn("url", manifest["promoted_counts"])
        self.assertTrue(manifest["promoted_paths_touched"])
        self.assertEqual(
            (
                self.shared_base
                / "flourish"
                / "web"
                / "recon"
                / "aggregated"
                / "urls.txt"
            ).read_text(encoding="utf-8").splitlines(),
            ["https://example.com/from-tool"],
        )

    def test_help_does_not_require_command_separator(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            with self.assertRaises(SystemExit) as raised:
                M.main(["--help"])

        self.assertEqual(raised.exception.code, 0)
        self.assertIn("Run a recon tool", stdout.getvalue())

    def run_py(self, tool: str, run_id: str, code: str, *extra: str) -> tuple[int, dict, str]:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code_rc = self.invoke(
                ["flourish", "--shared-base", str(self.shared_base), "--tool", tool,
                 "--run-id", run_id, "--no-promote", *extra, "--", sys.executable, "-c", code]
            )
        run_dir = self.run_dir("flourish", tool, run_id)
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        return code_rc, manifest, stderr.getvalue()

    def test_exit_zero_with_no_rows_is_flagged_suspect_empty(self):
        rc, manifest, err = self.run_py("httpx", "empty-run", "import sys; sys.stderr.write('banner\\n')")
        self.assertEqual(rc, 0)
        self.assertEqual(manifest["output_check"]["verdict"], "suspect-empty")
        self.assertIn("known-live control", manifest["output_check"]["reason"])
        self.assertIn("suspect-empty", err)

    def test_empty_ffuf_results_json_is_suspect_empty(self):
        code = "from pathlib import Path; Path('out.json').write_text('{\"results\": [], \"config\": {}}')"
        rc, manifest, _ = self.run_py("ffuf", "ffuf-empty", code)
        self.assertEqual(rc, 0)
        self.assertEqual(manifest["output_check"]["verdict"], "suspect-empty")

    def test_rows_are_not_flagged(self):
        rc, manifest, err = self.run_py("subfinder", "rows", "print('a.example.com')")
        self.assertEqual(rc, 0)
        self.assertEqual(manifest["output_check"], {"verdict": "has-output"})
        self.assertNotIn("suspect-empty", err)

    def test_first_output_watchdog_stops_silent_run(self):
        self.patch_watchdog_timing()
        code = "import sys, time; sys.stderr.write('banner only\\n'); sys.stderr.flush(); time.sleep(60)"
        rc, manifest, err = self.run_py("httpx", "hang", code, "--first-output-timeout", "0.5")
        self.assertEqual(rc, M.STALLED_EXIT_CODE)
        self.assertEqual(manifest["status"], "stalled-no-output")
        self.assertTrue(manifest["watchdog"]["stopped"])
        self.assertLess(manifest["duration_seconds"], 20)
        self.assertNotIn("output_check", manifest)
        self.assertIn("stalled", err)

    def test_first_output_watchdog_lets_productive_run_finish(self):
        self.patch_watchdog_timing()
        code = "import time; print('row', flush=True); time.sleep(1.0); print('row2')"
        rc, manifest, _ = self.run_py("httpx", "productive", code, "--first-output-timeout", "0.5")
        self.assertEqual(rc, 0)
        self.assertEqual(manifest["status"], "ok")
        self.assertNotIn("watchdog", manifest)
        run_dir = self.run_dir("flourish", "httpx", "productive")
        self.assertEqual((run_dir / "stdout.txt").read_text(encoding="utf-8"), "row\nrow2\n")

    def test_lock_refuses_while_another_run_holds_it(self):
        lock = M.RunLock(self.shared_base, "flourish", "app.example.com").acquire(wait=False)
        self.addCleanup(lock.release)
        lock.record_holder(tool="httpx", run_dir="/synthetic/run")
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = self.invoke(
                ["flourish", "--shared-base", str(self.shared_base), "--tool", "ffuf", "--run-id", "blocked",
                 "--no-promote", "--lock", "app.example.com", "--", sys.executable, "-c", "print('x')"]
            )
        self.assertEqual(rc, M.LOCK_BUSY_EXIT_CODE)
        self.assertIn("/synthetic/run", stderr.getvalue())
        self.assertFalse((self.shared_base / "flourish" / "web" / "recon" / "tools" / "ffuf").exists())

    def test_lock_is_recorded_and_released(self):
        rc, manifest, _ = self.run_py("httpx", "locked", "print('row')", "--lock", "app.example.com")
        self.assertEqual(rc, 0)
        lock_path = self.shared_base / "flourish" / "web" / "recon" / "tools" / ".locks" / "app.example.com.lock"
        self.assertEqual(manifest["lock"]["path"], str(lock_path))
        self.assertIn("locked", lock_path.read_text(encoding="utf-8"))
        # Released on exit: the next run takes it without waiting.
        M.RunLock(self.shared_base, "flourish", "app.example.com").acquire(wait=False).release()

    def patch_watchdog_timing(self):
        for name, value in (("WATCHDOG_POLL_SECONDS", 0.05), ("WATCHDOG_KILL_GRACE_SECONDS", 1.0)):
            original = getattr(M, name)
            setattr(M, name, value)
            self.addCleanup(setattr, M, name, original)

    def invoke(self, argv: list[str]) -> int:
        with contextlib.redirect_stdout(io.StringIO()):
            return M.main(argv)

    def run_dir(self, program: str, tool: str, run_id: str) -> Path:
        root = self.shared_base / program / "web" / "recon" / "tools" / tool / "runs"
        matches = list(root.glob(f"*/{run_id}"))
        self.assertEqual(len(matches), 1)
        return matches[0]


if __name__ == "__main__":
    unittest.main()
