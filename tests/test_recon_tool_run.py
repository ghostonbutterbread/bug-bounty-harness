#!/usr/bin/env python3
"""Tests for agents.recon.tool_run."""

from __future__ import annotations

import contextlib
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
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

    def test_a_refused_promotion_is_recorded_and_keeps_the_tool_exit_code(self):
        write = "from pathlib import Path; Path('hosts.txt').write_text('app.example.com\\n')"
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = self.invoke(["noscope", "--shared-base", str(self.shared_base), "--run-id", "r1", "--no-index",
                                  "--tool", "producer", "--", sys.executable, "-c", write])
        self.assertEqual(result, 0)
        manifest = json.loads((self.run_dir("noscope", "producer", "r1") / "manifest.json").read_text(encoding="utf-8"))
        self.assertIs(manifest["promoted"], False)
        self.assertEqual(manifest["promotion"]["status"], "failed")
        self.assertIn("no in-scope entries", manifest["promotion"]["error"])
        self.assertIn("NOT promoted: no in-scope entries", stderr.getvalue())

    def test_stdout_only_run_is_not_called_promoted(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = self.invoke(["flourish", "--shared-base", str(self.shared_base), "--run-id", "so", "--tool", "gau",
                                  "--", sys.executable, "-c", "print('https://app.example.com/a?x=1')"])
        self.assertEqual(result, 0)
        run_dir = self.run_dir("flourish", "gau", "so")
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        self.assertIs(manifest["promoted"], False)
        self.assertNotIn("promoted_at", manifest)
        self.assertIn(f"append flourish --kind <kind> --input {run_dir / 'stdout.txt'}", stderr.getvalue())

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
        # The holder record is cleared on release, so no stale holder is reported.
        self.assertEqual(lock_path.read_text(encoding="utf-8"), "")
        # Released on exit: the next run takes it without waiting.
        M.RunLock(self.shared_base, "flourish", "app.example.com").acquire(wait=False).release()

    def spawn_tool_run(self, run_id: str, pid_file: Path, *extra: str, wrapper: bool = False):
        child = (
            "import os, sys, time; from pathlib import Path; "
            "Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(120)"
        )
        scanner = [sys.executable, "-c", child, str(pid_file)]
        if wrapper:
            # sh stays the direct child (the trailing `; true` stops it exec-ing),
            # so the scanner is a grandchild of tool-run.
            scanner = ["sh", "-c", '"$0" "$@"; true', *scanner]
        proc = subprocess.Popen(
            [sys.executable, str(PROJECT_ROOT / "scripts" / "tool_run.py"), "flourish",
             "--shared-base", str(self.shared_base), "--tool", "scanner", "--run-id", run_id,
             "--no-promote", *extra, "--", *scanner],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            # A suite started with `&` inherits an ignored SIGINT, and so would tool-run.
            preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL),
        )
        self.addCleanup(lambda: proc.poll() is None and proc.kill())
        deadline = time.monotonic() + 30
        while not (pid_file.exists() and pid_file.read_text()):
            self.assertIsNone(proc.poll(), "tool-run exited before starting the child")
            self.assertLess(time.monotonic(), deadline, "child never started")
            time.sleep(0.05)
        child_pid = int(pid_file.read_text())
        self.addCleanup(self.kill_quietly, child_pid)
        return proc, child_pid

    @staticmethod
    def kill_quietly(pid: int) -> None:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    @staticmethod
    def alive(pid: int) -> bool:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().split(")", 1)[1].split()[0]
        except (OSError, IndexError):
            return False
        return state != "Z"

    def assert_gone(self, pid: int) -> None:
        deadline = time.monotonic() + 10
        while self.alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertFalse(self.alive(pid), f"scanner child {pid} outlived tool-run")

    def test_interrupting_tool_run_leaves_no_scanner_running(self):
        lock = ["--lock", "api.example.com"]
        cases = [
            ("group-term", signal.SIGTERM, True, ["--first-output-timeout", "60"], False),
            ("group-int", signal.SIGINT, True, ["--first-output-timeout", "60"], False),
            ("group-hup", signal.SIGHUP, True, ["--first-output-timeout", "60"], False),
            ("pid-term-no-watchdog", signal.SIGTERM, False, [], False),
            ("pid-term-watchdog-lock", signal.SIGTERM, False, ["--first-output-timeout", "60", *lock], False),
            # A wrapper makes the scanner a grandchild; it must die too.
            ("pid-term-no-watchdog-wrapper-lock", signal.SIGTERM, False, lock, True),
            ("pid-hup-no-watchdog-wrapper", signal.SIGHUP, False, [], True),
            ("group-int-no-watchdog-wrapper", signal.SIGINT, True, [], True),
            ("pid-term-watchdog-wrapper", signal.SIGTERM, False, ["--first-output-timeout", "60"], True),
        ]
        for name, sig, to_group, extra, wrapper in cases:
            with self.subTest(name):
                pid_file = Path(self.tmp.name) / f"{name}.pid"
                proc, child_pid = self.spawn_tool_run(name, pid_file, *extra, wrapper=wrapper)
                if to_group:
                    os.killpg(proc.pid, sig)
                else:
                    os.kill(proc.pid, sig)
                proc.wait(timeout=30)
                self.assert_gone(child_pid)
                # The run lock is free once the scanner is gone.
                M.RunLock(self.shared_base, "flourish", "api.example.com").acquire(wait=False).release()

    def test_lock_stays_held_while_an_orphaned_scanner_runs(self):
        pid_file = Path(self.tmp.name) / "orphan.pid"
        proc, child_pid = self.spawn_tool_run("orphan", pid_file, "--lock", "https://API.example.com:8443/x")
        os.kill(proc.pid, signal.SIGKILL)  # uncatchable: tool-run cannot clean up
        proc.wait(timeout=30)
        self.assertTrue(self.alive(child_pid))
        lock = M.RunLock(self.shared_base, "flourish", "api.example.com")
        with self.assertRaises(M.RunLockBusy) as raised:
            lock.acquire(wait=False)
        self.assertIn(f'"child_pid": {child_pid}', str(raised.exception))
        os.kill(child_pid, signal.SIGKILL)
        self.assert_gone(child_pid)
        lock.acquire(wait=False).release()

    def test_lock_area_is_normalized_and_stale_holder_is_not_reported(self):
        paths = {M.RunLock(self.shared_base, "flourish", area).path
                 for area in ("API.example.com", "api.example.com", "https://api.example.com:8443/login")}
        self.assertEqual(len(paths), 1)
        holder = M.RunLock(self.shared_base, "flourish", "api.example.com").acquire(wait=False)
        self.addCleanup(holder.release)
        holder.path.write_text(json.dumps({"pid": 2 ** 22 + 12345, "tool": "old"}) + "\n")
        with self.assertRaises(M.RunLockBusy) as raised:
            M.RunLock(self.shared_base, "flourish", "api.example.com").acquire(wait=False)
        message = str(raised.exception)
        # Dead recorded pids while the lock is held mean a descendant holds it.
        self.assertIn(f"descendant of pid {2 ** 22 + 12345}", message)
        self.assertIn(f"fuser {holder.path}", message)
        self.assertNotIn("delet", message.lower())
        self.assertNotIn("remov", message.lower())

    def test_an_exited_process_nobody_collected_is_not_a_holder(self):
        child = subprocess.Popen([sys.executable, "-c", ""])  # exits, and stays a zombie until wait()
        self.addCleanup(child.wait)
        deadline = time.monotonic() + 30
        while self.alive(child.pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(M._pid_alive(child.pid))
        self.assertTrue(M._pid_alive(os.getpid()))

    def test_holder_names_the_run_when_only_a_grandchild_scanner_holds_the_lock(self):
        pid_file = Path(self.tmp.name) / "grandchild.pid"
        proc, scanner_pid = self.spawn_tool_run("grandchild", pid_file, "--lock", "api.example.com", wrapper=True)
        lock = M.RunLock(self.shared_base, "flourish", "api.example.com")
        record = json.loads(lock.path.read_text())
        self.addCleanup(self.kill_quietly, record["child_pid"])
        os.kill(proc.pid, signal.SIGKILL)  # tool-run gone, uncatchably
        proc.wait(timeout=30)
        os.kill(record["child_pid"], signal.SIGKILL)  # the wrapper shell gone too
        deadline = time.monotonic() + 10
        while self.alive(record["child_pid"]) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(self.alive(scanner_pid))
        with self.assertRaises(M.RunLockBusy) as raised:
            lock.acquire(wait=False)
        message = str(raised.exception)
        self.assertIn(f"descendant of pid {proc.pid}", message)
        self.assertIn("fuser", message)
        self.assertNotIn("no longer running", message)
        os.kill(scanner_pid, signal.SIGKILL)
        self.assert_gone(scanner_pid)
        lock.acquire(wait=False).release()

    def test_script_mode_runs_without_repo_root_on_path(self):
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "agents" / "recon" / "tool_run.py"), "--help"],
            cwd=Path(self.tmp.name), env=env, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--first-output-timeout", result.stdout)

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
