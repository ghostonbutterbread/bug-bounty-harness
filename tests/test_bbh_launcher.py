#!/usr/bin/env python3
"""End-to-end regression tests for the lane-safe BBH dispatcher."""

from __future__ import annotations

import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "bbh.py"
SPEC = importlib.util.spec_from_file_location("bbh_launcher", SCRIPT)
assert SPEC and SPEC.loader
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class BbhLauncherTests(unittest.TestCase):
    def test_root_is_the_physical_launcher_checkout(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), "--root"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(Path(completed.stdout.strip()), ROOT.resolve())

    def test_symlinked_launcher_resolves_its_source_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            linked = Path(tmp) / "bbh"
            linked.symlink_to(ROOT / "scripts" / "bbh")
            completed = subprocess.run(
                [str(linked), "--root"],
                text=True,
                capture_output=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(Path(completed.stdout.strip()), ROOT.resolve())

    def test_any_repository_relative_python_path_resolves_from_this_checkout(self) -> None:
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), "--print-command", "agents/manual_hunter.py"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(Path(completed.stdout.strip()), ROOT / "agents" / "manual_hunter.py")

    def test_foreign_harness_root_does_not_change_dispatcher_selection(self) -> None:
        env = {**os.environ, "HARNESS_ROOT": "/definitely/not/the-selected-checkout"}
        completed = subprocess.run(
            [sys.executable, str(SCRIPT), "--print-command", "scripts/recon_bus.py"],
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(Path(completed.stdout.strip()), ROOT / "scripts" / "recon_bus.py")

    def test_e2e_beta_and_stable_links_execute_their_own_lane_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            env = {**os.environ, "HARNESS_ROOT": "/definitely/not/the-selected-checkout"}
            for lane in ("beta", "stable"):
                checkout = temp / lane
                (checkout / "scripts").mkdir(parents=True)
                (checkout / "agents").mkdir()
                for source in ("bbh", "bbh.py", "memory_limit.py"):
                    shutil.copy2(ROOT / "scripts" / source, checkout / "scripts" / source)
                (checkout / "agents" / "lane_probe.py").write_text(
                    f"print({lane!r})\n", encoding="utf-8"
                )
                venv_python = checkout / ".venv" / "bin" / "python"
                venv_python.parent.mkdir(parents=True)
                venv_python.symlink_to(sys.executable)
                link = temp / f"{lane}-bbh"
                link.symlink_to(checkout / "scripts" / "bbh")
                completed = subprocess.run(
                    [str(link), "agents/lane_probe.py"],
                    env=env,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout.strip(), lane)

    def test_setup_defaults_to_full_initialization(self) -> None:
        completed = subprocess.run(
            [
                "bash",
                "-c",
                'source "$1"; load_config(){ :; }; init(){ printf full-init; }; main',
                "--",
                str(ROOT / "setup.sh"),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "full-init")

        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            env = {
                **os.environ,
                "LOCAL_BIN_DIR": str(bin_dir),
                "HARNESS_ROOT": "/definitely/not/the-selected-checkout",
            }
            completed = subprocess.run(
                ["bash", "-c", 'source "$1"; install_dispatchers', "--", str(ROOT / "setup.sh")],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertTrue((bin_dir / "bbh").is_symlink())
            self.assertEqual((bin_dir / "bbh").resolve(), ROOT / "scripts" / "bbh")
            root = subprocess.run(
                [str(bin_dir / "bbh"), "--root"],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(root.returncode, 0, root.stderr)
            self.assertEqual(Path(root.stdout.strip()), ROOT.resolve())
            for name, path in (("tool-run", "scripts/tool_run.py"), ("recon-bus", "scripts/recon_bus.py")):
                content = (bin_dir / name).read_text(encoding="utf-8")
                self.assertIn(str(ROOT / "scripts" / "bbh"), content)
                self.assertIn(path, content)
                self.assertNotIn("HARNESS_ROOT", content)

    def test_setup_refuses_to_replace_a_launcher_from_another_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            foreign = Path(tmp) / "stable" / "scripts" / "bbh"
            foreign.parent.mkdir(parents=True)
            foreign.write_text("#!/usr/bin/env bash\n", encoding="utf-8")
            foreign.chmod(0o755)
            (bin_dir / "bbh").symlink_to(foreign)
            env = {**os.environ, "LOCAL_BIN_DIR": str(bin_dir)}
            completed = subprocess.run(
                ["bash", "-c", 'source "$1"; load_config; install_bbh', "--", str(ROOT / "setup.sh")],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("refusing to replace", completed.stderr)
            self.assertEqual((bin_dir / "bbh").resolve(), foreign.resolve())

    def test_absolute_or_escaping_paths_fail_closed(self) -> None:
        for value in ("/tmp/tool.py", "../outside.py"):
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                status = M.main([value])
            self.assertEqual(status, 2)
            self.assertIn("bbh:", stderr.getvalue())

    def test_dispatch_replaces_process_with_the_relative_tool(self) -> None:
        venv_python = ROOT / ".venv" / "bin" / "python"
        with patch.object(M, "runtime_python", return_value=venv_python), patch.object(M.os, "execvpe") as execute:
            with self.assertRaises(AssertionError):
                M.main(["agents/url_ingest.py", "next", "demo"])
        execute.assert_called_once_with(
            str(venv_python),
            [str(venv_python), str(ROOT / "agents" / "url_ingest.py"), "next", "demo"],
            {
                **os.environ,
                "PYTHONPATH": str(ROOT),
            },
        )

    def test_missing_checkout_venv_fails_closed(self) -> None:
        with patch.object(M, "REPO_ROOT", Path(tempfile.mkdtemp())):
            with self.assertRaisesRegex(RuntimeError, "--install-python-deps"):
                M.command_for(Path("tool.py"), [])

    def _drift_warning_checkout(self, manifest_newer: bool) -> Path:
        root = Path(tempfile.mkdtemp())
        venv_lib = root / ".venv" / "lib" / "python3.11" / "site-packages"
        venv_lib.mkdir(parents=True)
        venv_python = root / ".venv" / "bin" / "python"
        venv_python.parent.mkdir(parents=True)
        venv_python.write_text("#!/bin/sh\necho '{\"ok\": true}'\nexit 7\n")
        venv_python.chmod(0o755)
        (root / "scripts").mkdir()
        shutil.copy2(ROOT / "scripts" / "bbh.py", root / "scripts" / "bbh.py")
        shutil.copy2(ROOT / "scripts" / "memory_limit.py", root / "scripts" / "memory_limit.py")
        (root / "tools").mkdir()
        (root / "tools" / "dummy.py").write_text("# dummy dispatched tool\n")
        old = venv_lib.stat().st_mtime - 3600
        new = venv_lib.stat().st_mtime + 3600
        manifest = root / "requirements.txt"
        manifest.write_text("bounty-core @ git+https://example.invalid/bounty-core\n")
        os.utime(manifest, (new, new) if manifest_newer else (old, old))
        return root

    def _dispatch_dummy(self, root: Path, extra_env: dict[str, str] | None = None):
        return subprocess.run(
            [sys.executable, str(root / "scripts" / "bbh.py"), "tools/dummy.py"],
            text=True,
            capture_output=True,
            check=False,
            env={**os.environ, **(extra_env or {})},
        )

    def test_stale_venv_warns_on_stderr_and_preserves_stdout_and_exit(self) -> None:
        completed = self._dispatch_dummy(self._drift_warning_checkout(manifest_newer=True))
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stdout, '{"ok": true}\n')
        self.assertIn("requirements.txt is newer", completed.stderr)
        self.assertIn("mtime is only a heuristic", completed.stderr)
        self.assertIn("compare installed dependencies", completed.stderr.lower())
        self.assertIn("if mismatched", completed.stderr)
        self.assertIn("persists until setup.sh records an install", completed.stderr)
        self.assertIn("bbh --root", completed.stderr)
        self.assertIn("bbh --print-command docs/bbh-launcher.md", completed.stderr)
        self.assertIn("BBH_SKIP_DEP_CHECK=1", completed.stderr)

    def test_fresh_venv_stays_silent(self) -> None:
        completed = self._dispatch_dummy(self._drift_warning_checkout(manifest_newer=False))
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stdout, '{"ok": true}\n')
        self.assertEqual(completed.stderr, "")

    def test_dep_check_suppression_silences_the_warning(self) -> None:
        completed = self._dispatch_dummy(
            self._drift_warning_checkout(manifest_newer=True), extra_env={"BBH_SKIP_DEP_CHECK": "1"}
        )
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stderr, "")

    def test_missing_site_packages_does_not_warn(self) -> None:
        root = self._drift_warning_checkout(manifest_newer=True)
        shutil.rmtree(root / ".venv" / "lib" / "python3.11" / "site-packages")
        completed = self._dispatch_dummy(root)
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stderr, "")

    def test_drift_check_reads_the_interpreter_site_packages_not_a_stale_one(self) -> None:
        root = self._drift_warning_checkout(manifest_newer=False)
        (root / ".venv" / "pyvenv.cfg").write_text("home = /usr/bin\nversion_info = 3.11.16\n")
        stale = root / ".venv" / "lib" / "python3.12" / "site-packages"
        stale.mkdir(parents=True)
        old = (root / "requirements.txt").stat().st_mtime - 3600
        os.utime(stale, (old, old))
        self.assertEqual(M.venv_site_packages(root / ".venv"), root / ".venv" / "lib" / "python3.11" / "site-packages")
        completed = self._dispatch_dummy(root)
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stderr, "")

    def test_recorded_install_hash_replaces_the_mtime_screen(self) -> None:
        import hashlib

        root = self._drift_warning_checkout(manifest_newer=True)
        digest = hashlib.sha256((root / "requirements.txt").read_bytes()).hexdigest()
        stamp = root / ".venv" / M.REQUIREMENTS_STAMP
        stamp.write_text(digest + "\n")
        completed = self._dispatch_dummy(root)
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stderr, "")

        stamp.write_text("0" * 64 + "\n")
        completed = self._dispatch_dummy(root)
        self.assertIn("changed since this checkout's .venv was last installed", completed.stderr)
        self.assertEqual(completed.stdout, '{"ok": true}\n')

    def _linked_venv_checkout(self, manifest: str) -> tuple[Path, Path]:
        shared = self._drift_warning_checkout(manifest_newer=False)
        worktree = Path(tempfile.mkdtemp())
        (worktree / "scripts").mkdir()
        shutil.copy2(ROOT / "scripts" / "bbh.py", worktree / "scripts" / "bbh.py")
        shutil.copy2(ROOT / "scripts" / "memory_limit.py", worktree / "scripts" / "memory_limit.py")
        (worktree / "tools").mkdir()
        (worktree / "tools" / "dummy.py").write_text("# dummy dispatched tool\n")
        (worktree / "requirements.txt").write_text(manifest)
        (worktree / ".venv").symlink_to(shared / ".venv")
        return worktree, shared

    def test_linked_venv_with_the_same_manifest_stays_silent(self) -> None:
        worktree, shared = self._linked_venv_checkout(
            "bounty-core @ git+https://example.invalid/bounty-core\n"
        )
        completed = self._dispatch_dummy(worktree)
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stderr, "")

    def test_linked_venv_drift_never_points_the_installer_through_the_link(self) -> None:
        import hashlib

        worktree, shared = self._linked_venv_checkout("bounty-core @ git+https://example.invalid/other\n")
        for stamp in (None, "0" * 64):
            if stamp:
                (shared / ".venv" / M.REQUIREMENTS_STAMP).write_text(stamp + "\n")
            completed = self._dispatch_dummy(worktree)
            self.assertEqual(completed.returncode, 7, completed.stderr)
            self.assertIn("do not install through it", completed.stderr)
            self.assertIn(str((shared / ".venv").resolve()), completed.stderr)
            self.assertIn(f"unlink {worktree / '.venv'}", completed.stderr)
            self.assertNotIn('"$(bbh --root)"', completed.stderr)
        digest = hashlib.sha256((worktree / "requirements.txt").read_bytes()).hexdigest()
        (shared / ".venv" / M.REQUIREMENTS_STAMP).write_text(digest + "\n")
        self.assertEqual(self._dispatch_dummy(worktree).stderr, "")

    def test_setup_refuses_to_install_through_a_linked_venv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            shared_venv = Path(tmp) / "shared" / ".venv"
            shared_venv.mkdir(parents=True)
            checkout = Path(tmp) / "worktree"
            checkout.mkdir()
            shutil.copy2(ROOT / "setup.sh", checkout / "setup.sh")
            (checkout / "requirements.txt").write_text("requests\n")
            (checkout / ".venv").symlink_to(shared_venv)
            completed = subprocess.run(
                ["bash", "-c", 'source "$1"; set +e; install_python_dependencies; echo "rc=$?"', "--",
                 str(checkout / "setup.sh")],
                env={"HOME": tmp, "PATH": "/usr/bin:/bin"}, text=True, capture_output=True, check=False,
            )
            self.assertIn("rc=1", completed.stdout)
            self.assertIn("Refusing to install through it", completed.stdout)
            self.assertEqual(list(shared_venv.iterdir()), [])

    def _main_stderr(self, args: list[str]) -> tuple[int, str]:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            status = M.main(args)
        return status, stderr.getvalue()

    def test_missing_script_points_at_a_same_named_sibling(self) -> None:
        status, err = self._main_stderr(["agents/goal_router.py", "--help"])
        self.assertEqual(status, 2)
        self.assertIn("did you mean bbh scripts/goal_router.py?", err)

    def test_bare_tool_name_points_at_the_repository_relative_form(self) -> None:
        status, err = self._main_stderr(["coverage"])
        self.assertEqual(status, 2)
        self.assertIn("did you mean bbh agents/coverage.py?", err)
        status, err = self._main_stderr(["no_such_tool_anywhere"])
        self.assertIn("repository-relative path", err)

    def test_help_answers_what_do_we_have_and_a_lost_agent_gets_the_same_list(self) -> None:
        for args in (["--help"], [], ["agents/"], ["search", "example"]):
            run = subprocess.run([sys.executable, str(SCRIPT), *args], text=True, capture_output=True, check=False)
            seen = (run.stdout + run.stderr).splitlines()[:20]
            self.assertTrue(any("query --program P --gives" in line for line in seen), args)
            self.assertTrue(any("unlocked --program P" in line for line in seen), args)

    def test_every_command_the_help_lists_exists_and_takes_those_options(self) -> None:
        for _question, command in M.QUESTIONS:
            path, *rest = command.split()
            self.assertTrue((ROOT / path).is_file(), path)
            sub = [] if rest[0].startswith("--") else rest[:1]
            helped = subprocess.run([sys.executable, str(ROOT / path), *sub, "--help"], text=True, capture_output=True,
                                    check=False, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
            self.assertEqual(helped.returncode, 0, command + helped.stderr)
            for option in (word for word in rest if word.startswith("--")):
                self.assertIn(option, helped.stdout, command)

    def test_absolute_path_error_names_the_checkout_interpreter_form(self) -> None:
        status, err = self._main_stderr(["/tmp/scratch/helper.py"])
        self.assertEqual(status, 2)
        self.assertIn(f"{ROOT / '.venv' / 'bin' / 'python'} /tmp/scratch/helper.py", err)
        self.assertIn(f"PYTHONPATH={ROOT}", err)

    def _repair_checkout(self, *, setup_body: str | None = None) -> Path:
        import hashlib

        root = Path(tempfile.mkdtemp())
        (root / "scripts").mkdir()
        shutil.copy2(ROOT / "scripts" / "bbh.py", root / "scripts" / "bbh.py")
        shutil.copy2(ROOT / "scripts" / "memory_limit.py", root / "scripts" / "memory_limit.py")
        (root / "tools").mkdir()
        (root / "tools" / "dummy.py").write_text("# dummy dispatched tool\n", encoding="utf-8")
        manifest = root / "requirements.txt"
        manifest.write_text("requests\n", encoding="utf-8")
        digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
        if setup_body is None:
            setup_body = f'''#!/usr/bin/env bash
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/.venv/bin"
printf '%s\\n' '{digest}' > "$DIR/.venv/.bbh-requirements.sha256"
cat > "$DIR/.venv/bin/python" <<'PY'
#!/bin/sh
echo '{{"ok": true}}'
exit 7
PY
chmod +x "$DIR/.venv/bin/python"
echo repaired > "$DIR/repair.log"
'''
        setup = root / "setup.sh"
        setup.write_text(setup_body, encoding="utf-8")
        setup.chmod(0o755)
        return root

    def test_missing_venv_is_repaired_automatically(self) -> None:
        root = self._repair_checkout()
        completed = self._dispatch_dummy(root)
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stdout, '{"ok": true}\n')
        self.assertIn("repairing this checkout's virtual environment", completed.stderr)
        self.assertIn("virtual environment repaired", completed.stderr)
        self.assertTrue((root / "repair.log").is_file())

    def test_auto_repair_can_be_disabled(self) -> None:
        root = self._repair_checkout()
        completed = self._dispatch_dummy(root, extra_env={"BBH_AUTO_REPAIR": "0"})
        self.assertEqual(completed.returncode, 2)
        self.assertIn("--install-python-deps", completed.stderr)
        self.assertFalse((root / "repair.log").exists())

    def test_failed_repair_reports_installer_output(self) -> None:
        root = self._repair_checkout(setup_body="#!/usr/bin/env bash\necho 'installer boom' >&2\nexit 3\n")
        completed = self._dispatch_dummy(root)
        self.assertEqual(completed.returncode, 2)
        self.assertIn("virtual-environment repair failed (exit 3)", completed.stderr)
        self.assertIn("installer boom", completed.stderr)
        self.assertIn("--install-python-deps", completed.stderr)

    def test_js_analyzer_missing_runtime_modules_are_repaired(self) -> None:
        root = self._repair_checkout()
        # The setup script marks the fake interpreter healthy and records a matching stamp.
        import hashlib
        digest = hashlib.sha256((root / "requirements.txt").read_bytes()).hexdigest()
        root.joinpath("setup.sh").write_text(f'''#!/usr/bin/env bash
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/.venv/bin"
printf '%s\\n' '{digest}' > "$DIR/.venv/.bbh-requirements.sha256"
touch "$DIR/.venv/repaired"
echo pair-repaired > "$DIR/repair.log"
''', encoding="utf-8")
        root.joinpath("setup.sh").chmod(0o755)
        (root / "agents").mkdir()
        (root / "agents" / "js_analyzer.py").write_text("# dummy js analyzer\n", encoding="utf-8")
        (root / ".venv" / "bin").mkdir(parents=True)
        fake = root / ".venv" / "bin" / "python"
        fake.write_text('''#!/bin/sh
if [ "$1" = "-c" ]; then
  if [ -f "$(dirname "$0")/../repaired" ]; then exit 0; fi
  echo tree_sitter_javascript
  exit 1
fi
echo '{"ok": true}'
exit 7
''', encoding="utf-8")
        fake.chmod(0o755)
        completed = subprocess.run(
            [sys.executable, str(root / "scripts" / "bbh.py"), "agents/js_analyzer.py"],
            text=True, capture_output=True, check=False,
        )
        self.assertEqual(completed.returncode, 7, completed.stderr)
        self.assertEqual(completed.stdout, '{"ok": true}\n')
        self.assertIn("missing runtime modules: tree_sitter_javascript", completed.stderr)
        self.assertTrue((root / "repair.log").is_file())

    def test_missing_venv_in_a_linked_worktree_names_the_main_checkout_venv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            main, worktree = Path(tmp) / "main", Path(tmp) / "wt"
            gitdir = main / ".git" / "worktrees" / "wt"
            gitdir.mkdir(parents=True)
            (gitdir / "commondir").write_text("../..\n")
            (main / ".venv" / "bin").mkdir(parents=True)
            (main / ".venv" / "bin" / "python").write_text("")
            worktree.mkdir()
            (worktree / ".git").write_text(f"gitdir: {gitdir}\n")
            with patch.object(M, "REPO_ROOT", worktree):
                with self.assertRaises(RuntimeError) as raised:
                    M.runtime_python()
        message = str(raised.exception)
        self.assertIn("--install-python-deps", message)
        self.assertIn(f"ln -s {main.resolve() / '.venv'} {worktree / '.venv'}", message)

    def test_direct_invocation_without_bounty_core_names_the_launcher(self) -> None:
        # -S skips site-packages, so bounty_core is genuinely absent, as under a bare python3.
        code = f"import sys; sys.path.insert(0, {str(ROOT)!r}); import agents.storage_resolver"
        completed = subprocess.run(
            [sys.executable, "-I", "-S", "-c", code], text=True, capture_output=True, check=False
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("ModuleNotFoundError", completed.stderr)
        self.assertIn("bbh <repo-relative-path>", completed.stderr)

    def test_missing_bounty_core_submodule_points_at_a_venv_resync(self) -> None:
        code = (
            "import sys; sys.modules['bounty_core.target_identity'] = None; "
            f"sys.path.insert(0, {str(ROOT)!r}); import agents.storage_resolver"
        )
        completed = subprocess.run(
            [sys.executable, "-I", "-c", code], text=True, capture_output=True, check=False
        )
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("--install-python-deps", completed.stderr)
        self.assertNotIn("bbh <repo-relative-path>", completed.stderr)

    def _setup_shell(self, home: Path, script: str) -> subprocess.CompletedProcess[str]:
        # A copy, so this checkout's own .venv (possibly a worktree link) is not involved.
        checkout = home / "checkout"
        checkout.mkdir(exist_ok=True)
        shutil.copy2(ROOT / "setup.sh", checkout / "setup.sh")
        (checkout / "requirements.txt").write_text("requests\n")
        return subprocess.run(
            ["bash", "-c", f'source "$1"; set +e; {script}', "--", str(checkout / "setup.sh")],
            env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
            text=True,
            capture_output=True,
            check=False,
        )

    def test_setup_finds_uv_outside_a_minimal_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            uv = home / ".local" / "bin" / "uv"
            uv.parent.mkdir(parents=True)
            uv.write_text("#!/bin/sh\n")
            uv.chmod(0o755)
            completed = self._setup_shell(home, "resolve_uv")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout.strip(), str(uv))

    def test_setup_names_the_probed_uv_locations_when_absent(self) -> None:
        if shutil.which("uv", path="/usr/bin:/bin"):
            self.skipTest("a system uv is on the minimal PATH")
        with tempfile.TemporaryDirectory() as tmp:
            completed = self._setup_shell(Path(tmp), 'install_python_dependencies; echo "rc=$?"')
        self.assertIn("rc=1", completed.stdout)
        self.assertIn(f"{tmp}/.local/bin/uv", completed.stdout)


if __name__ == "__main__":
    unittest.main()
