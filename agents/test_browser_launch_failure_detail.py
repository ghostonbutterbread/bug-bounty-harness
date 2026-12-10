"""Offline launch-failure detail and interpreter regressions; no systemd unit or browser starts."""
import json
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from agents.test_browser_provisioner import load, start_args

BID = "00000000-0000-0000-0000-000000000001"
REAL_RUN = subprocess.run  # tests below patch subprocess.run module-wide


def fake_start(monkeypatch, m, tmp_path, *, unit_runs, exit_lines):
    """Drive start() up to publication with a fake systemd; record dispatched commands."""
    monkeypatch.setattr(m, "sweep_rows", lambda *a: ([], []))
    monkeypatch.setattr(m, "admission", lambda *a: {"status": "admitted"})
    monkeypatch.setattr(m.uuid, "uuid4", lambda: BID)
    calls, released = [], []
    dispatched = lambda: any(c[0] == "systemd-run" for c in calls)  # noqa: E731
    monkeypatch.setattr(m, "unit_active", lambda unit: dispatched() and unit_runs())
    monkeypatch.setattr(m, "unit_inactive", lambda unit: dispatched() and not unit_runs())

    def run(command, **kwargs):
        calls.append(command)
        if command[:3] == ["systemctl", "--user", "show"]:
            return SimpleNamespace(returncode=0, stdout=exit_lines, stderr="")
        if command[0] == "systemd-run":
            prefix = "--setenv=BROWSER_STARTUP_RECEIPT_DIR="
            receipts = next((part[len(prefix):] for part in command if part.startswith(prefix)), None)
            if receipts:  # what the launcher's own diagnostics would have written
                Path(receipts).mkdir(parents=True, exist_ok=True, mode=0o700)
                (Path(receipts) / "launcher.json").write_text(json.dumps({"events": [
                    {"phase": "launcher-entry", "outcome": "ready", "error_category": "none"},
                    {"phase": "adapter-import", "outcome": "failed", "error_category": "dependency"}]}))
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(m.subprocess, "run", run)
    monkeypatch.setattr(m, "failed_launch", lambda c, lid, unit: True)
    monkeypatch.setattr(m, "release_lease", lambda *a, **kw: released.append(kw) or True)
    monkeypatch.setattr(m, "lease", lambda args, action, *rest:
                        {"status": "leased", "lease": {"lease_id": "lease", "account_alias": "fixture",
                         "auth_domain": "default", "profile_dir": str(tmp_path / "profile")}}
                        if action == "acquire" else {"status": "failed"})
    return calls, released


def test_dead_unit_is_reported_early_with_exit_and_phase(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    monkeypatch.delenv("BROWSER_STARTUP_DIAGNOSTICS", raising=False)
    monkeypatch.setattr(m, "LAUNCH_WAIT_SECONDS", 30)
    calls, released = fake_start(monkeypatch, m, tmp_path, unit_runs=lambda: False,
                                 exit_lines="Result=exit-code\nExecMainStatus=1\n")
    checks = []

    def active(unit):
        # Active for the post-dispatch check only, then the launcher has exited.
        if not any(c[0] == "systemd-run" for c in calls):
            return False
        checks.append(unit)
        return len(checks) == 1
    monkeypatch.setattr(m, "unit_active", active)
    monkeypatch.setattr(m, "unit_inactive", lambda unit: len(checks) >= 1)
    started = time.monotonic()
    with pytest.raises(SystemExit) as exc:
        m.start(start_args())
    assert time.monotonic() - started < 10  # not the 30 s publication deadline
    result = json.loads(capsys.readouterr().out)
    assert exc.value.code == 2
    assert (result["status"], result["reason"]) == ("launch-failed", "launcher-exited")
    assert (result["unit_result"], result["exit_status"]) == ("exit-code", 1)
    assert (result["startup_phase"], result["startup_error_category"]) == ("launcher:adapter-import", "dependency")
    assert "BROWSER_LAUNCH_WAIT_SECONDS" not in result["detail"]
    assert released and all(kw.get("health", "healthy") is None for kw in released)


def test_timeout_with_live_unit_still_suggests_raising_the_wait(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "LAUNCH_WAIT_SECONDS", 0.5)
    fake_start(monkeypatch, m, tmp_path, unit_runs=lambda: True, exit_lines="")
    with pytest.raises(SystemExit):
        m.start(start_args())
    result = json.loads(capsys.readouterr().out)
    assert (result["status"], result["reason"]) == ("launch-failed", "publication-timeout")
    assert "BROWSER_LAUNCH_WAIT_SECONDS" in result["detail"]


def test_unit_uses_checkout_venv_not_caller_interpreter(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    venv = tmp_path / "checkout" / ".venv" / "bin" / "python"
    venv.parent.mkdir(parents=True)
    venv.write_text("#!/bin/sh\n")
    venv.chmod(0o755)
    monkeypatch.setattr(m, "REPO_ROOT", tmp_path / "checkout")
    monkeypatch.setattr(m, "LAUNCH_WAIT_SECONDS", 0)
    calls, _ = fake_start(monkeypatch, m, tmp_path, unit_runs=lambda: True, exit_lines="")
    with pytest.raises(SystemExit):
        m.start(start_args())
    capsys.readouterr()
    shell = next(c for c in calls if c[0] == "systemd-run")[-1]
    assert shell.split("BROWSER_PROVISIONER_UNIT=")[1].split()[1] == str(venv)


def test_missing_runtime_module_is_named_before_any_lease(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "missing_runtime_modules", lambda: ["httpx"])
    monkeypatch.setattr(m, "lease", lambda *a, **k: pytest.fail("no lease work before the preflight"))
    monkeypatch.setattr(sys, "argv", ["browser_provisioner.py", "request", "demo", "fixture",
                                      "--agent-id", "agent", "--run-id", "run", "--purpose", "test"])
    with pytest.raises(SystemExit) as exc:
        m.main()
    result = json.loads(capsys.readouterr().out)
    assert exc.value.code == 2
    assert (result["status"], result["module"]) == ("dependency-missing", "httpx")
    assert result["next"].startswith("run through the checkout launcher: bbh skills/chromium-test/")




@pytest.mark.parametrize("progress,reason", [(True, "auth-seed-unusable"), (False, "publication-timeout")])
def test_wait_extends_only_while_the_launcher_reports_progress(monkeypatch, tmp_path, capsys, progress, reason):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "LAUNCH_WAIT_SECONDS", 0.4)
    fake_start(monkeypatch, m, tmp_path, unit_runs=lambda: True, exit_lines="")
    launch = tmp_path / "state" / (BID + ".launch.json")

    def progressing(directory, within=10):
        # Asked only once the base deadline passed; the record lands during the extension.
        if progress:
            launch.write_text(json.dumps({"cdp_url": "http://127.0.0.1:9301",
                                          "auth_seed": {"status": "unusable"}}))
        return progress
    monkeypatch.setattr(m, "launcher_progressing", progressing)
    with pytest.raises(SystemExit):
        m.start(start_args())
    assert json.loads(capsys.readouterr().out)["reason"] == reason


@pytest.mark.parametrize("record,ends", [({"control_mode": "pipe-fenced"}, True), ({"pid": 1}, False)])
def test_pipe_fenced_unit_ends_with_its_launcher(monkeypatch, tmp_path, capsys, record, ends):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "LAUNCH_WAIT_SECONDS", 0)
    calls, _ = fake_start(monkeypatch, m, tmp_path, unit_runs=lambda: True, exit_lines="")
    with pytest.raises(SystemExit):
        m.start(start_args())
    capsys.readouterr()
    shell = next(c for c in calls if c[0] == "systemd-run")[-1]
    launch = tmp_path / "state" / (BID + ".launch.json")
    tail = shell.split(".launch.json; ", 1)[1]  # what runs after the launcher returned 0
    launch.write_text(json.dumps(record, indent=2, sort_keys=True))
    result = REAL_RUN(["timeout", "2", "bash", "-c", "true; " + tail], capture_output=True)
    assert (result.returncode == 0) is ends and (result.returncode == 124) is (not ends)


def test_unknown_unit_state_is_not_read_as_launcher_exit(monkeypatch, tmp_path, capsys):
    """A failed systemctl query (neither active nor affirmatively inactive) keeps waiting."""
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "LAUNCH_WAIT_SECONDS", 0.6)
    calls, _ = fake_start(monkeypatch, m, tmp_path, unit_runs=lambda: False, exit_lines="")
    checks = []

    def active(unit):  # passes the post-dispatch check, then systemctl stops answering
        if not any(c[0] == "systemd-run" for c in calls):
            return False
        checks.append(unit)
        return len(checks) == 1
    monkeypatch.setattr(m, "unit_active", active)
    monkeypatch.setattr(m, "unit_inactive", lambda unit: False)
    with pytest.raises(SystemExit):
        m.start(start_args())
    assert json.loads(capsys.readouterr().out)["reason"] == "publication-timeout"


@pytest.mark.parametrize("argv", [["status", "--lease-id", "x", "--agent-id", "a"],
                                  ["release", "--lease-id", "x", "--agent-id", "a", "--disposition", "completed",
                                   "--profile-health", "healthy"]])
def test_cleanup_and_status_commands_are_never_blocked_by_the_preflight(monkeypatch, tmp_path, capsys, argv):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "missing_runtime_modules", lambda: ["httpx"])
    monkeypatch.setattr(sys, "argv", ["browser_provisioner.py", *argv])
    with pytest.raises(SystemExit):
        m.main()
    assert json.loads(capsys.readouterr().out)["status"] == "not-owner"
    assert {"release", "release-run", "maintain", "reap-idle", "status"}.isdisjoint(m.ADAPTER_CLIENT_COMMANDS)


def test_late_diagnostic_save_does_not_recreate_a_removed_directory(tmp_path):
    import shutil
    sys.path.insert(0, str(Path(__file__).parents[1] / "skills/chromium-test/scripts"))
    from browser_lifecycle import StartupDiagnostics
    directory = tmp_path / "startup" / BID
    diag = StartupDiagnostics("launcher", directory)
    diag.mark("launcher-entry")
    assert (directory / "launcher.json").is_file()
    shutil.rmtree(directory)  # manager cleanup after a successful start
    diag.mark("record-publication", "ready")  # e.g. the stderr drain's final save
    assert not directory.exists()


def test_old_failed_start_diagnostics_are_pruned(monkeypatch, tmp_path):
    import os
    m = load(monkeypatch, tmp_path)
    root = m.STATE.parent / "startup"
    old, fresh, other = root / BID, root / BID.replace("1", "2"), root / "not-a-browser-id"
    for directory in (old, fresh, other):
        directory.mkdir(parents=True)
    stale = time.time() - 8 * 86400
    os.utime(old, (stale, stale))
    os.utime(other, (stale, stale))
    m.prune_startup_diagnostics()
    assert not old.exists() and fresh.exists() and other.exists()
