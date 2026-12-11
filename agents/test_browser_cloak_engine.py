"""CloakBrowser engine: opt-in launcher selection and the provisioner's one-seat gate. No sites."""
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agents.test_browser_lease_recovery import args, provisioner
from agents.test_chromium_test_launcher import load_launcher_module


def install_cloak(root, *builds):
    for build in builds:
        binary = root / build / "chrome"
        binary.parent.mkdir(parents=True)
        binary.write_text("#!/bin/sh\n")
        binary.chmod(0o755)
    return root


def launch_args(**overrides):
    values = dict(chrome_binary=None, headless=False, no_proxy=True, proxy_server=None,
                  remote_allow_origins="*", url=None, dry_run=False)
    values.update(overrides)
    return argparse.Namespace(**values)


def test_cloak_binary_is_newest_cached_build_or_explicit_override(monkeypatch, tmp_path):
    module = load_launcher_module()
    root = install_cloak(tmp_path / "cache", "chromium-145.0.1.2", "chromium-158.0.8127.36.1-pro")
    monkeypatch.setenv("CLOAKBROWSER_CACHE_DIR", str(root))
    monkeypatch.delenv("CLOAKBROWSER_BINARY_PATH", raising=False)
    assert module.find_cloak_binary() == str(root / "chromium-158.0.8127.36.1-pro/chrome")
    monkeypatch.setenv("CLOAKBROWSER_BINARY_PATH", str(root / "chromium-145.0.1.2/chrome"))
    assert module.find_cloak_binary() == str(root / "chromium-145.0.1.2/chrome")
    monkeypatch.setenv("CLOAKBROWSER_BINARY_PATH", str(tmp_path / "absent"))
    with pytest.raises(SystemExit, match="not an executable"):
        module.find_cloak_binary()


def test_missing_cloak_install_names_search_and_default_engine(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.setenv("CLOAKBROWSER_CACHE_DIR", str(tmp_path / "empty"))
    monkeypatch.delenv("CLOAKBROWSER_BINARY_PATH", raising=False)
    with pytest.raises(SystemExit, match=r"chromium-\*/chrome.*--browser-engine chromium"):
        module.find_cloak_binary()


def test_profile_seed_matches_upstream_file_and_survives_restarts(tmp_path):
    module = load_launcher_module()
    profile = tmp_path / "profile"
    assert module.cloak_profile_seed(profile, create=False) is None
    assert not profile.exists()
    seed = module.cloak_profile_seed(profile, create=True)
    assert 10000 <= seed <= 99999
    assert (profile / ".cloakbrowser-seed").read_text() == f"{seed}\n"
    assert module.cloak_profile_seed(profile, create=True) == seed
    (profile / ".cloakbrowser-seed").write_text("garbage\n")
    assert module.cloak_profile_seed(profile, create=False) is None
    assert 10000 <= module.cloak_profile_seed(profile, create=True) <= 99999


def test_cloak_command_pins_profile_identity_and_drops_automation_tells(monkeypatch, tmp_path):
    module = load_launcher_module()
    root = install_cloak(tmp_path / "cache", "chromium-158.0.1.1-pro")
    monkeypatch.setenv("CLOAKBROWSER_CACHE_DIR", str(root))
    monkeypatch.delenv("CLOAKBROWSER_BINARY_PATH", raising=False)
    # A stale wrapper in the environment neither selects the binary nor skips the GPU probe.
    monkeypatch.setenv("CHROMIUM_TEST_CHROME", "/stale/wrapper")
    monkeypatch.setattr(module, "find_chrome_binary", lambda *_: pytest.fail("cloak must not resolve stock Chromium"))
    monkeypatch.setattr(module, "detect_nvk_device", lambda: "10de:1b82")
    profile = tmp_path / "profile"
    a = launch_args(browser_engine="cloak")
    command = module.build_command(a, 9223, profile)
    seed = (profile / ".cloakbrowser-seed").read_text().strip()
    assert command[:3] == [str(root / "chromium-158.0.1.1-pro/chrome"), f"--fingerprint={seed}",
                           "--fingerprint-platform=windows"]
    assert "--use-angle=vulkan" in command and "--use-gl=angle" in command
    assert "--enable-features=Vulkan,DefaultANGLEVulkan,VulkanFromANGLE" in command
    assert not set(module.CLOAK_STRIPPED_FLAGS) & set(command)
    assert a._browser_engine_info == {"name": "cloak", "build": "chromium-158.0.1.1-pro",
                                      "fingerprint_seed": "profile"}


def test_cloak_dry_run_writes_nothing_and_rejects_stock_binary(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.setenv("CLOAKBROWSER_CACHE_DIR", str(install_cloak(tmp_path / "cache", "chromium-158.0.1.1")))
    monkeypatch.delenv("CLOAKBROWSER_BINARY_PATH", raising=False)
    monkeypatch.setattr(module, "detect_nvk_device", lambda: None)
    profile = tmp_path / "profile"
    command = module.build_command(launch_args(browser_engine="cloak", dry_run=True), 9223, profile)
    assert "--fingerprint=new-profile-seed" in command and not profile.exists()
    with pytest.raises(SystemExit, match="cannot be combined"):
        module.build_command(launch_args(browser_engine="cloak", chrome_binary="/usr/bin/chromium"), 9223, profile)


def test_default_engine_stays_stock_chromium(monkeypatch):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    monkeypatch.setattr(module, "find_cloak_binary", lambda: pytest.fail("cloak is opt-in"))
    monkeypatch.setattr(module, "find_chrome_binary", lambda *_: "/usr/bin/chromium")
    monkeypatch.setattr(module, "detect_nvk_device", lambda: None)
    a = launch_args()
    command = module.build_command(a, 9223, Path("/profile"))
    assert command[0] == "/usr/bin/chromium" and "--enable-unsafe-swiftshader" in command
    assert not any(flag.startswith("--fingerprint") for flag in command)
    assert a._browser_engine_info == {"name": "chromium"}
    assert module.DEFAULT_BROWSER_ENGINE == "chromium"


def test_license_reaches_browser_env_from_cache_file_or_environment(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.setenv("CLOAKBROWSER_CACHE_DIR", str(tmp_path))
    monkeypatch.delenv("CLOAKBROWSER_LICENSE_KEY", raising=False)
    assert module.cloak_license_env() == {}
    (tmp_path / "license.key").write_text("cb_fixture\n")
    assert module.cloak_license_env() == {"CLOAKBROWSER_LICENSE_KEY": "cb_fixture"}
    monkeypatch.setenv("CLOAKBROWSER_LICENSE_KEY", "cb_env")
    assert module.cloak_license_env() == {"CLOAKBROWSER_LICENSE_KEY": "cb_env"}


# --- provisioner ---------------------------------------------------------

def browser_row(m, tmp_path, browser_id, *, state="running", engine=None, program="other"):
    # Fixture units are not real systemd units; treat them as holding a process
    # (each test loads a fresh provisioner module, so this does not leak).
    m.unit_dead = lambda unit: False
    c = m.db()
    launch = tmp_path / f"{browser_id}.launch.json"
    launch.write_text(json.dumps({"browser_engine": engine} if engine else {}))
    t = time.time()
    c.execute("insert into browsers values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (f"lease-{browser_id}", browser_id, program, "anon", "legacy-global", "holder-agent",
               "holder-run", "fixture", "unit-" + browser_id, str(tmp_path / browser_id), str(launch),
               state, 0, t, t, t))
    c.commit()
    return c


def test_seat_holders_count_live_cloak_browsers_only(monkeypatch, tmp_path):
    m = provisioner(monkeypatch, tmp_path)
    browser_row(m, tmp_path, "cloak-live", engine="cloak")
    browser_row(m, tmp_path, "cloak-stop-unverified", engine="cloak", state="stop-failed")
    browser_row(m, tmp_path, "cloak-stopped", engine="cloak", state="stopped")
    browser_row(m, tmp_path, "stock-live", engine="chromium")
    c = browser_row(m, tmp_path, "legacy-live")
    assert [h["browser_id"] for h in m.cloak_seat_holders(c)] == ["cloak-live", "cloak-stop-unverified"]
    assert [h["browser_id"] for h in m.cloak_seat_holders(c, exclude="cloak-live")] == ["cloak-stop-unverified"]


def test_unpublished_cloak_start_still_holds_the_seat(monkeypatch, tmp_path):
    """A start killed after dispatch leaves a starting row with no launch record."""
    m = provisioner(monkeypatch, tmp_path)
    c = browser_row(m, tmp_path, "crashed-cloak", state="starting")
    browser_row(m, tmp_path, "crashed-stock", state="starting")
    Path(tmp_path / "crashed-cloak.launch.json").unlink()
    Path(tmp_path / "crashed-stock.launch.json").unlink()
    m.save_metadata(c, "lease-crashed-cloak", {"browser_engine": "cloak"})
    assert [h["browser_id"] for h in m.cloak_seat_holders(c)] == ["crashed-cloak"]


def test_row_whose_unit_is_dead_frees_the_seat(monkeypatch, tmp_path):
    """A stuck starting/running row must not block the seat once its unit holds no process."""
    m = provisioner(monkeypatch, tmp_path)
    browser_row(m, tmp_path, "stuck-cloak", engine="cloak", state="starting")
    c = browser_row(m, tmp_path, "live-cloak", engine="cloak")
    monkeypatch.setattr(m, "unit_dead", lambda unit: unit == "unit-stuck-cloak")
    assert [h["browser_id"] for h in m.cloak_seat_holders(c)] == ["live-cloak"]


@pytest.fixture(autouse=True)
def cloak_install(monkeypatch, tmp_path):
    monkeypatch.setenv("CLOAKBROWSER_CACHE_DIR", str(install_cloak(tmp_path / "cloak-cache", "chromium-158.0.1.1")))
    monkeypatch.delenv("CLOAKBROWSER_BINARY_PATH", raising=False)


def test_second_cloak_request_queues_with_named_holder_before_any_lease(monkeypatch, tmp_path, capsys):
    m = provisioner(monkeypatch, tmp_path)
    browser_row(m, tmp_path, "cloak-live", engine="cloak")
    monkeypatch.setattr(m, "admission", lambda *_: {"status": "admitted"})
    monkeypatch.setattr(m, "lease", lambda *_: pytest.fail("a busy seat must not lease a profile"))
    monkeypatch.setattr(m, "select_display", lambda *_: pytest.fail("a busy seat must not take a display"))
    a = args()
    a.browser_engine = "cloak"
    with pytest.raises(SystemExit):
        m.start(a)
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "queued" and result["reason"] == "cloak-seat-busy"
    assert result["holders"][0]["browser_id"] == "cloak-live" and result["cloak_max_sessions"] == 1


def test_busy_seat_queues_before_stopping_the_slots_other_browser(monkeypatch, tmp_path, capsys):
    """Retiring a stock browser never frees a cloak seat, so the gate comes first."""
    m = provisioner(monkeypatch, tmp_path)
    from agents.test_browser_lease_recovery import record
    from browser_lifecycle import process_identity
    record(m, tmp_path, process_identity(os.getpid()))
    browser_row(m, tmp_path, "cloak-live", engine="cloak")
    monkeypatch.setattr(m, "cleanup_unused", lambda *_: [])
    monkeypatch.setattr(m, "admission", lambda *_: {"status": "admitted"})
    monkeypatch.setattr(m, "retire", lambda *_: pytest.fail("a busy seat must not stop another browser"))
    monkeypatch.setattr(m, "lease", lambda *_: pytest.fail("a busy seat must not lease a profile"))
    a = args()
    a.browser_engine = "cloak"
    with pytest.raises(SystemExit):
        m.start(a)
    result = json.loads(capsys.readouterr().out)
    assert result["reason"] == "cloak-seat-busy" and result["retryable"] is True
    assert [h["browser_id"] for h in result["holders"]] == ["cloak-live"]


def test_missing_install_fails_before_any_lease(monkeypatch, tmp_path, capsys):
    m = provisioner(monkeypatch, tmp_path)
    monkeypatch.setenv("CLOAKBROWSER_CACHE_DIR", str(tmp_path / "no-cloak"))
    monkeypatch.delenv("CLOAKBROWSER_BINARY_PATH", raising=False)
    monkeypatch.setattr(m, "admission", lambda *_: {"status": "admitted"})
    monkeypatch.setattr(m, "lease", lambda *_: pytest.fail("no lease without an install"))
    a = args()
    a.browser_engine = "cloak"
    with pytest.raises(SystemExit):
        m.start(a)
    result = json.loads(capsys.readouterr().out)
    assert result["reason"] == "cloak-not-installed" and "chromium-*/chrome" in result["detail"]


@pytest.mark.parametrize("engine,existing", [("chromium", "cloak"), ("cloak", "chromium")])
def test_seat_gate_ignores_other_engines(monkeypatch, tmp_path, capsys, engine, existing):
    m = provisioner(monkeypatch, tmp_path)
    browser_row(m, tmp_path, "live", engine=existing)
    from kasmvnc_session import KasmVNCSessionError

    def unavailable(*_):
        raise KasmVNCSessionError("fixture")
    monkeypatch.setattr(m, "admission", lambda *_: {"status": "admitted"})
    monkeypatch.setattr(m, "select_display", unavailable)
    monkeypatch.setattr(m, "lease", lambda *_: pytest.fail("display queue must not mutate lease"))
    a = args()
    a.browser_engine = engine
    with pytest.raises(SystemExit):
        m.start(a)
    assert json.loads(capsys.readouterr().out)["reason"] == "display-unavailable"


@pytest.mark.parametrize("recorded,requested,expected", [
    ({}, "chromium", None),
    ({}, "cloak", "browser-engine-mismatch"),
    ({"browser_engine": "cloak"}, "chromium", "browser-engine-mismatch"),
    ({"browser_engine": "cloak"}, "cloak", None),
    ({"launch_recipe": {"browser_engine": "cloak"}}, "chromium", "browser-engine-mismatch"),
])
def test_running_browser_never_satisfies_another_engine(monkeypatch, tmp_path, recorded, requested, expected):
    m = provisioner(monkeypatch, tmp_path)
    request = argparse.Namespace(browser_engine=requested, graphics_backend="auto", display_backend=None)
    assert m.backend_mismatch(recorded, request) == expected
    assert "--browser-engine" in m.BACKEND_NEXT


@pytest.mark.parametrize("version,engine,valid", [
    (1, None, True), (2, "cloak", True), (1, "cloak", False), (2, "chromium", False), (3, "cloak", False)])
def test_cloak_recipe_is_versioned_so_older_provisioners_refuse_it(monkeypatch, tmp_path, version, engine, valid):
    m = provisioner(monkeypatch, tmp_path)
    row = {"program": "task-owned", "account": "task-x", "auth_domain": "task", "profile_dir": "/p",
           "purpose": "fixture", "launch_file": str(tmp_path / "absent.json")}
    recipe = {"version": version, "program": "task-owned", "account": "task-x", "auth_domain": "task",
              "profile_dir": "/p", "instance_key": None, "instance_selection": None, "proxy": "none",
              "proxy_cert_mode": "none", "owner_pid": None, "legacy_profile": False, "purpose": "fixture",
              "physical_profile": [1, 2], "ttl_seconds": 30, "idle_seconds": 1, "min_ram_available_mib": 1,
              "min_swap_free_mib": 0, "memory_high": "1G", "memory_max": "2G", "proxy_ownership": "task",
              "graphics_backend": "auto", "driving_mode": "agent-driven", "headless": False,
              "single_policy": False, "proxy_server": None, "mitm_ca_cert": None, "ca_sha256": None}
    if engine:
        recipe["browser_engine"] = engine
    # instance_selection must be a known value for any recipe to be valid.
    recipe["instance_selection"] = "legacy"
    monkeypatch.setattr(m, "record_info", lambda _row: {"instance_key": None, "instance_selection": "legacy"})
    assert m.resume_recipe_valid(row, recipe) is valid


def test_refusing_browser_exit_code_survives_pipe_exec_and_names_the_reason(monkeypatch, tmp_path):
    """The launcher's real failure path: pipe-ready fails without a code, then browser-exit records it."""
    m = provisioner(monkeypatch, tmp_path)
    from browser_control import PipeBrowser
    from browser_lifecycle import StartupDiagnostics
    receipts = tmp_path / "receipts"
    monkeypatch.setenv("BROWSER_STARTUP_RECEIPT_DIR", str(receipts))
    fake = tmp_path / "chrome"
    fake.write_text("#!/bin/sh\nexit 76\n")
    fake.chmod(0o755)
    diag = StartupDiagnostics("launcher", receipts)
    diag.mark("spawn")
    bridge = PipeBrowser([str(fake)], diagnostics=diag, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with pytest.raises(Exception) as failure:
        bridge.serve(0, str(tmp_path / "c.sock"))
    diag.failed(failure.value, bridge.process.poll())
    bridge.close()
    diag.mark("browser-exit", "failed", failure.value, bridge.process.returncode)
    assert bridge.process.returncode == 76
    cloak = argparse.Namespace(browser_engine="cloak")
    assert m.cloak_startup_failure(cloak, receipts) == {"cloak_reason": "cloak-session-limit", "browser_exit_code": 76}
    assert m.cloak_startup_failure(argparse.Namespace(browser_engine="chromium"), receipts) == {}


@pytest.mark.parametrize("code,reason", [(77, "cloak-license-invalid"), (78, "cloak-license-unverified"),
                                         (79, "cloak-local-config")])
def test_other_license_exit_codes_are_named(monkeypatch, tmp_path, code, reason):
    m = provisioner(monkeypatch, tmp_path)
    from browser_lifecycle import StartupDiagnostics
    diag = StartupDiagnostics("launcher", tmp_path)
    with pytest.raises(ConnectionError):
        with diag.phase("pipe-ready"):
            raise ConnectionError("pipe closed")
    diag.mark("browser-exit", "failed", RuntimeError(), code)
    assert m.cloak_startup_failure(argparse.Namespace(browser_engine="cloak"), tmp_path)["cloak_reason"] == reason


def test_settle_window_reports_a_post_handshake_exit(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "CLOAK_SETTLE_SECONDS", 3)
    refusing = subprocess.Popen([sys.executable, "-c", "import time, sys; time.sleep(0.3); sys.exit(76)"])
    assert module.cloak_startup_exit(refusing, time.monotonic()) == 76
    monkeypatch.setattr(module, "CLOAK_SETTLE_SECONDS", 0.3)
    alive = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert module.cloak_startup_exit(alive, time.monotonic()) is None
    finally:
        alive.kill()
        alive.wait()


def test_unexplained_cloak_startup_failure_points_at_sandbox_prerequisite(monkeypatch, tmp_path):
    m = provisioner(monkeypatch, tmp_path)
    hint = m.cloak_startup_failure(argparse.Namespace(browser_engine="cloak"), None)
    assert "sandbox" in hint["cloak_next"] and "--browser-engine chromium" in hint["cloak_next"]


def test_request_forwards_engine_to_start(monkeypatch, tmp_path):
    m = provisioner(monkeypatch, tmp_path)
    seen = []

    class Done:
        returncode, stdout, stderr = 0, json.dumps({"status": "started"}), ""
    monkeypatch.setattr(m, "maintain", lambda *_: None)
    monkeypatch.setattr(m.subprocess, "run", lambda cmd, **_: seen.append(cmd) or Done())
    a = args()
    a.__dict__.update(browser_engine="cloak", wait_seconds=0, memory_high="1G", memory_max="2G", url=None,
                      display_backend=None, kasmvnc_display=None, kasmvnc_web_port=None)
    with pytest.raises(SystemExit):
        m.request(a)
    cmd = seen[0]
    assert cmd[cmd.index("--browser-engine") + 1] == "cloak"


def test_stock_receipt_warns_about_a_profile_with_cloak_identity(monkeypatch, tmp_path):
    m = provisioner(monkeypatch, tmp_path)
    assert m.launch_receipt({"profile_cloak_identity": True}, "/p")["profile_warning"] == "profile-has-cloak-identity"
    assert "profile_warning" not in m.launch_receipt({"profile_cloak_identity": True, "browser_engine": "cloak"}, "/p")
    assert "profile_warning" not in m.launch_receipt({}, "/p")


def test_unit_gets_install_paths_but_never_the_license_key(monkeypatch, tmp_path):
    source = (Path(__file__).resolve().parents[1] / "skills/chromium-test/scripts/browser_provisioner.py").read_text()
    forwarded = source.split('# systemd user managers do not inherit the requesting shell environment.')[1].split("):")[0]
    assert '"CLOAKBROWSER_CACHE_DIR"' in forwarded and '"CLOAKBROWSER_BINARY_PATH"' in forwarded
    assert "LICENSE" not in forwarded.replace("license key", "")


def test_skill_routes_cloak_as_opt_in_engine():
    skill = (Path(__file__).resolve().parents[1] / "skills/chromium-test/SKILL.md").read_text()
    assert "--browser-engine cloak" in skill
    assert "Environment repair only" not in skill
