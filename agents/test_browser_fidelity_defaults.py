"""Browser fidelity defaults: egress-matched TZ, no AutomationControlled, Patchright attach. No sites."""
import argparse
import io
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from agents.test_browser_lease_recovery import SCRIPTS, provisioner
from agents.test_chromium_test_launcher import load_launcher_module

sys.path.insert(0, str(SCRIPTS))
import egress_timezone  # noqa: E402


class FakeOpener:
    """Serves canned geo-IP answers per URL; an Exception value is raised."""

    def __init__(self, answers):
        self.answers = answers
        self.urls = []

    def open(self, request, timeout):
        self.urls.append(request.full_url)
        answer = self.answers[request.full_url]
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(json.dumps(answer).encode())


IPINFO, IPAPI = (url for _, url in egress_timezone.LOOKUPS)


def test_lookup_uses_first_source_that_names_a_real_zone():
    opener = FakeOpener({IPINFO: {"city": "Houston", "timezone": "America/Chicago"}, IPAPI: {}})
    assert egress_timezone.lookup(opener=opener) == {
        "status": "resolved", "zone": "America/Chicago", "source": "ipinfo.io", "city": "Houston"}
    assert opener.urls == [IPINFO]


def test_lookup_falls_back_and_rejects_non_zone_values():
    opener = FakeOpener({IPINFO: urllib.error.URLError("down"), IPAPI: {"timezone": "/etc/passwd"}})
    result = egress_timezone.lookup(opener=opener)
    assert result["status"] == "unavailable"
    assert "ipinfo.io: URLError" in result["reason"] and "ipapi.co: no valid timezone" in result["reason"]
    opener = FakeOpener({IPINFO: {"timezone": "Mars/Olympus"}, IPAPI: {"timezone": "America/Los_Angeles"}})
    assert egress_timezone.lookup(opener=opener)["zone"] == "America/Los_Angeles"


@pytest.mark.parametrize("value", ["", "UTC+5", "../zoneinfo/UTC", ":America/Chicago", None, 7])
def test_valid_zone_refuses_tz_rules_paths_and_junk(value):
    assert egress_timezone.valid_zone(value) is None


def test_resolve_modes_and_remote_proxy_never_guess():
    calls = []
    lookup = lambda: calls.append(1) or {"status": "resolved", "zone": "America/Chicago", "source": "ipinfo.io"}
    assert egress_timezone.resolve("system", None, lookup)["status"] == "system"
    assert egress_timezone.resolve("Europe/Berlin", None, lookup)["zone"] == "Europe/Berlin"
    assert egress_timezone.resolve("auto", "http://203.0.113.9:3128", lookup)["status"] == "system"
    assert calls == []
    for local in (None, "http://127.0.0.1:8086", "localhost:8090", "http://[::1]:8091"):
        assert egress_timezone.resolve("auto", local, lookup)["zone"] == "America/Chicago"
    assert len(calls) == 4
    with pytest.raises(ValueError):
        egress_timezone.resolve("Not/AZone", None, lookup)


def launch_args(**overrides):
    values = dict(chrome_binary=None, headless=False, no_proxy=False, proxy_server=None,
                  remote_allow_origins="*", url=None, dry_run=False, graphics_backend="external")
    values.update(overrides)
    return argparse.Namespace(**values)


def test_stock_launch_disables_automation_controlled_and_cloak_does_not(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/chrome")
    command = module.build_command(launch_args(), 9223, tmp_path / "profile")
    assert command.count("--disable-blink-features=AutomationControlled") == 1
    assert not any(flag.startswith("--disable-blink-features=") and "Automation" not in flag for flag in command)
    monkeypatch.setattr(module, "find_cloak_binary", lambda: "/cloak/chrome")
    cloak = module.build_command(launch_args(browser_engine="cloak", dry_run=True), 9223, tmp_path / "profile")
    assert not any(flag.startswith("--disable-blink-features") for flag in cloak)


def test_browser_timezone_env_resolves_once_and_follows_mode(monkeypatch):
    module = load_launcher_module()
    calls = []
    monkeypatch.setattr(module.egress_timezone, "lookup",
                        lambda: calls.append(1) or {"status": "resolved", "zone": "America/Chicago",
                                                    "source": "ipinfo.io", "city": "Houston"})
    args = launch_args(timezone="auto", proxy_server="http://127.0.0.1:8086")
    assert module.browser_timezone_env(args) == {"TZ": "America/Chicago"}
    assert module.browser_timezone_env(args) == {"TZ": "America/Chicago"}
    assert calls == [1] and args._timezone["city"] == "Houston"
    assert module.browser_timezone_env(launch_args(timezone="system")) == {}
    assert module.browser_timezone_env(launch_args(timezone="Asia/Tokyo")) == {"TZ": "Asia/Tokyo"}
    assert module.browser_timezone_env(launch_args(timezone="auto", proxy_server="http://198.51.100.4:8080")) == {}
    assert calls == [1]


def test_timezone_mode_falls_back_to_environment_and_rejects_junk(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setenv("CHROMIUM_TEST_TIMEZONE", "America/Denver")
    assert module.browser_timezone_env(launch_args()) == {"TZ": "America/Denver"}
    assert module.timezone_mode("auto") == "auto"
    with pytest.raises(argparse.ArgumentTypeError):
        module.timezone_mode("UTC+5")


def test_attach_driver_defaults_to_patchright_and_falls_back_loudly(monkeypatch, tmp_path, capsys):
    manager = provisioner(monkeypatch, tmp_path)
    pytest.importorskip("patchright")
    assert manager.attach_driver().__module__.startswith("patchright.")
    assert manager.attach_driver("playwright").__module__.startswith("playwright.")
    with pytest.raises(ValueError):
        manager.attach_driver("selenium")
    monkeypatch.setitem(sys.modules, "patchright.sync_api", None)
    assert manager.attach_driver().__module__.startswith("playwright.")
    assert "patchright is not installed" in capsys.readouterr().err


class FakeBrowser:
    def __init__(self, url):
        self.url, self.closed = url, False

    def close(self):
        self.closed = True


def fake_driver(seen):
    class Chromium:
        def connect_over_cdp(self, url):
            seen.append(FakeBrowser(url))
            return seen[-1]

    class Driver:
        chromium = Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False
    return lambda: Driver()


def test_attach_disconnects_on_exit_and_on_error(monkeypatch, tmp_path):
    manager = provisioner(monkeypatch, tmp_path)
    seen, drivers = [], []
    monkeypatch.setattr(manager, "attach_driver",
                        lambda driver="patchright": drivers.append(driver) or fake_driver(seen))
    with manager.attach("http://127.0.0.1:9333/devtools/browser/gen") as browser:
        assert browser.url.endswith("/gen") and not browser.closed
    assert seen[-1].closed and drivers == ["patchright"]
    with pytest.raises(RuntimeError):
        with manager.attach("http://127.0.0.1:9333/x", driver="playwright"):
            raise RuntimeError("boom")
    assert seen[-1].closed and drivers == ["patchright", "playwright"]


@pytest.mark.skipif(os.environ.get("BBH_LOCAL_BROWSER_SMOKE") != "1", reason="opt-in isolated local Chrome")
def test_real_attach_reads_page_globals_and_leaves_browser_running(tmp_path):
    pytest.importorskip("patchright")
    from browser_provisioner import attach
    chrome = load_launcher_module().find_chrome_binary(None)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    proc = subprocess.Popen([chrome, "--headless=new", f"--remote-debugging-port={port}",
                             f"--user-data-dir={tmp_path / 'profile'}", "--no-first-run", "about:blank"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        url = f"http://127.0.0.1:{port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(url + "/json/version", timeout=1)
                break
            except OSError:
                time.sleep(0.1)
        with attach(url) as browser:
            page = browser.contexts[0].pages[0]
            page.set_content("<div id=x>dom</div><script>window.marker = 7</script>")
            assert page.evaluate("document.getElementById('x').textContent") == "dom"
            assert page.evaluate("window.marker") == 7
            assert page.locator("#x").evaluate("el => el.textContent + window.marker") == "dom7"
            assert page.evaluate("typeof window.marker", isolated_context=True) == "undefined"
        assert proc.poll() is None
        urllib.request.urlopen(url + "/json/version", timeout=2)
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_patchright_methods_default_to_main_world_once(monkeypatch, tmp_path):
    manager = provisioner(monkeypatch, tmp_path)

    class Page:
        def evaluate(self, expression, arg=None, *, isolated_context=True):
            return isolated_context

    api = type(sys)("fake_patchright_api")
    api.Page = Page
    manager._patchright_main_world_default(api)
    manager._patchright_main_world_default(api)
    assert Page().evaluate("1") is False
    assert Page().evaluate("1", isolated_context=True) is True
    assert Page.evaluate.__wrapped__.__name__ == "evaluate" and not hasattr(Page.evaluate.__wrapped__, "__wrapped__")


def test_real_patchright_api_exposes_every_patched_method(monkeypatch, tmp_path):
    manager = provisioner(monkeypatch, tmp_path)
    api = pytest.importorskip("patchright.sync_api")
    import inspect
    for class_name, name in manager.PATCHRIGHT_WORLD_METHODS:
        method = getattr(getattr(api, class_name), name)
        original = getattr(method, "__wrapped__", method)
        assert inspect.signature(original).parameters["isolated_context"].default is True, (class_name, name)


@pytest.mark.parametrize("version,accepted", [
    ("Google Chrome 159.0.8154.58 \n", True),
    ("Google Chrome for Testing 150.0.7871.24 \n", False),
    ("Chromium 148.0.7778.0\n", False),
    ("", False),
])
def test_branded_chrome_is_confirmed_by_its_version_string(monkeypatch, version, accepted):
    module = load_launcher_module()
    monkeypatch.setattr(module.shutil, "which", lambda name: "/usr/bin/google-chrome-stable"
                        if name == "google-chrome-stable" else None)
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: argparse.Namespace(stdout=version))
    assert module.find_branded_chrome() == ("/usr/bin/google-chrome-stable" if accepted else None)


def test_branded_chrome_absent_is_none(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module.shutil, "which", lambda name: None)
    assert module.find_branded_chrome() is None


def test_binary_preference_branded_then_playwright_with_explicit_overrides(monkeypatch):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    monkeypatch.setattr(module, "find_branded_chrome", lambda: "/usr/bin/google-chrome-stable")
    monkeypatch.setattr(module, "find_playwright_chromium_binary", lambda: "/pw/chrome")
    assert module.find_chrome_binary() == "/usr/bin/google-chrome-stable"
    monkeypatch.setattr(module, "find_branded_chrome", lambda: None)
    assert module.find_chrome_binary() == "/pw/chrome"
    monkeypatch.setattr(module, "find_branded_chrome", lambda: pytest.fail("override must win"))
    monkeypatch.setenv("CHROMIUM_TEST_CHROME", "/bin/sh")
    assert module.find_chrome_binary() == "/bin/sh"


def test_extension_requests_use_playwright_chromium_not_branded(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    monkeypatch.setattr(module, "find_branded_chrome", lambda: "/usr/bin/google-chrome-stable")
    monkeypatch.setattr(module, "find_playwright_chromium_binary", lambda: "/pw/chrome")
    plain = module.build_command(launch_args(), 9223, tmp_path / "p")
    assert plain[0] == "/usr/bin/google-chrome-stable"
    ext = launch_args()
    ext._load_extensions = [{"path": str(tmp_path / "ext")}]
    assert module.build_command(ext, 9223, tmp_path / "p")[0] == "/pw/chrome"
