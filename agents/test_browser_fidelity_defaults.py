"""Browser fidelity defaults: egress-matched TZ, no AutomationControlled, Patchright attach. No sites."""
import argparse
import io
import json
import sys
import urllib.error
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
