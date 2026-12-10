"""Launcher record must name the proxy Chrome receives; dry-run only, no browser starts."""
import json
import sys

from agents.test_chromium_test_launcher import load_launcher_module


def test_dry_run_records_effective_proxy_not_route_default(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_PROXY_SERVER", raising=False)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "current_runtime", lambda: "hoster")
    monkeypatch.setattr(module, "load_runtime_route",
                        lambda _runtime: {"browser_proxy": "http://localhost:8080", "lane": "agent"})
    monkeypatch.setattr(sys, "argv", ["chromium_test.py", "demo", "smoke", "--dry-run", "--json",
                                      "--proxy-server", "http://127.0.0.1:8093", "--proxy-cert-mode", "none"])
    assert module.main() == 0
    record = json.loads(capsys.readouterr().out)
    assert record["runtime_route"] == {"browser_proxy": "http://127.0.0.1:8093", "lane": "agent"}


def test_route_table_resolves_from_installed_policy_skill(monkeypatch, tmp_path):
    monkeypatch.delenv("CHROMIUM_TEST_ROUTE_TABLE", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    module = load_launcher_module()
    assert module.DEFAULT_ROUTE_TABLE == tmp_path / ".claude/skills/proxy-routing-policy/data/proxy_routes.json"
