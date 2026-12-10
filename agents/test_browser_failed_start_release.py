"""Failed-start lease release regressions: temp canonical lease DB, fake units; no browser starts."""
import json

import pytest

from agents.test_browser_provisioner import load, start_args
from agents.test_browser_launch_failure_detail import BID, fake_start


def _registered_unreachable(monkeypatch, tmp_path, *, unit="new-unit"):
    from agents.test_browser_lease_recovery import provisioner, profiles
    import argparse
    m = provisioner(monkeypatch, tmp_path)
    got = profiles.cmd_acquire(argparse.Namespace(
        program="demo", account="anon", auth_domain=None, agent_id="agent", run_id="run",
        purpose="fixture", ttl_seconds=60, state_dir=str(m.STATE.parent), recover_profile=False,
        manager_id=m.manager_id()))
    lid = got["lease"]["lease_id"]
    monkeypatch.setattr(profiles, "local_cdp_version", lambda _: {"status": "unreachable"})
    reg = profiles.cmd_register_browser(argparse.Namespace(
        state_dir=str(m.STATE.parent), lease_id=lid, agent_id="agent", manager_id=m.manager_id(),
        cdp_url="http://127.0.0.1:9301", service_unit=unit))
    assert reg["status"] == "registered-unreachable"
    c = m.db()
    path = tmp_path / "launch.json"
    path.write_text(json.dumps({"cdp_url": "http://127.0.0.1:9301", "pid": 12345}))
    c.execute("INSERT INTO browsers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (lid, "new-id", "demo", "anon", "legacy-global", "agent", "run", "fixture",
               "new-unit", got["lease"]["profile_dir"], str(path), "starting", 0, 1, 1, 1))
    c.commit()
    monkeypatch.setattr(m, "stop_unit", lambda _: None)
    monkeypatch.setattr(m, "unit_active", lambda _: False)
    monkeypatch.setattr(m, "unit_inactive", lambda _: True)
    monkeypatch.setattr(m, "process_identity", lambda _: None)
    return m, c, lid, profiles


def test_unreachable_registration_is_released_once_its_unit_is_proven_stopped(monkeypatch, tmp_path):
    m, c, lid, profiles = _registered_unreachable(monkeypatch, tmp_path)
    assert m.failed_launch(c, lid, "new-unit")
    assert m.release_lease(c, lid, "agent", health=None)
    with profiles.connect(m.STATE.parent / "browser_profile_leases.sqlite") as leases:
        assert leases.execute("SELECT status FROM browser_profile_leases WHERE lease_id=?",
                              (lid,)).fetchone()[0] == "released"


def test_unreachable_registration_of_another_unit_still_refuses(monkeypatch, tmp_path):
    m, c, lid, profiles = _registered_unreachable(monkeypatch, tmp_path, unit="other-unit")
    assert m.failed_launch(c, lid, "new-unit")
    assert not m.release_lease(c, lid, "agent", health=None)


def test_auth_seed_unusable_record_fails_before_registration(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "LAUNCH_WAIT_SECONDS", 5)
    calls, released = fake_start(monkeypatch, m, tmp_path, unit_runs=lambda: True, exit_lines="")
    launch = tmp_path / "state" / (BID + ".launch.json")
    original = m.subprocess.run

    def run(command, **kwargs):
        result = original(command, **kwargs)
        if command[0] == "systemd-run":
            launch.write_text(json.dumps({"cdp_url": "http://127.0.0.1:9301",
                                          "auth_seed": {"status": "unusable", "error": "secret-path"}}))
        return result
    monkeypatch.setattr(m.subprocess, "run", run)
    monkeypatch.setattr(m, "lease", lambda args, action, *rest:
                        {"status": "leased", "lease": {"lease_id": "lease", "account_alias": "fixture",
                         "auth_domain": "default", "profile_dir": str(tmp_path / "profile")}}
                        if action == "acquire" else pytest.fail("must not register: " + action))
    with pytest.raises(SystemExit):
        m.start(start_args())
    out = capsys.readouterr().out
    result = json.loads(out)
    assert (result["status"], result["reason"]) == ("launch-failed", "auth-seed-unusable")
    assert "secret-path" not in out
    assert released and all(kw.get("health", "healthy") is None for kw in released)
