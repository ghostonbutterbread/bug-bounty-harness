"""Read-only audit view regression: temp manager DB, fake units; nothing is stopped or released."""
import argparse
import json
import sqlite3
import time

import pytest

from agents.test_task_proxy_reclaim import load, proxy


def test_audit_is_read_only_and_flags_cross_run_drift(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, state="stopped")
    old = time.time() - 4 * 3600
    for lease_id, unit in (("headed", "browser-headed"), ("dead", "browser-dead")):
        launch = tmp_path / (lease_id + ".json")
        launch.write_text(json.dumps({"command": ["chrome"], "cdp_url": "http://127.0.0.1:9999/secret"}))
        c.execute("insert into browsers values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (lease_id, lease_id + "-id", "demo", "fixture", "default", "agent", "run", "test", unit,
                   str(tmp_path / lease_id), str(launch), "running", 0, old, old, old))
        m.save_metadata(c, lease_id, {"owner": {"pid": 1, "start": lease_id}})
    c.commit()
    c.close()
    units = {"browser-headed.service": "active", "browser-dead.service": "failed",
             "task-mitm-task-fixture.service": "inactive", "browser-stray.service": "active"}
    monkeypatch.setattr(m, "audit_units", lambda: units)
    monkeypatch.setattr(m, "port_open", lambda port: port == 8082)
    monkeypatch.setattr(m, "owner_state", lambda identity: "active" if identity else "unknown")
    def no_adapter(_row):
        raise ImportError("No module named 'aiohttp'")
    monkeypatch.setattr(m, "activity_snapshot", no_adapter)  # audit still answers
    for forbidden in ("stop_unit", "retire", "release_lease", "freeze_idle", "lease", "finish_proxy"):
        monkeypatch.setattr(m, forbidden, lambda *_a, **_k: pytest.fail("audit must not act"))
    before = (tmp_path / "state" / "manager.sqlite").read_bytes()
    with pytest.raises(SystemExit) as exc:
        m.audit(argparse.Namespace())
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "secret" not in out and "cdp_url" not in out and "run_id" not in out
    result = json.loads(out)
    assert (tmp_path / "state" / "manager.sqlite").read_bytes() == before
    by_id = {entry["lease_id"]: entry for entry in result["browsers"]}
    assert by_id["dead"]["unit"] == "browser-dead.service"
    assert "row-running-unit-dead" in by_id["dead"]["flags"]
    assert "idle-headed-live-owner" in by_id["headed"]["flags"]
    assert by_id["headed"]["canonical_lease"] == "missing"
    [task] = result["task_proxies"]
    assert {"reservation-retained", "foreign-listener"} <= set(task["flags"])
    assert result["orphan_units"] == [{"unit": "browser-stray.service", "active_state": "active"}]
    assert 8082 in result["task_port_pool"]["reserved"] and 8082 not in result["task_port_pool"]["free"]
    for wanted, count in (({"agent_id": "agent"}, 2), ({"agent_id": "other"}, 0), ({"run_id": "run"}, 2),
                          ({"program": "demo", "run_id": "elsewhere"}, 0)):
        with pytest.raises(SystemExit):
            m.audit(argparse.Namespace(**wanted))
        out = capsys.readouterr().out
        assert "run\"" not in out and len(json.loads(out)["browsers"]) == count


def test_release_status_and_touch_refuse_another_run(tmp_path, monkeypatch, capsys):
    m = load(monkeypatch, tmp_path)
    c = m.db()
    c.execute("insert into browsers values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              ("lease", "b", "demo", "fixture", "default", "agent", "run", "test", "browser-b", str(tmp_path),
               str(tmp_path / "launch.json"), "running", 0, 1, 1, 1))
    c.commit()
    c.close()
    monkeypatch.setattr(m, "fenced_stop_release", lambda *_a, **_k: pytest.fail("another run's browser"))
    for command in (m.release, m.status, m.touch):
        with pytest.raises(SystemExit) as exc:
            command(argparse.Namespace(lease_id="lease", agent_id="agent", run_id="other-run", work_state="active"))
        assert exc.value.code == 2 and json.loads(capsys.readouterr().out) == {"status": "not-owner"}


@pytest.mark.parametrize("run_id", [None, "run"])
def test_own_stopped_browser_says_how_it_ended(tmp_path, monkeypatch, capsys, run_id):
    m = load(monkeypatch, tmp_path)
    c = m.db()
    c.execute("insert into browsers values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              ("lease", "b", "demo", "fixture", "default", "agent", "run", "test", "browser-b", str(tmp_path),
               str(tmp_path / "launch.json"), "stopped", 0, 1, 1, 1))
    c.commit()
    c.close()
    monkeypatch.setattr(m, "fenced_stop_release", lambda *_a, **_k: pytest.fail("already stopped"))

    def answer(command, **values):
        with pytest.raises(SystemExit) as exc:
            command(argparse.Namespace(lease_id="lease", work_state="active", **values))
        assert exc.value.code == 2
        return json.loads(capsys.readouterr().out)

    commands = [m.release, m.status, m.touch] + ([m.control_url] if run_id else [])
    for command in commands:
        assert answer(command, agent_id="agent", run_id=run_id)["disposition"] is None  # no lease record
    with sqlite3.connect(m.STATE.parent / "browser_profile_leases.sqlite") as leases:
        leases.execute("create table browser_profile_leases (lease_id text, release_disposition text)")
        leases.execute("insert into browser_profile_leases values ('lease', 'cancelled')")
    for command in commands:
        mine = answer(command, agent_id="agent", run_id=run_id)
        assert (mine["status"], mine["browser_id"], mine["disposition"]) == ("already-stopped", "b", "cancelled")
        assert answer(command, agent_id="other", run_id=run_id) == {"status": "not-owner"}
        assert answer(command, agent_id="agent", run_id="other-run") == {"status": "not-owner"}
    assert answer(m.control_url, agent_id="agent", run_id="") == {"status": "not-owner"}


def test_release_run_needs_an_outcome_only_to_apply(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    seen = []
    monkeypatch.setattr(m, "release_run", seen.append)
    command = ["browser_provisioner.py", "release-run", "--agent-id", "a", "--run-id", "r"]
    monkeypatch.setattr(m.sys, "argv", command)
    m.main()
    assert len(seen) == 1 and not seen[0].apply
    monkeypatch.setattr(m.sys, "argv", [*command, "--apply"])
    with pytest.raises(SystemExit):
        m.main()
    assert len(seen) == 1 and "--apply needs --disposition" in capsys.readouterr().err
