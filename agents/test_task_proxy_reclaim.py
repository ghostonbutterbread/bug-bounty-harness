"""Offline task-proxy reclaim regressions: temp manager DB, fake units, no systemd or sockets."""
import argparse
import importlib.util
import json
import sys
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "skills/chromium-test/scripts/browser_provisioner.py"


def load(monkeypatch, tmp_path):
    monkeypatch.setenv("BROWSER_PROVISIONER_STATE", str(tmp_path / "state" / "manager.sqlite"))
    monkeypatch.setenv("HARNESS_BOUNTY_ARTIFACT_ROOT", str(tmp_path / "artifacts"))
    spec = importlib.util.spec_from_file_location("reclaim_provisioner", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ids():
    return argparse.Namespace(agent_id="agent", run_id="run")


def proxy(m, root, *, state="running", live_age=8 * 86400, updated_age=None, owner=None,
          lifecycle_owner=None, runtime=None):
    c = m.db()
    directory = root / "task-proxies" / "task-fixture"
    (directory / "mitmproxy").mkdir(parents=True)
    stamp = time.time()
    c.execute("insert into task_proxies(agent_id,run_id,program,account,purpose,lane,port,unit,run_dir,state,"
              "updated,owner,lifecycle_owner,live_at,runtime,invocation,admitted) "
              "values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              ("agent", "run", "demo", "fixture", "test", "task-fixture", 8082, "task-mitm-task-fixture",
               str(directory), state, stamp - (live_age if updated_age is None else updated_age),
               json.dumps(owner) if owner else None,
               json.dumps(lifecycle_owner) if lifecycle_owner else None,
               stamp - live_age, json.dumps(runtime) if runtime else None, "owned", 1))
    c.execute("insert or replace into proxy_attempts values('agent','run','task-fixture','running')")
    c.commit()
    Path(m.proxy_metadata(m.proxy_row(c, ids()))["flow_file"]).write_bytes(b"fixture")
    old = time.time() - 9000
    import os
    os.utime(m.proxy_metadata(m.proxy_row(c, ids()))["flow_file"], (old, old))
    return c


def quiet_host(monkeypatch, m, *, unit="dead", listener=False, indexed=True):
    """Fake systemd/socket answers for one recorded unit; record every stop."""
    monkeypatch.setattr(m, "maintain", lambda _: None)
    monkeypatch.setattr(m, "cleanup_unused", lambda _: [])
    stops = []
    monkeypatch.setattr(m, "unit_active", lambda _: unit == "active" and not stops)
    monkeypatch.setattr(m, "unit_inactive", lambda _: unit == "dead" or bool(stops))
    monkeypatch.setattr(m, "unit_identity", lambda _: "owned")
    monkeypatch.setattr(m, "stop_unit", lambda name: stops.append(name))
    monkeypatch.setattr(m, "port_open", lambda _: listener)
    monkeypatch.setattr(m, "replay_clients_absent", lambda _: not listener)
    monkeypatch.setattr(m, "remove_matching_ca", lambda *_a, **_k: None)
    monkeypatch.setattr(m, "mitm_runtime", lambda: ("/fixture/mitmdump", sys.executable))
    commands = []

    def run(cmd, **_kwargs):
        commands.append(cmd)
        if indexed:
            return argparse.Namespace(returncode=0, stdout='{"status":"indexed"}', stderr="")
        return argparse.Namespace(returncode=1, stdout="",
                                  stderr="Traceback\nmitmproxy.exceptions.FlowReadException: "
                                         "8.1.1 cannot read files with flow format version 21.")
    monkeypatch.setattr(m.subprocess, "run", run)
    return stops, commands


def reap(m, capsys):
    with pytest.raises(SystemExit) as exc:
        m.reap(argparse.Namespace())
    assert exc.value.code == 0
    return json.loads(capsys.readouterr().out)


def test_failed_finish_does_not_reset_the_ownerless_reclaim_clock(monkeypatch, tmp_path, capsys):
    """A stopped row whose last finish failed a minute ago is still reclaimed by its start age."""
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, state="stopped", updated_age=60)
    quiet_host(monkeypatch, m)
    result = reap(m, capsys)
    assert result["proxy_recovered"] == [["agent", "run"]]
    assert m.proxy_row(c, ids()) is None


def test_young_ownerless_dead_lane_waits_for_the_floor(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, live_age=3 * 3600)
    stops, _ = quiet_host(monkeypatch, m)
    result = reap(m, capsys)
    assert result["proxy_blocked"] == {"task-owner-unrecorded": 1}
    assert m.proxy_row(c, ids())["state"] == "running" and stops == []


def test_foreign_listener_on_a_dead_units_port_does_not_pin_the_reservation(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, state="stopped")
    quiet_host(monkeypatch, m, listener=True)
    result = reap(m, capsys)
    assert result["proxy_recovered"] == [["agent", "run"]]
    assert m.proxy_row(c, ids()) is None


def test_listener_with_unproven_unit_state_still_retains(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path)
    quiet_host(monkeypatch, m, listener=True)
    monkeypatch.setattr(m, "unit_inactive", lambda _: False)  # systemd state unknown
    with pytest.raises(SystemExit) as exc:
        m.task_proxy_finish(ids())
    assert exc.value.code == 2
    assert json.loads(capsys.readouterr().out)["status"] == "proxy-stop-failed"
    assert m.proxy_row(c, ids())["state"] == "stop-failed"


def test_orphan_index_failure_releases_port_and_keeps_capture(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, state="stopped")
    flow = Path(m.proxy_metadata(m.proxy_row(c, ids()))["flow_file"])
    quiet_host(monkeypatch, m, indexed=False)
    result = reap(m, capsys)
    assert result["proxy_recovered"] == []
    assert result["proxy_unindexed"] == [{"agent_id": "agent", "run_id": "run", "lane": "task-fixture",
                                          "flow_file": str(flow), "category": "flow-format-unsupported"}]
    assert "cannot read" not in json.dumps(result)
    assert m.proxy_row(c, ids()) is None and flow.read_bytes() == b"fixture"
    with pytest.raises(SystemExit) as exc:
        m.task_proxy_finish(ids())
    assert exc.value.code == 0
    assert json.loads(capsys.readouterr().out)["status"] == "unindexed"


def test_owner_finish_index_failure_still_retains_with_category(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path)
    quiet_host(monkeypatch, m, indexed=False)
    with pytest.raises(SystemExit) as exc:
        m.task_proxy_finish(ids())
    assert exc.value.code == 2
    result = json.loads(capsys.readouterr().out)
    assert (result["status"], result["category"], result["reader"]) == (
        "proxy-index-failed", "flow-format-unsupported", "path")
    assert m.proxy_row(c, ids())["state"] == "stopped"


def test_finish_indexes_with_the_recorded_writer_not_path(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    writer = tmp_path / "venv-mitmdump"
    writer.write_text("#!" + sys.executable + "\n")
    c = proxy(m, tmp_path, runtime=[str(writer), sys.executable])
    _, commands = quiet_host(monkeypatch, m)
    monkeypatch.setattr(m, "mitm_runtime", lambda: pytest.fail("PATH must not choose the reader"))
    with pytest.raises(SystemExit) as exc:
        m.task_proxy_finish(ids())
    assert exc.value.code == 0
    assert commands[-1][0] == sys.executable and "-s" not in commands[-1][:2]
    assert m.proxy_row(c, ids()) is None


def test_terminal_lifecycle_owner_reclaims_a_live_quiet_lane(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, live_age=3 * 3600, lifecycle_owner={"pid": 4242, "start": "1"})
    stops, _ = quiet_host(monkeypatch, m, unit="active")
    monkeypatch.setattr(m, "owner_state", lambda identity: "terminal" if identity == {"pid": 4242, "start": "1"} else "active")
    result = reap(m, capsys)
    assert result["proxy_recovered"] == [["agent", "run"]]
    assert stops == ["task-mitm-task-fixture"] and m.proxy_row(c, ids()) is None


def test_live_lifecycle_owner_keeps_its_lane(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, live_age=3 * 3600, lifecycle_owner={"pid": 4242, "start": "1"})
    stops, _ = quiet_host(monkeypatch, m, unit="active")
    monkeypatch.setattr(m, "owner_state", lambda _identity: "active")
    result = reap(m, capsys)
    assert result["proxy_blocked"] == {"task-owner-not-terminal": 1}
    assert stops == [] and m.proxy_row(c, ids())["state"] == "running"


def test_start_records_reap_evidence_but_reuse_matching_is_unchanged(monkeypatch, tmp_path):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "port_open", lambda _: False)
    monkeypatch.setattr(m, "unit_active", lambda _: True)
    monkeypatch.setattr(m, "unit_identity", lambda _: "fixture")
    monkeypatch.setattr(m, "proxy_ready", lambda _: True)
    monkeypatch.setattr(m, "mitm_runtime", lambda: ("/fixture/mitmdump", "/fixture/python"))
    monkeypatch.setattr(m, "_capture_local_private_path", lambda _: True)
    monkeypatch.setattr(m, "select_task_capture", lambda program, lane, root, state: (root / "flows.mitm", {"fixture": 1}))
    monkeypatch.setattr(m, "verify_task_capture", lambda _row: None)
    monkeypatch.setattr(m.subprocess, "run", lambda *_a, **_k: argparse.Namespace(returncode=0, stdout="", stderr=""))
    args = argparse.Namespace(agent_id="agent", run_id="run", program="demo", account="fixture",
                              purpose="test", _lifecycle_owner={"pid": 4242, "start": "1"})
    row, created = m.start_proxy(m.db(), args)
    assert created and row["owner"] is None
    assert json.loads(row["lifecycle_owner"]) == {"pid": 4242, "start": "1"}
    assert json.loads(row["runtime"]) == ["/fixture/mitmdump", "/fixture/python"]
    assert row["live_at"] is not None
    again, created = m.start_proxy(m.db(), args)  # same task, no --owner-pid: still reusable
    assert not created and again["lane"] == row["lane"]



def test_task_allocator_skips_active_standalone_lease_ports(monkeypatch, tmp_path):
    m = load(monkeypatch, tmp_path)
    store = tmp_path / "proxy_store.sqlite"
    import sqlite3
    with sqlite3.connect(store) as conn:
        conn.execute("create table proxy_leases (proxy_port integer, status text, expires_at real)")
        conn.execute("insert into proxy_leases values (8081, 'active', ?)", (time.time() + 3600,))
        conn.execute("insert into proxy_leases values (8082, 'active', 1)")  # expired: not a reservation
    monkeypatch.setattr(m, "DEFAULT_STORE", store)
    monkeypatch.setattr(m, "port_open", lambda _: False)
    monkeypatch.setattr(m, "unit_active", lambda _: True)
    monkeypatch.setattr(m, "unit_identity", lambda _: "fixture")
    monkeypatch.setattr(m, "proxy_ready", lambda _: True)
    monkeypatch.setattr(m, "mitm_runtime", lambda: ("/fixture/mitmdump", "/fixture/python"))
    monkeypatch.setattr(m, "_capture_local_private_path", lambda _: True)
    monkeypatch.setattr(m, "select_task_capture", lambda program, lane, root, state: (root / "flows.mitm", {"fixture": 1}))
    monkeypatch.setattr(m, "verify_task_capture", lambda _row: None)
    monkeypatch.setattr(m.subprocess, "run", lambda *_a, **_k: argparse.Namespace(returncode=0, stdout="", stderr=""))
    args = argparse.Namespace(agent_id="agent", run_id="run", program="demo", account="fixture", purpose="test")
    row, created = m.start_proxy(m.db(), args)
    assert created and row["port"] == 8082


def recover(m, capsys, code):
    with pytest.raises(SystemExit) as exc:
        m.task_proxy_recover(argparse.Namespace(agent_id="agent", run_id="run", expected_lane="task-fixture"))
    assert exc.value.code == code
    return json.loads(capsys.readouterr().out)


def test_lane_dir_gone_with_its_capture_releases_as_capture_lost(monkeypatch, tmp_path, capsys):
    """CA key and capture both lived in the vanished lane dir: nothing to protect, so release."""
    import shutil
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, state="stopped")
    quiet_host(monkeypatch, m)
    monkeypatch.setattr(m, "remove_matching_ca", lambda *_a, **_k: pytest.fail("no CA left to match"))
    shutil.rmtree(tmp_path / "task-proxies" / "task-fixture")
    assert recover(m, capsys, 0) == {"status": "capture-lost", "lane": "task-fixture", "reservation": "released"}
    assert m.proxy_row(c, ids()) is None
    # A later finish for the same run reports the recorded terminal outcome.
    assert recover(m, capsys, 0)["status"] == "capture-lost"


def test_lane_dir_gone_with_capture_elsewhere_still_indexes_it(monkeypatch, tmp_path, capsys):
    """A capture kept outside the lane dir survives; skip only the moot CA cleanup and index it."""
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, state="stopped")
    lane = tmp_path / "task-proxies" / "task-fixture"
    elsewhere = tmp_path / "mount" / "flows.mitm"
    elsewhere.parent.mkdir()
    (lane / "flows.mitm").rename(elsewhere)
    elsewhere.chmod(0o600)
    import os
    d, f = os.stat(elsewhere.parent), os.stat(elsewhere)
    identity = json.dumps({"directory": [d.st_dev, d.st_ino], "file": [f.st_dev, f.st_ino]})
    c.execute("update task_proxies set flow_path=?, capture_identity=? where lane='task-fixture'",
              (str(elsewhere), identity))
    c.commit()
    (lane / "mitmproxy").rmdir(); lane.rmdir()
    # The released browser's profile still exists and still lists the old CA.
    c.execute("insert into browsers(lease_id,browser_id,program,account,agent_id,run_id,purpose,unit,profile_dir,"
              "launch_file,state,tab_count,last_activity,created,updated,auth_domain) "
              "values('lease','browser','demo','fixture','agent','run','test','browser-unit',?,'',"
              "'stopped',0,0,0,0,'')", (str(tmp_path / "profile"),))
    c.commit()
    _, commands = quiet_host(monkeypatch, m)
    monkeypatch.setattr(m, "remove_matching_ca", lambda *_a, **_k: pytest.fail("no CA left to match"))
    monkeypatch.setattr(m, "verify_task_capture", lambda _row: None)
    result = recover(m, capsys, 0)
    assert result["status"] == "finished" and result["indexed"] is True
    assert commands and str(elsewhere) in commands[-1]
    assert m.proxy_row(c, ids()) is None


def test_missing_capture_with_lane_dir_present_still_retains(monkeypatch, tmp_path, capsys):
    """Only a vanished lane dir proves the loss; a capture missing beside a live dir stays retained."""
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path, state="stopped")
    flow = Path(m.proxy_metadata(m.proxy_row(c, ids()))["flow_file"])
    c.execute("update task_proxies set flow_path=? where lane='task-fixture'", (str(flow),))
    c.commit()
    flow.unlink()
    quiet_host(monkeypatch, m)
    result = recover(m, capsys, 2)
    assert (result["status"], result["reservation"]) == ("proxy-capture-unavailable", "retained")
    assert m.proxy_row(c, ids()) is not None
