"""Expired manager leases with no live browser are reclaimed by recorded lease ID; temp DBs, fake units."""
import argparse
import time

import pytest

from agents.test_browser_lease_recovery import provisioner, profiles


def expired_manager_lease(m, *, age=3600):
    got = profiles.cmd_acquire(argparse.Namespace(
        program="demo", account="anon", auth_domain=None, agent_id="agent", run_id="run",
        purpose="fixture", ttl_seconds=60, state_dir=str(m.STATE.parent), recover_profile=False,
        manager_id=m.manager_id()))
    lid = got["lease"]["lease_id"]
    with profiles.connect(m.STATE.parent / "browser_profile_leases.sqlite") as leases:
        leases.execute("UPDATE browser_profile_leases SET expires_at=? WHERE lease_id=?", (time.time() - age, lid))
    return lid, got["lease"]["profile_dir"]


def status(m, lid):
    with profiles.connect(m.STATE.parent / "browser_profile_leases.sqlite") as leases:
        return leases.execute("SELECT status FROM browser_profile_leases WHERE lease_id=?", (lid,)).fetchone()[0]


def test_expired_unstarted_manager_lease_is_released(monkeypatch, tmp_path):
    m = provisioner(monkeypatch, tmp_path)
    lid, _ = expired_manager_lease(m)
    assert profiles.cmd_acquire(argparse.Namespace(
        program="demo", account="anon", auth_domain=None, agent_id="sibling", run_id="run",
        purpose="fixture", ttl_seconds=60, state_dir=str(m.STATE.parent), recover_profile=False,
        manager_id=m.manager_id()))["status"] != "leased"  # the stuck lease blocks a sibling today
    assert m.reclaim_unstarted_manager_leases(m.db()) == [lid]
    assert status(m, lid) == "released"


@pytest.mark.parametrize("blocker", ["fresh", "starting-row", "live-unit", "live-lock"])
def test_unproven_or_live_leases_are_kept(monkeypatch, tmp_path, blocker):
    m = provisioner(monkeypatch, tmp_path)
    lid, profile = expired_manager_lease(m, age=-600 if blocker == "fresh" else 3600)
    c = m.db()
    if blocker == "starting-row":
        c.execute("INSERT INTO browsers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (lid, "bid", "demo", "anon", "legacy-global", "agent", "run", "fixture", "browser-bid",
                   profile, str(tmp_path / "r.json"), "starting", 0, 1, 1, 1))
        c.commit()
    if blocker == "live-unit":
        with profiles.connect(m.STATE.parent / "browser_profile_leases.sqlite") as leases:
            leases.execute("UPDATE browser_profile_leases SET service_unit='browser-live' WHERE lease_id=?", (lid,))
        monkeypatch.setattr(m, "unit_active", lambda unit: unit == "browser-live")
    if blocker == "live-lock":
        from pathlib import Path
        import os, socket
        Path(profile).mkdir(parents=True, exist_ok=True)
        os.symlink(f"{socket.gethostname()}-{os.getpid()}", Path(profile) / "SingletonLock")
    assert m.reclaim_unstarted_manager_leases(c) == []
    assert status(m, lid) == "active"


def test_maintain_reclaims_and_reports_through_reap(monkeypatch, tmp_path):
    m = provisioner(monkeypatch, tmp_path)
    lid, _ = expired_manager_lease(m)
    args = argparse.Namespace()
    assert m.maintain(args) == 0
    assert args.leases_reclaimed == [lid] and status(m, lid) == "released"


def test_a_busy_canonical_store_does_not_end_maintain(monkeypatch, tmp_path):
    import sqlite3
    m = provisioner(monkeypatch, tmp_path)
    expired_manager_lease(m)

    def locked(*_a, **_k):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(m, "_reclaim_unstarted_manager_leases", locked)
    args = argparse.Namespace()
    assert m.maintain(args) == 0 and args.leases_reclaimed == []


def test_repaired_dead_row_gives_back_its_lease_and_proxy(monkeypatch, tmp_path):
    """A crash before registration: `running`, no process identity, lease lapsed, node restarted since."""
    import json
    import subprocess
    import browser_manager_row_repair as repair
    m = provisioner(monkeypatch, tmp_path)
    lid, profile = expired_manager_lease(m)
    receipt = m.STATE.parent / "bid.launch.json"
    receipt.write_text(json.dumps({"pid": 4242, "profile_dir": profile}))
    c = m.db()
    c.execute("INSERT INTO browsers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (lid, "bid", "demo", "anon", "legacy-global", "agent", "run", "fixture", "browser-bid",
               profile, str(receipt), "running", 0, 1, 1, 1))
    c.commit()
    quiet = "ActiveState=inactive\nLoadState=not-found\nMainPID=0\nControlGroup=\n"
    monkeypatch.setattr(subprocess, "run", lambda command, **_: subprocess.CompletedProcess(
        command, 3 if "is-active" in command else 0, "inactive\n" if "--value" in command else quiet, ""))
    row = lambda: c.execute("SELECT * FROM browsers").fetchone()
    assert m.maintain(argparse.Namespace()) == 0
    assert status(m, lid) == "active" and m.browser_blocks_proxy(c, row())

    plan = repair.run(m.STATE, "demo", "anon", probe=repair.runtime_quiescent)
    assert (plan["candidate_count"], plan["blocked"]) == (1, {})
    backup = tmp_path / "backup"
    backup.mkdir(mode=0o700)
    repair.run(m.STATE, "demo", "anon", apply=True, plan_hash=plan["plan_hash"], confirmed=True, backup_dir=backup)
    assert row()["state"] == "stopped" and not m.browser_blocks_proxy(c, row())
    args = argparse.Namespace()
    assert m.maintain(args) == 0 and args.leases_reclaimed == [lid]
    assert status(m, lid) == "released"
