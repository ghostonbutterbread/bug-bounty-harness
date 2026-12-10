"""Team attestation reason regressions: temp manager DB, fake units/adapter; no browser starts."""
import builtins
import json
import time

import pytest

from agents.test_task_proxy_reclaim import load


def fixture(monkeypatch, tmp_path):
    m = load(monkeypatch, tmp_path)
    launch = tmp_path / "rec.json"
    launch.write_text(json.dumps({"command": ["chrome", "--headless=new"], "control_mode": "pipe-fenced",
                                  "activity_tracking": True, "process_identity": {"pid": 7, "start": "s"},
                                  "unit_invocation": "inv", "cdp_url": "http://127.0.0.1:1/gen",
                                  "control_socket": str(tmp_path / "c.sock")}))
    c = m.db()
    c.execute("insert into browsers values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              ("lease", "bid", "demo", "fixture", "default", "boss", "run", "test", "browser-bid",
               str(tmp_path / "p"), str(launch), "running", 0, 1, 1, 1))
    c.commit()
    monkeypatch.setattr(m, "healthy", lambda _r: True)
    monkeypatch.setattr(m, "canonical_owner", lambda _r, **_k: True)
    monkeypatch.setattr(m, "unit_identity", lambda _u: "inv")
    monkeypatch.setattr(m, "process_identity", lambda _p: {"pid": 7, "start": "s"})
    import sqlite3
    with sqlite3.connect(m.STATE.parent / "browser_profile_leases.sqlite") as leases:
        leases.execute("create table browser_profile_leases (lease_id text, cdp_url text, expires_at real)")
        leases.execute("insert into browser_profile_leases values ('lease', 'http://127.0.0.1:1/gen', ?)",
                       (time.time() + 600,))
    return m, c


@pytest.mark.parametrize("break_it,reason", [
    (lambda m, mp: mp.setattr(m, "unit_identity", lambda _u: "other"), "unit-drift"),
    (lambda m, mp: mp.setattr(m, "process_identity", lambda _p: None), "process-drift"),
    (lambda m, mp: mp.setattr(m, "canonical_owner", lambda _r, **_k: False), "canonical-lease-unverified"),
    (lambda m, mp: mp.setattr("browser_control.activity_control",
                              lambda *_a, **_k: (_ for _ in ()).throw(ConnectionError("x"))), "control-socket-error"),
])
def test_attestation_names_its_failure(monkeypatch, tmp_path, break_it, reason):
    m, c = fixture(monkeypatch, tmp_path)
    break_it(m, monkeypatch)
    assert m._team_attestation(c, "lease")[3] == reason


def test_grant_and_consume_surface_the_reason(monkeypatch, tmp_path):
    m, c = fixture(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "unit_identity", lambda _u: "other")
    assert m.team_grant("lease", "boss", "run", "worker", "wrun") == {"status": "unavailable", "reason": "unit-drift"}
    assert m.team_grant("lease", "boss", "run", "boss", "run")["reason"] == "worker-must-differ-from-coordinator"
    assert m.team_consume(str(tmp_path / "nope.json"), "worker", "wrun") == {
        "status": "unavailable", "reason": "reference-not-granted-to-this-run"}


def test_missing_adapter_dependency_is_reported_as_such(monkeypatch, tmp_path):
    m, c = fixture(monkeypatch, tmp_path)
    real_import = builtins.__import__

    def no_control(name, *args, **kwargs):
        if name == "browser_control":
            raise ImportError("No module named 'aiohttp'")
        return real_import(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", no_control)
    assert m._team_attestation(c, "lease")[3] == "dependency-missing"
