"""Owner-gated control-url regressions: temp manager/canonical DBs, fake unit identity; no browser starts."""
import contextlib
import json
import sqlite3
import sys

import pytest

from agents.test_task_proxy_reclaim import load

URL = "http://127.0.0.1:9333/devtools/browser/generation"
OWNER = {"pid": 4242, "start": "1"}


def fixture(monkeypatch, tmp_path, *, canonical_url=URL):
    m = load(monkeypatch, tmp_path)
    launch = tmp_path / "rec.json"
    launch.write_text(json.dumps({"cdp_url": URL, "unit_invocation": "inv"}))
    c = m.db()
    c.execute("insert into browsers values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              ("lease", "bid", "demo", "fixture", "default", "agent", "run", "test", "browser-bid",
               str(tmp_path / "p"), str(launch), "running", 0, 1, 1, 1))
    m.save_metadata(c, "lease", {"owner": OWNER, "owner_source": "agent-ancestor"})
    c.commit()
    with sqlite3.connect(m.STATE.parent / "browser_profile_leases.sqlite") as leases:
        leases.execute("create table browser_profile_leases (lease_id text, cdp_url text)")
        leases.execute("insert into browser_profile_leases values ('lease', ?)", (canonical_url,))
    monkeypatch.setattr(m, "canonical_owner", lambda row, **_k: True)
    monkeypatch.setattr(m, "unit_active", lambda _u: True)
    monkeypatch.setattr(m, "unit_identity", lambda _u: "inv")
    monkeypatch.setattr(m, "healthy", lambda _r: True)
    monkeypatch.setattr(m, "agent_supervisor_identity", lambda: OWNER)
    return m, c


def call(monkeypatch, m, capsys, **overrides):
    args = dict(lease_id="lease", agent_id="agent", run_id="run") | overrides
    monkeypatch.setattr(sys, "argv", ["browser_provisioner.py", "control-url",
                                      *sum((["--" + k.replace("_", "-"), str(v)] for k, v in args.items()), [])])
    with pytest.raises(SystemExit) as exc:
        m.main()
    return exc.value.code, json.loads(capsys.readouterr().out)


def test_owner_gets_its_own_generation(monkeypatch, tmp_path, capsys):
    m, _ = fixture(monkeypatch, tmp_path)
    code, result = call(monkeypatch, m, capsys)
    assert code == 0 and result["cdp_url"] == URL
    assert "attach(cdp_url)" in result["attach"] and "isolated_context=True" in result["attach"]


def test_other_run_is_not_owner(monkeypatch, tmp_path, capsys):
    m, _ = fixture(monkeypatch, tmp_path)
    assert call(monkeypatch, m, capsys, run_id="other-run") == (2, {"status": "not-owner"})


def test_team_grant_holds_control(monkeypatch, tmp_path, capsys):
    """During a grant the record carries the worker's generation; never hand it to the coordinator."""
    m, c = fixture(monkeypatch, tmp_path)
    c.execute("insert into team_grants values ('lease','g','worker','wrun','/ref','gen','{}',0)")
    c.commit()
    code, result = call(monkeypatch, m, capsys)
    assert code == 2 and result["reason"] == "handoff-outstanding" and "cdp_url" not in result


def test_pending_team_handoff_holds_control(monkeypatch, tmp_path, capsys):
    m, c = fixture(monkeypatch, tmp_path)
    c.execute("insert into team_pending values ('lease', ?)", (json.dumps({"kind": "grant"}),))
    c.commit()
    code, result = call(monkeypatch, m, capsys)
    assert code == 2 and result["reason"] == "handoff-outstanding"


def test_pending_idle_claim_transfer_holds_control(monkeypatch, tmp_path, capsys):
    """An idle claim rotates control before the lease moves; the old owner must not read the new URL."""
    m, c = fixture(monkeypatch, tmp_path)
    m.save_metadata(c, "lease", {"owner": OWNER, "pending_transfer": {"agent_id": "claimant"}})
    c.commit()
    code, result = call(monkeypatch, m, capsys)
    assert code == 2 and result["reason"] == "handoff-outstanding" and "cdp_url" not in result


def test_canonical_generation_must_match_the_record(monkeypatch, tmp_path, capsys):
    m, _ = fixture(monkeypatch, tmp_path, canonical_url="http://127.0.0.1:9333/devtools/browser/rotated")
    code, result = call(monkeypatch, m, capsys)
    assert code == 2 and result["status"] == "control-unverified" and "cdp_url" not in result


def test_replaced_unit_generation_is_unverified(monkeypatch, tmp_path, capsys):
    m, _ = fixture(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "unit_identity", lambda _u: "replaced")
    assert call(monkeypatch, m, capsys)[1]["status"] == "control-unverified"


def test_recorded_owner_process_must_match_the_caller(monkeypatch, tmp_path, capsys):
    m, _ = fixture(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "agent_supervisor_identity", lambda: {"pid": 9, "start": "other"})
    code, result = call(monkeypatch, m, capsys)
    assert code == 2 and result["reason"] == "owner-process-mismatch"
    monkeypatch.setattr(m, "process_identity", lambda pid: OWNER if pid == 4242 else None)
    code, result = call(monkeypatch, m, capsys, owner_pid=4242)
    assert code == 0 and result["cdp_url"] == URL


def test_control_url_holds_the_node_lock(monkeypatch, tmp_path, capsys):
    m, _ = fixture(monkeypatch, tmp_path)
    held = []

    @contextlib.contextmanager
    def lock(state):
        held.append(state)
        yield
    monkeypatch.setattr(m, "node_lock", lock)
    assert call(monkeypatch, m, capsys)[0] == 0 and held == [m.STATE]
