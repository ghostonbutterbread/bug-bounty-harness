"""Shifted historical manager rows are judged by their real fields; temp state, fake units only."""
import json

import pytest

from agents.test_browser_legacy_auto import fixture, args


def shifted(m, c, row, tmp_path, identity=True):
    """The historical shape: unit in profile_dir, profile in launch_file, launch in state, state in tab_count."""
    launch = tmp_path / "shifted.launch.json"
    launch.write_text(json.dumps({"instance_key": "",
                                  **({"process_identity": {"pid": 1, "start": "gone"}} if identity else {})}))
    c.execute("UPDATE browsers SET state='stopped' WHERE lease_id=?", (row["lease_id"],))
    c.execute("INSERT INTO browsers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              ("shifted", "shifted-id", "demo", "anon", "legacy-global", "old-agent", "old-run", "fixture",
               "old-purpose", "browser-shifted-id", row["profile_dir"], str(launch), "running", 0, 1, 1))
    c.commit()
    return "browser-shifted-id"


@pytest.mark.parametrize("unit_live,identity", [(False, True), (False, False), (True, True)])
def test_shifted_history_on_the_same_profile_needs_only_terminal_proof(monkeypatch, tmp_path, capsys,
                                                                      unit_live, identity):
    m, c, row, owner, manager = fixture(monkeypatch, tmp_path)
    unit = shifted(m, c, row, tmp_path, identity)
    monkeypatch.setattr(m, "unit_active", lambda name: unit_live and name == unit)
    monkeypatch.setattr(m, "unit_inactive", lambda name: not (unit_live and name == unit))
    monkeypatch.setattr(m, "owner_state", lambda identity: "terminal" if identity else "unknown")
    if unit_live:
        with pytest.raises(SystemExit):
            m.automatic_instance(c, args(), "anon", "legacy-global", allow_migration=True)
        assert json.loads(capsys.readouterr().out)["reason"] == "legacy-profile-not-quiescent"
    else:
        # The cleanly released legacy profile is requestable again (first request inherits it).
        assert m.automatic_instance(c, args(), "anon", "legacy-global", allow_migration=False) == ""
        assert capsys.readouterr().out == ""


def test_a_process_still_using_the_profile_keeps_it_blocked(monkeypatch, tmp_path, capsys):
    m, c, row, owner, manager = fixture(monkeypatch, tmp_path)
    shifted(m, c, row, tmp_path, identity=False)
    monkeypatch.setattr(m, "unit_active", lambda name: False)
    monkeypatch.setattr(m, "unit_inactive", lambda name: True)
    monkeypatch.setattr(m, "profile_in_use", lambda path, identity=None: True)
    with pytest.raises(SystemExit):
        m.automatic_instance(c, args(), "anon", "legacy-global", allow_migration=False)
    assert json.loads(capsys.readouterr().out)["reason"] == "legacy-profile-not-quiescent"
