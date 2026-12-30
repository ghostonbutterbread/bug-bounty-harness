"""Moves finished captures and run output without losing a file or a database link."""

import os
import sqlite3
import time
from pathlib import Path

import pytest

from scripts import storage_tidy as tidy

LANE = "task-" + "a" * 32
OLD = time.time() - 40 * 86400


def write(path: Path, data: bytes = b"x", when: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.utime(path, (when, when))
    return path


@pytest.fixture
def places(tmp_path, monkeypatch):
    monkeypatch.setattr(tidy, "need_big_drive", lambda places: None)
    monkeypatch.setattr(tidy, "SPARE", 0)
    monkeypatch.setattr(tidy.shutil, "which", lambda name: None)
    made = tidy.Places(tmp_path / "shared", tmp_path / "big", tmp_path / "leases", tmp_path / "private" / "store.sqlite")
    (made.shared / "acme/web").mkdir(parents=True)
    made.big.mkdir()
    made.captures.mkdir(parents=True)
    made.database.parent.mkdir(mode=0o700)
    with sqlite3.connect(made.leases / "browser_provisioner.sqlite") as conn:
        conn.execute("CREATE TABLE task_proxies(lane TEXT)")
    conn = tidy.proxy_store.connect(made.database)
    tidy.proxy_store.init_db(conn)
    conn.commit()
    conn.close()
    return made


def capture(places, lane=LANE, when=OLD, run="bunny-acme-xss-1"):
    flow = write(places.captures / lane / "capture/flows.mitm", b"flow" * 1000, when)
    info = flow.stat()
    conn = tidy.proxy_store.connect(places.database)
    with conn:
        conn.execute("INSERT INTO lanes(lane, program, flow_file, capture_dev, capture_ino) VALUES (?,?,?,?,?)",
                     (lane, "task-owned", str(flow), info.st_dev, info.st_ino))
        for number, inode in enumerate((info.st_ino, info.st_ino, 1)):  # the last one names an older file
            conn.execute("INSERT INTO requests(flow_uid, lane, program, run_id, raw_flow_file, capture_dev, capture_ino, indexed_at)"
                         " VALUES (?,?,?,?,?,?,?,0)", (f"{lane}{number}", lane, "task-owned", run, str(flow), info.st_dev, inode))
    conn.close()
    return flow


def run_file(places, name, size=2 << 20, when=OLD):
    return write(places.shared / "acme/web/working/_runs/run-1" / name, os.urandom(size), when)


def test_capture_goes_under_its_program_and_the_database_follows(places):
    flow = capture(places)
    data = flow.read_bytes()
    assert tidy.main(["move", "--apply"], places) == 0
    new = places.big / "acme/web/proxy/flows" / LANE / "flows.mitm"
    assert new.read_bytes() == data and flow.read_bytes() == data and flow.parent.is_symlink()
    assert new.stat().st_mode & 0o077 == 0 and new.parent.stat().st_mode & 0o077 == 0
    conn = sqlite3.connect(places.database)
    rows = conn.execute("SELECT raw_flow_file, capture_ino FROM requests ORDER BY id").fetchall()
    assert rows == [(str(new), new.stat().st_ino)] * 2 + [(str(new), 1)]
    assert conn.execute("SELECT flow_file, capture_ino FROM lanes").fetchone() == (str(new), new.stat().st_ino)


def test_plan_changes_nothing(places, capsys):
    flow = capture(places)
    assert tidy.main(["move"], places) == 0
    assert "would move 1 browser captures" in capsys.readouterr().out
    assert not flow.parent.is_symlink() and not list(places.big.iterdir())
    held = flow.parent.rename(flow.parent.with_name(tidy.MOVED + "capture"))
    assert tidy.main(["move"], places) == 0
    assert held.is_dir()


@pytest.mark.parametrize("why", ["recent", "leased", "open"])
def test_capture_still_wanted_stays(places, why):
    flow = capture(places, when=time.time() if why == "recent" else OLD)
    if why == "leased":
        with sqlite3.connect(places.leases / "browser_provisioner.sqlite") as conn:
            conn.execute("INSERT INTO task_proxies VALUES (?)", (LANE,))
    handle = flow.open("rb") if why == "open" else None
    assert tidy.main(["move", "--apply"], places) == 0
    if handle:
        handle.close()
    assert not flow.parent.is_symlink() and flow.is_file()


def test_unreadable_lease_list_moves_nothing(places, capsys):
    flow = capture(places)
    (places.leases / "browser_provisioner.sqlite").write_bytes(b"not a database, just text" * 50)
    assert tidy.main(["move", "--apply"], places) == 1
    assert "stopped" in capsys.readouterr().err and not flow.parent.is_symlink()


def test_run_folder_keeps_notes_scripts_and_proof(places):
    stay = [run_file(places, "notes.md", 100), run_file(places, "_scratch/scripts/probe.py"),
            run_file(places, "poc/index.html"), run_file(places, "small/a.txt", 10)]
    go = [run_file(places, "_scratch/Scan/hits.json"), run_file(places, "dump.json")]
    data = [path.read_bytes() for path in go]
    write(places.shared / "acme/web/attempts/_runs/run-1/attempts.jsonl", b"y" * (2 << 20))
    assert tidy.main(["move", "--apply"], places) == 0
    assert all(path.resolve() == path for path in stay)
    assert [path.read_bytes() for path in go] == data
    assert all(path.resolve().is_relative_to(places.big / "acme/web/working/_runs/run-1") for path in go)
    assert not (places.big / "acme/web/attempts").exists()


def test_active_run_stays(places):
    big = run_file(places, "_scratch/Scan/hits.json")
    run_file(places, "notes.md", 10, time.time())
    assert tidy.main(["move", "--apply"], places) == 0
    assert big.resolve() == big


def test_relative_links_still_work(places):
    run_file(places, "Scan/hits.json")
    folder = places.shared / "acme/web/working/_runs/run-1/Scan"
    (folder / "inside").symlink_to("hits.json")
    outside = write(places.shared / "acme/web/recon/urls.txt", b"urls")
    (folder / "outside").symlink_to("../../../../recon/urls.txt")
    assert tidy.main(["move", "--apply"], places) == 0
    assert folder.is_symlink() and os.readlink(folder / "inside") == "hits.json"
    assert (folder / "outside").read_bytes() == outside.read_bytes()


def test_bad_copy_leaves_the_original(places, monkeypatch, capsys):
    big = run_file(places, "Scan/hits.json")
    real = tidy.copy

    def damaged(source, target):
        real(source, target)
        (target / "hits.json").write_bytes(b"cut")

    monkeypatch.setattr(tidy, "copy", damaged)
    assert tidy.main(["move", "--apply"], places) == 3
    assert "FAILED" in capsys.readouterr().out
    assert big.resolve() == big and big.stat().st_size == 2 << 20
    assert not [path for path in places.big.rglob("*") if path.is_file()]


def test_something_else_at_the_target_is_not_overwritten(places):
    big = run_file(places, "Scan/hits.json")
    other = write(places.big / "acme/web/working/_runs/run-1/Scan/hits.json", b"other")
    assert tidy.main(["move", "--apply"], places) == 3
    assert other.read_bytes() == b"other" and big.resolve() == big


@pytest.mark.parametrize("stopped_after", ["copy", "rename", "link"])
def test_interrupted_move_is_finished_next_time(places, stopped_after):
    big = run_file(places, "Scan/hits.json")
    data, source = big.read_bytes(), big.parent
    target = places.big / "acme/web/working/_runs/run-1/Scan"
    target.parent.mkdir(parents=True)
    tidy.copy(source, target)
    if stopped_after != "copy":
        source.rename(source.with_name(tidy.MOVED + "Scan"))
    if stopped_after == "link":
        source.symlink_to(target)
    assert tidy.main(["move", "--apply"], places) == 0
    assert source.is_symlink() and big.read_bytes() == data
    assert not list(source.parent.glob(".mov*"))


def test_database_failure_keeps_the_original(places, monkeypatch):
    flow = capture(places)

    def broken(*_):
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as patch:
        patch.setattr(tidy, "repoint", broken)
        assert tidy.main(["move", "--apply"], places) == 3
    assert flow.is_file() and not flow.parent.is_symlink()
    assert tidy.main(["move", "--apply"], places) == 0
    assert flow.parent.is_symlink()


def test_missing_big_drive_is_an_error(places, monkeypatch, capsys):
    monkeypatch.undo()
    assert tidy.main(["move", "--apply"], places) == 1
    assert "not mounted" in capsys.readouterr().err


def test_old_captures_lists_only_uncited_and_deletes_nothing(places, capsys):
    flows = places.big / "acme/web/proxy/flows"
    for name, when in (("lane-old-one", OLD), ("lane-cited-one", OLD), ("lane-tried-one", OLD), ("lane-new-one", time.time())):
        write(flows / name / "flows.mitm", b"z" * 5000, when)
    write(places.shared / "acme/web/reports/D1/EVIDENCE.md", b"See lane-cited-one.")
    write(places.shared / "acme/web/attempts/_runs/r1/attempts.jsonl", b'{"flow": "proxy/flows/lane-tried-one"}')
    (places.big / "acme-old-name").symlink_to("acme")
    assert tidy.main(["old-captures", "--verbose"], places) == 0
    out = capsys.readouterr().out
    assert "acme: 1 captures" in out and "2 more are that old but mentioned" in out and "acme-old-name" not in out
    assert len(list(flows.glob("*/flows.mitm"))) == 4


def test_old_captures_without_reports_is_an_error(places, capsys):
    write(places.big / "acme/web/proxy/flows/lane-old-one/flows.mitm")
    assert tidy.main(["old-captures"], places) == 1
    assert "nothing can be called uncited" in capsys.readouterr().err


def test_stopped_copy_is_cleaned_up(places, monkeypatch):
    big = run_file(places, "Scan/hits.json", 3 << 20)

    def stop(*_):
        os.kill(os.getpid(), tidy.signal.SIGTERM)

    before = tidy.signal.getsignal(tidy.signal.SIGTERM)
    monkeypatch.setattr(tidy.os, "fdatasync", stop)
    try:
        with pytest.raises(SystemExit) as stopped:
            tidy.main(["move", "--apply"], places)
    finally:
        tidy.signal.signal(tidy.signal.SIGTERM, before)
    assert stopped.value.code == 143 and big.resolve() == big
    assert not list(places.big.rglob(tidy.MOVING + "*"))


@pytest.mark.parametrize("error, code", [(FileNotFoundError("gone"), 0), (PermissionError("denied"), 3)])
def test_one_unreadable_run_does_not_stop_the_others(places, monkeypatch, capsys, error, code):
    good = run_file(places, "Scan/hits.json")
    bad = write(places.shared / "acme/web/working/_runs/run-2/Scan/hits.json", b"y" * (2 << 20))
    real = tidy.weigh

    def weigh(path):
        if "run-2" in str(path):
            raise error
        return real(path)

    monkeypatch.setattr(tidy, "weigh", weigh)
    assert tidy.main(["move", "--apply"], places) == code
    assert good.parent.is_symlink() and bad.resolve() == bad
    assert ("FAILED" in capsys.readouterr().out) == (code == 3)
