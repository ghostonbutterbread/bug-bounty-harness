"""Moves finished captures and run output without losing a file or a database link."""

import os
import sqlite3
import time
from pathlib import Path

import pytest
from mitmproxy.io import FlowWriter
from mitmproxy.test import tflow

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


def flow(number=1, sent=b""):
    made = tflow.tflow(resp=True)
    made.id = f"flow-{number}"
    made.request.content = sent
    return made


def recorded(places, name, flows, saved=None, when=OLD, tail=b""):
    """A capture on the big drive, with the given requests (all of them by default) in the database."""
    path = places.big / "acme/web/proxy/flows" / name / "flows.mitm"
    path.parent.mkdir(parents=True)
    with path.open("wb") as handle:
        for one in flows:
            FlowWriter(handle).add(one)
        handle.write(tail)
    os.utime(path, (when, when))
    conn = tidy.proxy_store.connect(places.database)
    with conn:
        for one in flows if saved is None else saved:
            record = tidy.proxy_store.flow_record(one, name, "acme", None, path)
            record.update(capture_dev=None, capture_ino=None, capture_fs=None)
            row = tidy.proxy_store.upsert_request(conn, record)
            tidy.proxy_store.upsert_request_packet(conn, row, tidy.proxy_store.request_packet_record(one, record["flow_uid"]))
    conn.close()
    return path


def test_old_captures_lists_only_unmentioned_and_deletes_nothing(places, capsys):
    mentions = {
        "lane-in-a-report": places.shared / "acme/web/reports/D1/EVIDENCE.md",
        "lane-in-attempts": places.shared / "acme/web/attempts/_runs/r1/attempts.jsonl",
        "lane-in-a-run-note": places.shared / "acme/web/working/_runs/r1/notes-of-mine.md",
        "lane-in-a-campaign": places.shared / "_campaigns/c1/campaign.md",
        "lane-in-recon-store": places.shared.parent / "bounty_recon/acme/ghost/ledger.json",
        "lane-in-heavy-report": places.big / "acme/web/reports-heavy/D2/index.md",
    }
    for name, path in mentions.items():
        recorded(places, name, [flow()])
        write(path, f"See flows/{name}/flows.mitm.".encode())
    recorded(places, LANE, [flow()])
    write(places.shared / "acme/web/findings/D3.md", f"Seen in {LANE[:13]}...".encode())
    recorded(places, "lane-old-one", [flow()])
    recorded(places, "lane-new-one", [flow()], when=time.time())
    (places.big / "acme-old-name").symlink_to("acme")
    for options in ([], ["--check"]):
        assert tidy.main(["old-captures", "--verbose", *options], places) == 0
        out = capsys.readouterr().out
        assert "acme: 1 captures" in out and "7 more are that old but mentioned" in out and "acme-old-name" not in out
        assert len(list(places.big.glob("acme/web/proxy/flows/*/flows.mitm"))) == 9
    assert "would delete 1 captures" in out


def test_delete_takes_only_captures_whose_requests_are_saved(places, capsys):
    write(places.shared / "acme/web/reports/D1/EVIDENCE.md")
    push = tflow.ttcpflow()
    push.server_conn.address = ("mtalk.google.com", 5228)
    gone = [recorded(places, "lane-saved-one", [flow(1), push, flow(2, b"id=7")], saved=[flow(1), flow(2, b"id=7")]), recorded(places, "lane-empty-one", [])]
    write(gone[0].parent / "mitmproxy/mitmproxy-ca-cert.pem")
    write(gone[1].parent / "mitmdump.log")
    changed = flow(2, b"id=8")
    talk = tflow.twebsocketflow()
    kept = {
        "aren't in the database": recorded(places, "lane-partly-saved", [flow(1), flow(2)], saved=[flow(1)]),
        "have another body": recorded(places, "lane-other-body", [flow(2, b"id=7")], saved=[changed]),
        "can't be read to the end": recorded(places, "lane-cut-short", [flow(1)], tail=b"900:cut"),
        "holds other files too": recorded(places, "lane-with-notes", [flow(1)]),
        "WebSocket messages": recorded(places, "lane-websocket", [talk]),
        "can't store": recorded(places, "lane-raw-traffic", [tflow.ttcpflow()], saved=[]),
        "in use": recorded(places, "lane-leased-one", [flow(1)]),
    }
    write(kept["holds other files too"].parent / "raw.bin")
    link = places.captures / "lane-saved-one/capture"
    link.parent.mkdir()
    link.symlink_to(gone[0].parent)
    with sqlite3.connect(places.leases / "browser_provisioner.sqlite") as conn:
        conn.execute("INSERT INTO task_proxies VALUES ('lane-leased-one')")
    assert tidy.main(["old-captures", "--delete"], places) == 0
    out = capsys.readouterr().out
    assert "deleted 2 captures" in out and not any(path.parent.exists() for path in gone)
    assert all(path.is_file() for path in kept.values()) and not link.is_symlink()
    assert "kept 2" in out and all(why in out for why in kept if why != "have another body")
    assert sorted(line.split("\t")[2] for line in places.log.read_text().splitlines()) == sorted(str(path.parent) for path in gone)


def test_delete_stops_when_a_record_cannot_be_read(places, monkeypatch, capsys):
    path = recorded(places, "lane-saved-one", [flow()])
    write(places.shared / "acme/web/reports/D1/EVIDENCE.md").chmod(0)
    assert tidy.main(["old-captures", "--delete"], places) == 1
    assert "nothing deleted" in capsys.readouterr().err and path.is_file()


def test_delete_goes_on_after_one_failure(places, monkeypatch, capsys):
    write(places.shared / "acme/web/reports/D1/EVIDENCE.md")
    stuck, fine = recorded(places, "lane-stuck-one", [flow()]), recorded(places, "lane-saved-one", [flow()])
    real = tidy.remove

    def remove(path):
        if path == stuck.parent:
            raise PermissionError("denied")
        real(path)

    monkeypatch.setattr(tidy, "remove", remove)
    assert tidy.main(["old-captures", "--delete"], places) == 3
    out = capsys.readouterr().out
    assert "FAILED" in out and "deleted 1 captures" in out and stuck.is_file() and not fine.exists()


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


@pytest.fixture
def alerts(tmp_path, monkeypatch):
    """A stand-in for the real sender: it writes down what it was asked to send."""
    sent = tmp_path / "sent.txt"
    sender = write(tmp_path / "send.py", f"import sys; open({str(sent)!r}, 'a').write(' '.join(sys.argv[1:]) + chr(10))".encode())
    monkeypatch.setattr(tidy, "SEND", sender)
    return lambda: sent.read_text().splitlines() if sent.exists() else []


DAILY = ["links", "--repair", "--alert"]


def test_renamed_folder_is_relinked_and_the_database_follows(places, alerts, capsys):
    capture(places)
    small, scan = run_file(places, "notes.md", 10), run_file(places, "Scan/hits.json")
    wanted = scan.read_bytes()
    assert tidy.main(["move", "--apply"], places) == 0
    assert tidy.main(DAILY, places) == 0
    (places.big / "acme").rename(places.big / "acme-og")
    write(places.big / "other/web/working/_runs/run-1/Scan/hits.json", b"another program's file")
    assert tidy.main(["links"], places) == 0
    assert "2 can be repaired" in capsys.readouterr().out and not scan.exists()
    assert tidy.main(DAILY, places) == 0
    out = capsys.readouterr().out
    assert "2 repaired, 0 broken" in out and out.count("re-linked: ") == 1
    assert scan.read_bytes() == wanted and small.is_file()
    flows = places.big / "acme-og/web/proxy/flows" / LANE / "flows.mitm"
    assert (places.captures / LANE / "capture/flows.mitm").samefile(flows)
    conn = sqlite3.connect(places.database)
    assert {row[0] for row in conn.execute("SELECT raw_flow_file FROM requests UNION SELECT flow_file FROM lanes")} == {str(flows)}
    assert tidy.main(DAILY, places) == 0 and not alerts()


@pytest.mark.parametrize("why", ["gone", "look-alike", "two of them", "never seen working"])
def test_link_that_cannot_be_proven_is_left_and_alerted_once(places, alerts, capsys, why):
    target = write(places.big / "acme/web/scan/hits.json", b"data")
    link = places.shared / "acme/web/hits.json"
    link.symlink_to(target)
    if why != "never seen working":
        assert tidy.main(DAILY, places) == 0
    if why == "look-alike":
        write(places.big / "other/web/scan/hits.json", b"data", OLD + 5)
    if why == "two of them":
        for name in ("one", "two"):
            write(places.big / name / "web/scan/hits.json", b"data")
    target.unlink()
    for _ in range(2):
        assert tidy.main(DAILY, places) == 3
        assert "1 broken" in capsys.readouterr().out
    assert os.readlink(link) == str(target)
    assert len(alerts()) == 1 and "could not be repaired: 1." in alerts()[0]
    write(target, b"data")
    assert tidy.main(DAILY, places) == 0
    target.unlink()
    assert tidy.main(DAILY, places) == 3 and len(alerts()) == 2  # it worked in between, so this is news


def test_failed_alert_is_an_error_and_is_tried_again(places, alerts, monkeypatch, capsys):
    (places.shared / "acme/web/hits.json").symlink_to(places.big / "gone")
    working = tidy.SEND
    monkeypatch.setattr(tidy, "SEND", places.shared / "no-such-sender.py")
    assert tidy.main(DAILY, places) == 1
    assert "alert could not be sent" in capsys.readouterr().err
    monkeypatch.setattr(tidy, "SEND", working)
    assert tidy.main(DAILY, places) == 3 and len(alerts()) == 1


def test_missing_drive_is_alerted_once_and_repairs_nothing(places, alerts, monkeypatch):
    def missing(_):
        raise tidy.Problem("the drive is not mounted")

    monkeypatch.setattr(tidy, "need_big_drive", missing)
    assert [tidy.main(DAILY, places) for _ in range(2)] == [1, 1]
    assert len(alerts()) == 1 and "not mounted" in alerts()[0]
