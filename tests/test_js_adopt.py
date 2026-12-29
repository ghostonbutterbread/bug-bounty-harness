"""``js_analyzer.py adopt``, ``tidy`` and ``find``: JavaScript we already hold goes into the library, and can be found again."""
import fcntl
import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents import js_adopt, js_analyzer  # noqa: E402

CODE = "function a(b){return document.body.innerHTML=b}" * 20
OLD = time.time() - 5 * 86400


@pytest.fixture
def place(tmp_path, monkeypatch):
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(tmp_path / "big"))
    monkeypatch.setenv("JS_ANALYZER_CONFIG", "")
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "Shared/web_bounty"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(js_adopt, "KEEP_FREE", 0)
    monkeypatch.setattr(js_adopt, "LINK_OVER", 40)
    shared = tmp_path / "Shared/web_bounty/acme"
    shared.mkdir(parents=True)
    return shared


def put(path: Path, text: str = CODE, when: float = OLD) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.utime(path, (when, when))
    return path


def adopt(shared: Path, *words: str) -> int:
    return js_analyzer.main(["adopt", "acme", "--from", str(shared), *words])


def library(shared: Path) -> Path:
    return shared.parents[2] / "big/acme/web/recon/js/_library"


def rows(shared: Path, sql: str) -> list[tuple]:
    with sqlite3.connect(library(shared) / "js_info.sqlite") as db:
        return db.execute(sql).fetchall()


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def test_copies_become_links_to_one_stored_script(place, capsys) -> None:
    first, second = put(place / "web/working/_runs/r1/_scratch/w/a.js"), put(place / "web/working/_runs/r2/b.mjs")
    assert adopt(place, "--apply") == 0
    stored = library(place) / f"downloads/{sha(CODE)}.js"
    assert first.is_symlink() and second.is_symlink() and first.resolve() == second.resolve() == stored
    assert first.read_text() == CODE and stored.stat().st_mode & 0o777 == 0o400
    assert int(first.lstat().st_mtime) == int(OLD), "a search by age still works"
    assert "stored 2 of 2 files (1 different scripts" in capsys.readouterr().out
    assert rows(place, "select count(*) from js_files") == [(1,)]
    assert {row[0] for row in rows(place, "select artifact_path from js_artifacts where artifact_type='local_copy'")} == {str(first), str(second)}


def test_a_script_without_an_address_gets_none(place) -> None:
    put(place / "web/x.js")
    adopt(place, "--apply")
    assert rows(place, "select * from js_url_aliases") == [], "an empty address would fill the review queue"
    assert json.loads((library(place) / "metadata.jsonl").read_text())["analysis"].startswith("none")


def test_nothing_changes_without_apply(place, capsys) -> None:
    script = put(place / "web/x.js")
    assert adopt(place) == 0
    assert not script.is_symlink() and not library(place).exists()
    assert "would store 1 of 1" in capsys.readouterr().out


def test_ours_and_files_in_use_stay(place, capsys) -> None:
    stay = [put(place / "web/scripts/help.js"), put(place / "web/working/_runs/r/_scratch/scripts/p.js"),
            put(place / "web/working/probe.mjs", "import { chromium } from 'playwright';\n"),
            put(place / "web/working/arg.js", "const x = 1;\nconsole.log(process.argv[2]);\n"),
            put(place / "web/working/fresh.js", when=time.time()), put(place / "web/empty.js", "")]
    theirs = put(place / "web/working/maps/src/lib/tools/klarna.js", "export const pay = 1;\n" * 3)
    assert adopt(place, "--apply", "--show-ours") == 0
    assert not any(path.is_symlink() for path in stay) and theirs.is_symlink()
    said = capsys.readouterr().out
    assert "1 changed too recently" in said and str(stay[2]) in said


def test_a_reports_poc_and_evidence_stay_real_files(place, capsys) -> None:
    """Bounty Board doesn't list links, so a PoC moved out of its report folder vanished from the report (2026-12-28)."""
    packet = place / "web/reports/D09-stored-xss"
    stay = [put(packet / "poc.js"), put(packet / "evidence/page.js"), put(place / "web/reports/raw/bac/poc.js")]
    theirs = put(place / "web/working/maps/src/reports/chart.js", "export const chart = 1;\n" * 3)
    assert adopt(place, "--apply", "--show-ours") == 0
    assert not any(path.is_symlink() for path in stay) and theirs.is_symlink(), "the target's own reports folder still moves"
    said = capsys.readouterr().out
    assert "3 ours, in a scripts, tools or reports folder" in said and str(stay[0]) in said


def test_what_the_analyzer_found_is_kept(place) -> None:
    folder = library(place)
    folder.mkdir(parents=True)
    known = {"sha256": sha(CODE), "url": "https://acme.test/a.js", "artifact_path": "x", "byte_count": 1, "run_id": "js-1",
             "generated_at": "2026-01-01T00:00:00Z", "signal_counts": {"sinks": 7}, "chunk_count": 3}
    js_analyzer.write_metadata_db(folder / "js_info.sqlite", [known], [])
    put(place / "web/x.js")
    adopt(place, "--apply")
    assert rows(place, "select latest_run_id, chunk_count, signal_counts_json from js_files") == [("js-1", 3, '{"sinks": 7}')]
    assert rows(place, "select js_url from js_url_aliases") == [("https://acme.test/a.js",)]


def test_an_older_library_keeps_its_addresses(place) -> None:
    old = place / "web/recon/js/_library"
    put(old / f"downloads/{sha(CODE)}.js")
    put(old / "ledger.json", json.dumps({"files": {sha(CODE): {"urls": ["https://acme.test/app.js"]}}}))
    piece = put(old / f"chunks/{sha(CODE)}/size-60000_overlap-500/000.js", CODE[:50])
    adopt(place, "--apply")
    assert rows(place, "select js_url, sha256, last_fetched_at from js_url_aliases") == [("https://acme.test/app.js", sha(CODE), None)]
    assert piece.is_symlink() and rows(place, "select count(*) from js_files") == [(1,)], "a slice isn't a script of its own"


def test_writing_to_an_old_path_cant_change_the_stored_copy(place) -> None:
    script = put(place / "web/x.js")
    adopt(place, "--apply")
    if os.geteuid():
        with pytest.raises(PermissionError):
            script.write_text("changed")
    assert script.read_text() == CODE


def test_a_damaged_stored_copy_is_repaired_from_the_original(place) -> None:
    script, stored = put(place / "web/x.js"), put(library(place) / f"downloads/{sha(CODE)}.js", "broken")
    assert adopt(place, "--apply") == 0
    assert script.is_symlink() and stored.read_text() == CODE


def test_no_original_goes_before_the_batch_is_on_disk(place, monkeypatch) -> None:
    script = put(place / "web/x.js")

    def fails(folder):
        raise OSError(5, "drive error")
    monkeypatch.setattr(js_adopt, "settle", fails)
    with pytest.raises(OSError):
        adopt(place, "--apply")
    assert not script.is_symlink() and script.read_text() == CODE


def test_many_batches_add_up(place, monkeypatch, capsys) -> None:
    monkeypatch.setattr(js_adopt, "BATCH", 2)
    for n in range(7):
        put(place / f"web/r{n}/x.js", CODE + str(n % 3))
    assert adopt(place, "--apply") == 0
    assert "stored 7 of 7 files (3 different scripts" in capsys.readouterr().out
    assert rows(place, "select count(*) from js_files") == [(3,)]
    assert rows(place, "select count(*) from js_artifacts where artifact_type='local_copy'") == [(7,)]


def test_a_file_that_changes_meanwhile_stays(place, monkeypatch, capsys) -> None:
    script, record = put(place / "web/x.js"), js_adopt.record

    def slow(*args):
        record(*args)
        script.write_text("newer")
    monkeypatch.setattr(js_adopt, "record", slow)
    assert adopt(place, "--apply") == 3
    assert script.read_text() == "newer" and not script.is_symlink() and "changed while" in capsys.readouterr().out
    assert not list(script.parent.glob(".*")), "no half-made link is left"


def test_an_unreadable_file_is_reported(place, capsys) -> None:
    put(place / "web/a.js")
    if not os.geteuid():
        pytest.skip("root can read everything")
    put(place / "web/b.js").chmod(0)
    assert adopt(place, "--apply") == 3
    assert "couldn't read: 1" in capsys.readouterr().out


def test_running_it_again_moves_nothing(place, capsys) -> None:
    put(place / "web/x.js")
    adopt(place, "--apply")
    capsys.readouterr()
    assert adopt(place, "--apply") == 0
    assert "no JavaScript files" in capsys.readouterr().out


def test_small_files_and_unpacked_apps_stay_real(place, capsys) -> None:
    small, big = put(place / "web/working/poc.js", "alert(document.domain)"), put(place / "web/working/big.js")
    put(place / "web/working/app/package.json", "{}")
    app = put(place / "web/working/app/lib/main.js", CODE + "//app")
    assert adopt(place) == 0
    assert "1 of them would become links, the other 2 stay real" in capsys.readouterr().out
    assert adopt(place, "--apply") == 0
    assert big.is_symlink() and not small.is_symlink() and not app.is_symlink()
    assert "1 of them are links now, the other 2 stay real" in capsys.readouterr().out
    capsys.readouterr()
    assert js_analyzer.main(["find", "acme", "poc.js"]) == 0, "it's in the library all the same"
    log = (library(place) / "metadata.jsonl").read_text()
    assert adopt(place, "--apply") == 0
    assert (library(place) / "metadata.jsonl").read_text() == log, "a second run records nothing twice"
    assert "2 in the library already" in capsys.readouterr().out
    small.write_text("alert(document.domain + 1)")
    os.utime(small, (OLD, OLD))
    adopt(place, "--apply")
    assert rows(place, "select count(*) from js_artifacts where artifact_type='local_copy' and artifact_path like '%poc.js'") == [(2,)], "an edited one is new content"


def test_poc_folders_and_desktop_apps_are_stored_but_never_linked(place) -> None:
    poc = put(place / "web/working/pocs/main.js", CODE + "//poc")
    proofs = [put(place / "web/attempts/_runs/r/browser-proof-v3/a.js"), put(place / "web/findings/x-1/lib.js")]
    app = put(place.parents[1] / "binaries/acme/exe/input/extracted/app.js", CODE + "//desktop")
    site = put(place / "web/working/chunks/pocket.js", CODE + "//site")
    assert tidy() == 0
    assert not any(path.is_symlink() for path in [poc, app, *proofs]) and site.is_symlink()
    assert stored(place, CODE + "//poc") and stored(place, CODE + "//desktop")


def test_find_by_old_path_address_and_hash(place, capsys) -> None:
    put(place / "web/working/_runs/bunny_x/47.js")
    adopt(place, "--apply")
    for text in ("bunny_x", "47.js", sha(CODE)[:12]):
        capsys.readouterr()
        assert js_analyzer.main(["find", "acme", text]) == 0
        said = capsys.readouterr().out
        assert f"downloads/{sha(CODE)}.js" in said and "no review rows" in said
    assert js_analyzer.main(["find", "acme", "bunny%x"]) == 1, "% is just a character"
    with pytest.raises(SystemExit, match="no JavaScript library"):
        js_analyzer.main(["find", "nosuch", "x"])


def test_a_source_map_is_stored_as_one(place, capsys) -> None:
    put(place / "web/app.js.map", '{"version":3}')
    assert adopt(place, "--apply") == 0
    assert rows(place, "select count(*) from js_files") == [(0,)], "a map isn't a script to review"
    assert js_analyzer.main(["find", "acme", "app.js.map"]) == 0
    assert "_library/sourcemaps/" in capsys.readouterr().out


def test_it_stops_before_the_drive_fills(place, monkeypatch) -> None:
    script = put(place / "web/x.js")
    monkeypatch.setattr(js_adopt, "KEEP_FREE", 1 << 60)
    with pytest.raises(SystemExit, match="GiB free"):
        adopt(place, "--apply")
    assert not script.is_symlink()


def tidy(*words: str) -> int:
    return js_analyzer.main(["tidy", "acme", *words])


def stored(shared: Path, text: str) -> bool:
    return (library(shared) / "downloads" / f"{sha(text)}.js").is_file()


def test_todays_script_is_stored_at_once_and_linked_a_day_later(place, monkeypatch) -> None:
    script = put(place / "web/working/_runs/r/new.js", when=time.time() - 3600)
    assert tidy() == 0
    assert stored(place, CODE) and not script.is_symlink(), "a run may still use it"
    clock = time.time
    monkeypatch.setattr(js_adopt.time, "time", lambda: clock() + 86400)
    assert tidy() == 0
    assert script.is_symlink() and script.read_text() == CODE


def test_a_half_written_script_waits(place) -> None:
    put(place / "web/working/now.js", when=time.time())
    assert tidy() == 0
    assert not stored(place, CODE)


def test_the_next_tidy_only_reads_what_changed(place, monkeypatch) -> None:
    old = put(place / "web/working/old.js", "1")
    assert tidy() == 0
    clock, read = time.time, []
    monkeypatch.setattr(js_adopt.time, "time", lambda: clock() + 2 * 86400)
    assert tidy() == 0
    monkeypatch.setattr(js_adopt.time, "time", lambda: clock() + 4 * 86400)
    digest_of = js_adopt.digest_of
    monkeypatch.setattr(js_adopt, "digest_of", lambda path: read.append(path) or digest_of(path))
    assert tidy() == 0
    assert old not in read
    assert tidy("--everything") == 0
    assert old in read
    read.clear()
    monkeypatch.setattr(js_adopt.time, "time", lambda: clock() + 12 * 86400)
    assert tidy() == 0
    assert old in read, "once a week it looks at everything"


def test_a_stopped_tidy_is_remembered_and_done_again(place, monkeypatch) -> None:
    script = put(place / "web/x.js")
    monkeypatch.setattr(js_adopt, "KEEP_FREE", 1 << 60)
    with pytest.raises(SystemExit, match="GiB free"):
        tidy()
    assert js_adopt.last_tidy("acme")["exit"] == 1
    monkeypatch.setattr(js_adopt, "KEEP_FREE", 0)
    assert tidy() == 0
    assert script.is_symlink() and js_adopt.last_tidy("acme")["exit"] == 0


def test_only_one_tidy_at_a_time(place, capsys) -> None:
    put(place / "web/x.js")
    lock = js_adopt.notes("acme").with_suffix(".lock")
    lock.parent.mkdir(parents=True)
    with lock.open("a") as other:
        fcntl.flock(other, fcntl.LOCK_EX)
        assert tidy() == 0
    assert "already running" in capsys.readouterr().out and not library(place).exists()


def test_a_pull_can_get_in_between_batches(place, monkeypatch) -> None:
    for number in range(3):
        put(place / f"web/{number}.js", f"{CODE}{number}")
    library(place).mkdir(parents=True)
    look, free = js_adopt.look, []

    def while_reading(*args):
        with (library(place) / ".js-writer.lock").open("a") as pull:
            fcntl.flock(pull, fcntl.LOCK_EX | fcntl.LOCK_NB)
            free.append(True)
        return look(*args)

    monkeypatch.setattr(js_adopt, "BATCH", 1)
    monkeypatch.setattr(js_adopt, "look", while_reading)
    assert tidy() == 0
    assert len(free) == 3


def test_a_lookup_also_names_what_only_shared_has(place, capsys) -> None:
    fresh = put(place / "web/working/fresh-login.js", when=time.time())
    assert js_analyzer.main(["find", "acme", "LOGIN"]) == 0, "even before there is a library"
    assert str(fresh) in capsys.readouterr().out
    put(place / "web/working/old-login.js", CODE + "//2")
    tidy()
    capsys.readouterr()
    assert js_analyzer.main(["find", "acme", "login"]) == 0
    said = capsys.readouterr().out
    assert f"{fresh}  (only in Shared" in said and said.count("old-login.js") == 1


@pytest.fixture
def started(place, monkeypatch):
    """Background tidies that would have started, with the test's folder as the normal library."""
    monkeypatch.delenv("BBH_JS_TIDY", raising=False)
    monkeypatch.setattr(js_adopt, "LEGACY_ARTIFACT_ROOT", place.parents[2] / "big")
    commands: list[list[str]] = []
    monkeypatch.setattr(js_adopt.subprocess, "Popen", lambda command, **_: commands.append(command))
    return commands


def test_a_lookup_starts_the_tidy_by_itself(place, started, capsys) -> None:
    put(place / "web/login.js")
    js_analyzer.main(["find", "acme", "login"])
    assert started[0][-3:] == ["agents/js_analyzer.py", "tidy", "acme"]
    assert "in the background" in capsys.readouterr().err
    tidy()
    js_analyzer.main(["find", "acme", "login"])
    assert len(started) == 1, "not again within the hour"


def test_a_tidy_with_trouble_is_mentioned_next_time(place, started, capsys) -> None:
    js_adopt.notes("acme").parent.mkdir(parents=True)
    js_adopt.notes("acme").write_text(json.dumps({"tried": 0, "exit": 3}))
    js_analyzer.main(["find", "acme", str(put(place / "web/login.js"))])
    assert "didn't finish cleanly" in capsys.readouterr().err


def test_only_the_normal_library_is_tidied_into(place, started, monkeypatch, tmp_path) -> None:
    put(place / "web/login.js")
    js_analyzer.main(["find", "acme", "login", "--library-root", str(tmp_path / "elsewhere")])
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(tmp_path / "test-run"))
    js_analyzer.main(["find", "acme", "login"])
    monkeypatch.setenv("BOUNTY_ARTIFACT_ROOT", str(tmp_path / "big"))
    monkeypatch.setenv("BBH_JS_TIDY", "off")
    js_analyzer.main(["find", "acme", "login"])
    assert started == []


def test_trouble_starting_it_doesnt_change_the_answer(place, started, monkeypatch, capsys) -> None:
    put(place / "web/login.js")

    def fails(*_, **__):
        raise OSError("no more processes")

    monkeypatch.setattr(js_adopt.subprocess, "Popen", fails)
    assert js_analyzer.main(["find", "acme", "login"]) == 0
    assert "no more processes" in capsys.readouterr().err
