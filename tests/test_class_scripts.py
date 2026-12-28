"""``bbh --class``: which scripts fit a vulnerability class, the program's own included, and how to start each."""
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import class_scripts  # noqa: E402
import legwork  # noqa: E402

TABLE = json.loads((ROOT / "agents/legwork.json").read_text())
CLASSES = json.loads((ROOT / "agents/class-skills.json").read_text())["classes"]
JOBS, OTHERS = legwork.load()
PAGE = "https://help.acme.test/search?q=1"


# --- the table behind it --------------------------------------------------------------------------

def test_every_class_has_words_to_find_a_programs_own_scripts() -> None:
    assert set(TABLE["class_words"]) == set(CLASSES)
    assert all(class_scripts.script_catalog.words(text) for text in TABLE["class_words"].values())


def test_a_job_helps_recon_or_a_hunter() -> None:
    assert {job.who for job in JOBS.values()} == {"recon", "hunter"}


@pytest.mark.parametrize("row", TABLE["by_hand"], ids=lambda row: f"{Path(row['script']).stem}-{row['classes'][0]}")
def test_a_script_started_by_hand_is_the_hunters_and_takes_those_options(row: dict) -> None:
    assert set(row["classes"]) <= set(CLASSES)
    assert row["run"].split()[0] == row["script"]
    assert any(row["script"] in group["scripts"] for name, group in OTHERS.items() if name.startswith("The hunter runs"))
    assert row["gives"].endswith(".") and not row["when"].endswith(".")
    words = row["run"].replace("[", " ").replace("]", " ").split()[1:]
    sub = [words[0]] if re.fullmatch(r"[a-z]+", words[0]) else []
    shown = subprocess.run([sys.executable, str(ROOT / "scripts/bbh.py"), row["script"], *sub, "--help"],
                           capture_output=True, text=True, timeout=60)
    assert shown.returncode == 0, shown.stderr
    assert {word for word in words if word.startswith("--")} <= set(re.findall(r"--[a-z][\w-]*", shown.stdout))


# --- a program to look in -------------------------------------------------------------------------

@pytest.fixture
def lane(tmp_path, monkeypatch) -> Path:
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path))
    root = legwork.lane_folder("acme", "web", None).parent
    (root / "scripts" / "_scratch_records").mkdir(parents=True)
    return root


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def ask(*words: str) -> int:
    return legwork.main(["table", *words])


@pytest.mark.parametrize("name", CLASSES)
def test_every_command_it_prints_can_be_started(name: str, lane, monkeypatch, capsys) -> None:
    monkeypatch.setattr(legwork, "refusal", lambda *_: "")
    assert ask("--class", name, "--program", "acme", "--url", PAGE) == 0
    commands = [shlex.split(line) for line in capsys.readouterr().out.splitlines() if line.startswith("    bbh scripts/legwork.py run") and "--job" in line]
    assert commands
    real = write(lane / "input.txt", "x")
    for command in commands:
        filled = [re.sub(r"^<[\w-]+>$", str(real), word) for word in command[2:]]
        args = legwork.build_parser().parse_args(filled)
        args.class_name = legwork.canonical_class(args.class_name)
        chosen = legwork.choose(JOBS, args)
        ready, waiting = legwork.split(chosen, legwork.gather(args))
        assert ready and not waiting, f"{command} still lacks {waiting}"


def test_it_offers_jobs_by_whose_work_they_help(lane, monkeypatch, capsys) -> None:
    monkeypatch.setattr(legwork, "refusal", lambda *_: "")
    ask("--class", "dom-xss", "--program", "acme", "--url", PAGE)
    hunter, recon = capsys.readouterr().out.split("### For recon")
    assert "- niche-xss (loads the page; with --flows or --har it sends nothing)" in hunter
    assert "- reflected-sweep, when a parameter comes back" in hunter and "SENDS PAYLOADS" in hunter
    assert "- trust-map" in recon and "apk-surface" not in recon


def test_without_a_program_it_leaves_blanks_to_fill_in(capsys) -> None:
    assert ask("--class", "xss") == 0
    said = capsys.readouterr().out
    assert "run --program <program> --class xss --url <page> --job niche-xss" in said
    assert "Add --program" in said


def test_a_class_with_no_script_says_so(capsys) -> None:
    assert ask("--class", "jwt") == 0
    assert "BBH has no script made for jwt" in capsys.readouterr().out


def test_a_page_it_may_not_load_is_said_up_front(lane, monkeypatch, capsys) -> None:
    monkeypatch.setattr(legwork, "refusal", lambda job, *_: "not in scope" if job.touches != "nothing" else "")
    ask("--class", "xss", "--program", "acme", "--url", PAGE)
    said = capsys.readouterr().out
    assert said.count("WON'T RUN as written") == 1 and "niche-xss" in said.split("WON'T RUN")[1].split("not in scope")[0]


def test_it_says_when_a_script_already_ran_on_the_page(lane, monkeypatch, capsys) -> None:
    monkeypatch.setattr(legwork, "refusal", lambda *_: "")
    def ran(url: str, status: str, started: int) -> None:
        folder = lane / f"legwork/niche-xss/{started}/20261228T0000{started}Z"
        write(folder / "out.txt", "")
        write(folder / "err.txt", "")
        write(folder / "run.json",
              json.dumps({"job": "niche-xss", "status": status, "started": started, "ended": started + 1, "url": url, "class": "xss", "question": url}))
    ran("https://help.acme.test/search?q=older", "finished", 10)
    ran("https://help.acme.test/search?q=newer", "gaps", 20)
    ran("https://help.acme.test/search?q=broke", "failed", 30)
    ran("https://help.acme.test/other", "finished", 40)
    ask("--class", "xss", "--program", "acme", "--url", PAGE)
    said = capsys.readouterr().out
    assert said.count("ALREADY RAN here") == 1 and "finished with gaps, on https://help.acme.test/search?q=newer" in said
    shown = next(line for line in said.splitlines() if "its results: " in line).split("its results: ")[1]
    assert legwork.main(shlex.split(shown)[2:]) != 2
    write(lane / "legwork/niche-xss/50/20261228T000050Z/out.txt", "no record")
    ask("--class", "xss", "--program", "acme", "--url", PAGE)
    assert "1 earlier run left no readable record" in capsys.readouterr().out


# --- the program's own scripts --------------------------------------------------------------------

def test_a_programs_own_scripts_are_read_each_time(lane, capsys) -> None:
    write(lane / "scripts/README.md", "# acme\n\n| Script | Purpose |\n|---|---|\n| `table.py` | Reads the DOM \\| sinks |\n\n"
          "- `bullet.js` — watches postMessage\n  on every frame. More.\n\n## `section.py`\n\n**Purpose.** Lists innerHTML sinks. Then more.\n\n```\nx\n```\n")
    for name in ("table.py", "bullet.js", "section.py"):
        write(lane / "scripts" / name, "x = 1\n")
    write(lane / "scripts/deep/header.sh", "#!/bin/sh\n# Sweep pages for reflected markup.\n# usage: x\nls\n")
    write(lane / "scripts/other.py", '"""Rename the owned board."""\n')
    write(lane / "scripts/_private.py", '"""XSS thing nobody should be handed."""\n')
    ask("--class", "xss", "--program", "acme")
    said = capsys.readouterr().out
    for name, purpose in (("table.py", "Reads the DOM | sinks"), ("bullet.js", "watches postMessage on every frame."),
                          ("section.py", "Lists innerHTML sinks."), ("header.sh", "Sweep pages for reflected markup.")):
        assert re.search(rf"{re.escape(name)}[^\n]*\n    {re.escape(purpose)}\n", said), (name, said)
    assert "other.py" not in said and "_private" not in said
    assert "Showing 4 of 5; 4 mention xss. Add --all" in said
    write(lane / "scripts/new.py", '"""DOM XSS check saved a minute ago."""\n')
    ask("--class", "xss", "--program", "acme", "--all")
    said = capsys.readouterr().out
    assert "new.py" in said and "other.py" in said and "Showing" not in said


def test_the_page_brings_up_scripts_that_name_it(lane, capsys) -> None:
    write(lane / "scripts/a.py", '"""Dump the DOM sinks on ads."""\n')
    write(lane / "scripts/b.py", '"""Open the help search and save it."""\n')
    ask("--class", "xss", "--program", "acme", "--url", PAGE)
    said = capsys.readouterr().out
    assert said.index("scripts/b.py") < said.index("scripts/a.py")


def test_scratch_scripts_show_what_they_were_registered_for(lane, capsys) -> None:
    write(lane / "working/_runs/run-1/_scratch/scripts/probe.py", "x = 1\n")
    write(lane / "scripts/_scratch_records/1.json", json.dumps({"run_id": "run-1", "name": "probe", "description": "Probe an SVG upload."}))
    write(lane / "scripts/_scratch_records/2.json", json.dumps({"run_id": "run-1", "name": "gone", "description": "XSS, deleted since."}))
    ask("--class", "xss", "--program", "acme")
    said = capsys.readouterr().out
    assert "probe.py (scratch, from run-1)\n    Probe an SVG upload." in said and "gone" not in said


def test_a_list_with_gaps_says_so(lane, capsys) -> None:
    write(lane / "scripts/_scratch_records/bad.json", "{")
    write(lane / "scripts/_scratch_records/out.json", json.dumps({"run_id": "../../../../..", "name": "x", "description": "XSS"}))
    if os.geteuid():
        write(lane / "scripts/locked.py", '"""XSS."""\n').chmod(0)
    ask("--class", "xss", "--program", "acme")
    said = capsys.readouterr().out
    assert f"Couldn't read {3 if os.geteuid() else 2}, so this list has gaps" in said and "points outside the lane" in said


def test_no_scripts_and_none_that_fit_read_differently(lane, capsys) -> None:
    ask("--class", "xss", "--program", "acme")
    assert "None saved in" in capsys.readouterr().out
    write(lane / "scripts/other.py", '"""Rename the owned board."""\n')
    ask("--class", "xss", "--program", "acme")
    assert "None of the 1 in" in capsys.readouterr().out


# --- the ways in ----------------------------------------------------------------------------------

def test_bbh_class_is_the_same_lookup(tmp_path) -> None:
    def bbh(*words: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([sys.executable, str(ROOT / "scripts/bbh.py"), *words], capture_output=True, text=True, timeout=60)
    assert bbh("--class", "xss").stdout == bbh("scripts/legwork.py", "table", "--class", "xss").stdout == bbh("--class=xss").stdout != ""
    wrong = bbh("--class", "nosuch")
    assert wrong.returncode == 2 and "unknown class" in wrong.stderr
    assert "bbh --class xss --program P" in bbh("--help").stdout


def test_a_mistyped_program_is_refused(lane, capsys) -> None:
    assert ask("--class", "xss", "--program", "acmee") == 2
    assert "check the name" in capsys.readouterr().err


def test_a_program_without_a_class_asks_for_one(lane, capsys) -> None:
    assert ask("--program", "acme") == 2
    assert "say which class" in capsys.readouterr().err
