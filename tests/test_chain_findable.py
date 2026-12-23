"""Agents cut tool output with `tail`, `head` and `cut`. These check the doors survive the cuts they really use."""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP = "app.example.test"


def _sh(root: Path, args: list[str], pipe: str = "", tool: str = "agents/map_store.py") -> str:
    where = ["--root", str(root)]
    line = shlex.join([sys.executable, tool, args[0], "--program", "example", *where, *args[1:]])
    return subprocess.run(["bash", "-c", f"{line} {pipe}"], cwd=ROOT, env=os.environ.copy(), text=True,
                          capture_output=True, timeout=60).stdout


def _gadget(title: str, needs: str, gives: str, slug: str) -> list[str]:
    return ["write", "--url", f"https://{APP}/{slug}", "--surface", "xss", "--title", title, "--tags", "gadget",
            "--body", "Capability:\n", "--needs", needs, "--gives", gives]


@pytest.fixture(scope="module")
def _seven_waiters(tmp_path_factory: pytest.TempPathFactory) -> Path:
    built = tmp_path_factory.mktemp("waiters")
    for number in range(6):
        _sh(built, _gadget(f"Waiter {number}", f"xss@{APP}", f"data-leak@{APP}", f"w{number}"))
    _sh(built, _gadget("Email change skips OTP", f"xss@{APP}", "ato", "email"))
    return built


@pytest.fixture
def waiting(_seven_waiters: Path, tmp_path: Path) -> Path:
    """Seven gadgets waiting for an XSS. Built once, because each write is its own process; every test gets a copy."""
    shutil.copytree(_seven_waiters, tmp_path, dirs_exist_ok=True)
    return tmp_path


@pytest.mark.parametrize("pipe", [
    "2>&1 | tail -1", "2>&1 | tail -2 | cut -c1-260", "2>&1 | tail -3 | cut -c1-380", "2>&1 | tail -6 | cut -c1-400",
    "2>&1 | tail -c 700", "2>&1 | tail -8", "2>&1 | head -c 1800",
])
def test_write_says_what_it_opened_through_the_cuts_agents_use(waiting: Path, pipe: str) -> None:
    seen = _sh(waiting, _gadget("Stored XSS in profile", "one-click", f"xss@{APP}", "profile"), pipe)
    assert "7" in seen and "Email change skips OTP" in seen and "ato" in seen, seen


def test_write_keeps_stdout_to_the_path_and_names_it_in_the_last_line(waiting: Path) -> None:
    args = _gadget("Stored XSS in profile", "one-click", f"xss@{APP}", "profile")
    saved = _sh(waiting, args, "2>/dev/null").strip()
    assert saved.endswith("index.md") and "\n" not in saved
    last = _sh(waiting, _gadget("Second XSS", "one-click", f"xss@{APP}", "two"), "2>&1 | tail -1")
    assert last.startswith("OPENS 7 doors (0 NEW); best: Email change skips OTP -> ato") and "index.md" in last


def test_an_unfed_gadget_says_so_instead_of_claiming_doors(waiting: Path) -> None:
    last = _sh(waiting, _gadget("Markup to XSS", f"html-injection@{APP}", f"xss@{APP}", "convert"), "2>&1 | tail -1")
    assert last.startswith("NOT FED YET, would open 7 doors")


def test_the_best_door_is_not_the_one_that_leads_back_to_what_we_have(tmp_path: Path) -> None:
    _sh(tmp_path, _gadget("Email change skips OTP", f"xss@{APP}", "ato", "email"))
    _sh(tmp_path, _gadget("Feed renders raw markup", f"html-injection@{APP}", f"xss@{APP} + ato", "feed"))
    last = _sh(tmp_path, _gadget("Stored XSS in profile", "one-click", f"xss@{APP}", "profile"), "2>&1 | tail -1")
    assert last.startswith("OPENS 2 doors (2 NEW); best: Email change skips OTP -> ato"), last


def test_doors_that_all_hang_on_a_missing_host_point_at_the_host_not_at_proving_one(tmp_path: Path) -> None:
    for number in range(4):
        _sh(tmp_path, _gadget(f"Waiter {number}", f"xss@{APP}", "ato", f"w{number}"))
    last = _sh(tmp_path, _gadget("XSS somewhere", "one-click", "xss", "x"), "2>&1 | tail -1")
    assert last.startswith("OPENS 4 doors, but only as guesses: you left the host off `xss`") and f"xss@{APP}" in last
    assert "Prove it next" not in last


def test_a_gadget_with_no_host_gets_the_command_that_puts_its_own_host_on(waiting: Path) -> None:
    last = _sh(waiting, _gadget("Stored XSS in profile", "one-click", "xss", "profile"), "2>&1 | tail -1")
    assert last.startswith("OPENS 7 doors, but only as guesses: you left the host off `xss`"), last
    fix = shlex.split(last.split("bbh ", 1)[1].replace("--reason ...", "--reason seen-there"))
    line = shlex.join([sys.executable, *fix, "--root", str(waiting)])
    after = subprocess.run(["bash", "-c", f"{line} 2>&1 | tail -1"], cwd=ROOT, text=True, capture_output=True,
                           env=os.environ.copy(), timeout=60).stdout
    assert after.startswith("OPENS 7 doors (7 NEW); best: Email change skips OTP -> ato, host-confirmed"), after


def test_gives_other_says_nobody_can_find_it(tmp_path: Path) -> None:
    last = _sh(tmp_path, _gadget("Reads a layer name", "one-click", "other", "layer"), "2>&1 | tail -1")
    assert "`gives other` can't be matched or searched" in last


@pytest.mark.parametrize("tags,surface,hinted", [
    ("confirmed,stored-xss", "xss", True), ("confirmed,bearer-token,ato", "auth", True),
    ("confirmed,xss,negative", "xss", False), ("xss,mapping", "xss", False), ("confirmed,layout", "app-metadata", False),
])
def test_a_proven_bug_saved_as_a_plain_note_is_told_nobody_will_find_it(
        tmp_path: Path, tags: str, surface: str, hinted: bool) -> None:
    last = _sh(tmp_path, ["write", "--url", f"https://{APP}/p", "--surface", surface, "--title", "A note", "--tags", tags,
                          "--body", "Seen."], "2>&1 | tail -1")
    assert last.startswith("NOT A GADGET") is hinted, last


def test_needs_without_the_gadget_tag_is_a_plain_error_and_saves_nothing(tmp_path: Path) -> None:
    args = _gadget("No tag", "one-click", f"xss@{APP}", "notag")
    args[args.index("gadget")] = "xss"
    seen = _sh(tmp_path, args, "2>&1")
    assert seen.startswith("ERROR:") and "add `gadget` to --tags" in seen and "Traceback" not in seen
    assert not list(tmp_path.rglob("index.md"))


@pytest.mark.parametrize("args,pipe", [
    (["--json"], "2>&1 | head -120"), (["--json"], "2>&1 | head -c 3000"), ([], "| head -60"), ([], "2>&1 | head -c 1800"),
])
def test_lookup_shows_every_chain_through_the_cuts_agents_use(waiting: Path, args: list[str], pipe: str) -> None:
    _sh(waiting, _gadget("Stored XSS in profile", "one-click", f"xss@{APP}", "profile"))
    seen = _sh(waiting, ["unlocked", "--class", "xss", *args], pipe)
    assert all(f"{number}. " in seen for number in range(1, 8)), seen
    assert "Email change skips OTP" in seen


@pytest.mark.parametrize("pipe", ["2>&1 | head -80", "2>&1 | head -c 4000"])
def test_goal_plan_opens_with_what_to_work_first(waiting: Path, pipe: str) -> None:
    _sh(waiting, _gadget("Stored XSS in profile", "one-click", f"xss@{APP}", "profile"))
    args = ["plan", "--objective", "Find a new XSS vulnerability", "--class", "xss"]
    seen = _sh(waiting, args, pipe, tool="scripts/goal_router.py")
    assert "1. Email change skips OTP -> ato" in seen and "7. Waiter" in seen, seen
    plan = json.loads(_sh(waiting, args, tool="scripts/goal_router.py"))
    assert list(plan)[0] == "work_first" and plan["unlocked_gadgets"]["total"] == 7


# Recording a finding is where agents go when they have a bug, by two routes: the ledger command and a note import.
LEDGER = "agents/me_ledger.py"


def _add(cls: str, where: str = f"https://{APP}/profile") -> list[str]:
    return ["add", "--family", "web_bounty", "--lane", "web", "--file", where, "--class", cls, "--type", f"{cls} bug",
            "--severity", "HIGH", "--verification", "verifier: reproduced, boundary crossed"]


def _import(root: Path, cls: str, pipe: str) -> str:
    note = root / "note.md"
    note.write_text(f"# Bug in profile\n\nType: {cls} bug\nClass: {cls}\nURL: https://{APP}/profile\nSeverity: HIGH\n"
                    "Attacker gets: script in another member's session\nAttacker needs: an account and one click\n"
                    "Proof: the second owned account ran it\nVerification: verifier: reproduced, boundary crossed\n",
                    encoding="utf-8")
    line = shlex.join([sys.executable, "agents/manual_hunter.py", "example", "--family", "web_bounty", "--lane", "web",
                       "--root", str(root), "--from-file", str(note)])
    return subprocess.run(["bash", "-c", f"{line} {pipe}"], cwd=ROOT, env=os.environ.copy(), text=True,
                          capture_output=True, timeout=60).stdout


@pytest.mark.parametrize("pipe", ["2>&1 | tail -2", "2>&1 | tail -8", "2>&1 | head -40", "| head -25", "2>/dev/null"])
def test_recording_a_finding_says_what_it_opens(waiting: Path, pipe: str) -> None:
    seen = _sh(waiting, _add("xss"), pipe, tool=LEDGER)
    assert "OPENS 7 doors (7 NEW); best: Email change skips OTP -> ato" in seen, seen
    assert "map_store.py unlocked --program example" in seen


@pytest.mark.parametrize("pipe", ["2>&1 | tail -1", "2>&1 | tail -25", '2>&1 | grep -vE "^\\s*$"'])
def test_importing_a_finding_note_says_what_it_opens(waiting: Path, pipe: str) -> None:
    seen = _import(waiting, "xss", pipe)
    assert "OPENS 7 doors (7 NEW); best: Email change skips OTP -> ato" in seen, seen


def test_the_ledger_receipt_is_still_json(waiting: Path) -> None:
    receipt = json.loads(_sh(waiting, _add("xss"), tool=LEDGER))
    assert receipt["added"] is True
    assert list(receipt)[0] == "opens" and list(receipt)[-1] == "next" and receipt["opens"] == receipt["next"]


@pytest.mark.parametrize(("cls", "where", "why"), [
    ("idor", f"https://{APP}/basket", "class `idor` doesn't say what an attacker gets"),
    ("xss", "main.js", "the ledger names no host for it"),
])
def test_a_finding_no_chain_can_use_says_why_and_how_to_fix_it(waiting: Path, cls: str, where: str, why: str) -> None:
    first = json.loads(_sh(waiting, _add(cls, where), tool=LEDGER))
    assert why in first["opens"] and "map_store.py write --program example" in first["opens"]
    again = json.loads(_sh(waiting, _add(cls, where), tool=LEDGER))
    assert again["duplicate"] is True and "opens" not in again  # said once, not on every sighting


def test_a_chain_failure_never_loses_the_finding(tmp_path: Path, monkeypatch, capsys) -> None:
    from agents import map_store

    def broken(*_args, **_kwargs):
        raise RuntimeError("index unreadable")

    monkeypatch.setattr(map_store.MapStore, "chain_summary", broken)
    line = map_store.finding_headline("example", {"fid": "D01", "class_name": "xss"}, family="web_bounty", lane="web",
                                      root=tmp_path)
    assert line == "" and "the finding is saved" in capsys.readouterr().err
