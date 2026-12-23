"""The duplicate-risk field: written by agents and Bounty Board, shown beside the severity."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents import duplicate_risk  # noqa: E402

NOTE = """Class: idor
URL: https://app.example.test/api/orders/1
Severity: High
{risk}Description: Account A read account B's order.
Attacker gets: another account's orders.
Attacker needs: one free account.
Proof: account A's session returned account B's marker.
"""


def run(script, *args, root):
    return subprocess.run([sys.executable, str(ROOT / "agents" / script), *args, "--root", str(root)],
                          capture_output=True, text=True, cwd=ROOT)


def ingest(root, risk=""):
    note = root / "note.md"
    note.write_text(NOTE.format(risk=risk))
    return run("manual_hunter.py", "acme", "--lane", "web", "--from-file", str(note), root=root)


def finding(root):
    ledgers = list(root.rglob("ledgers/ledger.json"))
    assert len(ledgers) == 1
    rows = json.loads(ledgers[0].read_text())["findings"]
    assert len(rows) == 1
    return rows[0]


@pytest.mark.parametrize("text,expected", [
    ("HIGH", ("HIGH", "")),
    ("high - found on the first page tried", ("HIGH", "found on the first page tried")),
    ("**LOW** — had to get past the owner check", ("LOW", "had to get past the owner check")),
    ("Medium (busy class, but a hidden field)", ("MEDIUM", "busy class, but a hidden field")),
    ("UNKNOWN: no data (program is new)", ("UNKNOWN", "no data (program is new)")),
])
def test_a_note_line_splits_into_level_and_reason(text, expected):
    assert duplicate_risk.parse_line(text) == expected


@pytest.mark.parametrize("text", ["HIGH / MEDIUM / LOW / UNKNOWN", "LOW|MEDIUM", "low-medium", "medium to high", "likely", "highly likely"])
def test_anything_but_one_level_is_refused(text):
    with pytest.raises(ValueError):
        duplicate_risk.parse_line(text)


def test_a_note_stores_both_fields_and_asks_for_nothing(tmp_path):
    result = ingest(tmp_path, "Duplicate risk: LOW - the direct swap is refused; a hidden field gets past it\n")
    assert result.returncode == 0, result.stderr
    row = finding(tmp_path)
    assert row["duplicate_risk"] == "LOW"
    assert row["duplicate_risk_reason"] == "the direct swap is refused; a hidden field gets past it"
    assert "--set-duplicate-risk" not in result.stdout


def test_a_note_without_one_is_saved_and_says_how_to_add_it(tmp_path):
    result = ingest(tmp_path)
    assert result.returncode == 0, result.stderr
    row = finding(tmp_path)
    assert not row.get("duplicate_risk")
    assert f"--set-duplicate-risk {row['fid']}" in result.stdout


def test_a_bad_level_still_saves_the_finding_but_not_the_risk(tmp_path):
    result = ingest(tmp_path, "Duplicate risk: HIGH / MEDIUM / LOW / UNKNOWN\n")
    assert result.returncode == 0, result.stderr
    assert "the duplicate risk was not saved" in result.stderr
    assert not finding(tmp_path).get("duplicate_risk")


def test_one_command_sets_it_later(tmp_path):
    ingest(tmp_path)
    fid = finding(tmp_path)["fid"]
    base = ("manual_hunter.py", "acme", "--lane", "web")
    assert run(*base, "--set-duplicate-risk", fid, "high", "easy swap on a crowded API", root=tmp_path).returncode == 0
    row = finding(tmp_path)
    assert (row["duplicate_risk"], row["duplicate_risk_reason"]) == ("HIGH", "easy swap on a crowded API")
    assert (row["severity"], row["review_tier"]) == ("HIGH", "CONFIRMED")
    for level, reason in (("maybe", "x"), ("LOW", " "), ("", "x")):
        assert run(*base, "--set-duplicate-risk", fid, level, reason, root=tmp_path).returncode != 0
    assert finding(tmp_path)["duplicate_risk"] == "HIGH"


def test_bounty_board_patch_can_set_and_clear_it(tmp_path):
    ingest(tmp_path)
    fid = finding(tmp_path)["fid"]
    patch = tmp_path / "patch.json"
    base = ("manual_hunter.py", "acme", "--lane", "web", "--edit-finding", fid, "--patch-file", str(patch))
    patch.write_text(json.dumps({"duplicate_risk": "MEDIUM", "duplicate_risk_reason": ""}))
    assert run(*base, root=tmp_path).returncode == 0
    assert finding(tmp_path)["duplicate_risk"] == "MEDIUM"
    patch.write_text(json.dumps({"duplicate_risk": "medium-ish"}))
    assert run(*base, root=tmp_path).returncode != 0
    assert finding(tmp_path)["duplicate_risk"] == "MEDIUM"
    patch.write_text(json.dumps({"duplicate_risk": ""}))
    assert run(*base, root=tmp_path).returncode == 0
    assert finding(tmp_path)["duplicate_risk"] == ""


def test_recording_the_same_bug_again_keeps_the_risk(tmp_path):
    ingest(tmp_path, "Duplicate risk: HIGH - first page tried\n")
    ingest(tmp_path)
    assert finding(tmp_path)["duplicate_risk"] == "HIGH"


def test_me_ledger_add_takes_it_and_reminds_when_missing(tmp_path):
    base = ("me_ledger.py", "add", "--program", "acme", "--family", "web_bounty", "--lane", "web", "--class-name", "idor",
            "--type", "IDOR", "--severity", "HIGH", "--verification", "attempt:run:1")
    first = run(*base, "--file", "https://app.example.test/a", root=tmp_path)
    assert first.returncode == 0, first.stderr
    assert "--set-duplicate-risk" in json.loads(first.stdout)["duplicate_risk_missing"]
    second = run(*base, "--file", "https://app.example.test/b", "--duplicate-risk", "low",
                 "--duplicate-risk-reason", "two-step, owner check holds", root=tmp_path)
    assert second.returncode == 0, second.stderr
    assert json.loads(second.stdout)["finding"]["duplicate_risk"] == "LOW"
    assert "duplicate_risk_missing" not in json.loads(second.stdout)
    assert run(*base, "--file", "https://app.example.test/c", "--duplicate-risk", "maybe", root=tmp_path).returncode == 2


def test_help_names_the_field_so_bounty_board_can_detect_support():
    result = subprocess.run([sys.executable, str(ROOT / "agents/manual_hunter.py"), "--help"], capture_output=True, text=True, cwd=ROOT)
    assert "duplicate_risk" in result.stdout


def test_the_skills_agents_log_with_say_how_to_record_it():
    from agents.skill_text import norm

    for skill in ("ledger", "manual-hunter"):
        text = norm((ROOT / "skills" / skill / "SKILL.md").read_text())
        assert norm("Duplicate risk: LOW - ") in text, skill
        assert norm("--set-duplicate-risk") in text, skill


def test_idor_says_where_to_go_when_the_easy_swap_is_taken():
    from agents.skill_text import norm

    text = norm((ROOT / "skills/idor/SKILL.md").read_text())
    for phrase in ("When the plain ID swap is taken or refused", "Another way to the same object", "Parent checked, child trusted",
                   "A field the app never shows you", "Two steps", "A check that went stale", "The record is guarded, the file isn't",
                   "Then ask how an attacker gets the ID"):
        assert norm(phrase) in text, phrase
