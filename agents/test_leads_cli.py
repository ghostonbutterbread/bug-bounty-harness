import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents import leads
from agents.leads import build_lead_body


def test_build_lead_body_has_class_neutral_lifecycle_fields() -> None:
    body = build_lead_body(
        observed_basis="owned input reaches the worker",
        candidate_chain="input -> worker -> internal fetch question",
        exact_unknown="whether redirect targets are fetched",
        next_discriminator="owned redirect fixture",
        blocker="fixture",
        wake_condition="fixture is available",
        evidence_refs=["mapstore:worker"],
    )

    assert "Observed basis: owned input reaches the worker" in body
    assert "Candidate chain: input -> worker -> internal fetch question" in body
    assert "Blocker: fixture" in body
    assert "Evidence: mapstore:worker" in body


def test_search_keeps_listing_after_a_legacy_lead_without_path(monkeypatch, capsys) -> None:
    entries = [
        {"status": "candidate", "surface": "web", "title": "legacy lead", "tags": ["lead"]},
        {"status": "active", "surface": "api", "title": "new lead", "path": "api/new/index.md"},
    ]

    class FakeStore:
        def __init__(self, *args, **kwargs):
            pass

        def init(self):
            pass

        def missing_note(self):
            return ""

        def query(self, **kwargs):
            assert kwargs["tags"] == ["lead"]
            return entries

    monkeypatch.setattr(leads, "MapStore", FakeStore)
    assert leads.main(["search", "--program", "testprog"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "candidate\tweb\tlegacy lead\t",
        "active\tapi\tnew lead\tapi/new/index.md",
    ]


def _create(root: Path, title: str, vuln_class: str, *extra: str) -> None:
    assert leads.main([
        "create", "--program", "testprog", "--root", str(root), "--class", vuln_class, "--surface", "profile",
        "--title", title, "--url", "https://a.example/bio", "--observed-basis", "o", "--candidate-chain", "c",
        "--exact-unknown", "q", "--next-discriminator", "n", "--evidence-ref", "e", *extra]) == 0


def _run(root: Path, capsys, *args: str) -> str:
    capsys.readouterr()
    assert leads.main([args[0], "--program", "testprog", "--root", str(root), *args[1:]]) == 0
    return capsys.readouterr().out


def test_class_takes_its_aliases_and_still_matches_a_plain_tag(tmp_path: Path, capsys) -> None:
    for title, vuln_class in (("saved bio", "stored-xss"), ("hash sink", "dom-xss"), ("plain", "xss"),
                              ("order ids", "idor"), ("login", "auth")):
        _create(tmp_path, title, vuln_class)

    def titles(vuln_class: str) -> set[str]:
        return {line.split("\t")[2] for line in _run(tmp_path, capsys, "search", "--class", vuln_class).splitlines()}

    assert titles("xss") == {"saved bio", "hash sink", "plain"}
    assert titles("auth") == {"login"}, "auth is a tag, not a class in class-skills.json"
    summary = _run(tmp_path, capsys, "summary", "--class", "xss")
    assert summary.startswith("open leads: 3 ") and "by class: dom-xss 1, stored-xss 1, xss 1" in summary


def test_a_lead_without_a_status_is_an_active_one(tmp_path: Path, capsys) -> None:
    _create(tmp_path, "legacy", "xss", "--status", "active")
    index = tmp_path / "web_bounty" / "testprog" / "web" / "recon" / "maps" / "map.jsonl"
    entry = json.loads(index.read_text())
    del entry["status"]
    index.write_text(json.dumps(entry) + "\n")
    _create(tmp_path, "newer", "xss")
    rows = [line.split("\t") for line in _run(tmp_path, capsys, "search", "--rank").splitlines()]
    assert [(row[0], row[2]) for row in rows] == [("active", "legacy"), ("candidate", "newer")]
    assert _run(tmp_path, capsys, "summary").startswith("open leads: 2 (active 1, candidate 1, needs_recheck 0)")


def test_create_splits_comma_separated_tags(tmp_path: Path, capsys) -> None:
    _create(tmp_path, "tagged", "xss", "--tag", "graphql,mobile", "--tag", "beta")
    [entry] = json.loads(_run(tmp_path, capsys, "search", "--json"))
    assert entry["tags"] == ["beta", "graphql", "lead", "mobile", "xss"]


def test_reading_a_mistyped_program_creates_nothing(tmp_path: Path, capsys) -> None:
    for command in (["search"], ["search", "--rank"], ["summary"]):
        _run(tmp_path, capsys, *command)
    assert leads.main(["show", "x", "--program", "testprog", "--root", str(tmp_path)]) == 2
    assert list(tmp_path.iterdir()) == []


def test_a_mistyped_program_gets_no_tree_and_a_reason_for_the_empty_answer(tmp_path, capsys) -> None:
    for command in (["search"], ["summary"]):
        assert leads.main([*command, "--program", "tesprog", "--root", str(tmp_path)]) == 0
        assert "no MapStore at" in capsys.readouterr().err
    assert leads.main([
        "create", "--program", "tesprog", "--root", str(tmp_path), "--class", "xss", "--surface", "profile",
        "--title", "t", "--observed-basis", "o", "--candidate-chain", "c", "--exact-unknown", "q",
        "--next-discriminator", "n", "--evidence-ref", "e", "--control", "no-such-card"]) == 2
    assert list(tmp_path.iterdir()) == []
