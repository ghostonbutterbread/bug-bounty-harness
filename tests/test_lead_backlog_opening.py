"""Behavior tests for the ranked lead backlog a goal plan carries and works first."""
from __future__ import annotations

import importlib.util
from pathlib import Path

from agents import leads

REPO = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO / "scripts" / "goal_router.py"
SPEC = importlib.util.spec_from_file_location("goal_router_backlog", SCRIPT_PATH)
assert SPEC and SPEC.loader
goal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(goal)


def _create_lead(root: Path, title: str, vuln_class: str, *, status: str = "candidate",
                 impact: str | None = None, url: str = "", extra_tags: tuple[str, ...] = ()) -> None:
    argv = [
        "create", "--program", "example", "--root", str(root), "--class", vuln_class,
        "--surface", "api", "--title", title, "--url", url, "--observed-basis", "reflection observed",
        "--candidate-chain", "input -> consumer", "--exact-unknown", "which consumer",
        "--next-discriminator", "owned marker", "--evidence-ref", "attempt:run:A-1", "--status", status,
    ]
    if impact:
        argv += ["--impact", impact]
    for tag in extra_tags:
        argv += ["--tag", tag]
    assert leads.main(argv) == 0


def test_plan_carries_ranked_open_leads_and_works_them_first(tmp_path: Path) -> None:
    _create_lead(tmp_path, "noted low", "ssrf", impact="low")
    _create_lead(tmp_path, "noted plain", "idor")
    _create_lead(tmp_path, "noted high", "lfi", impact="high")
    _create_lead(tmp_path, "noted medium", "race", impact="medium")
    _create_lead(tmp_path, "proven high", "ssrf", status="active", impact="high")
    _create_lead(tmp_path, "proven low", "idor", status="active", impact="low")
    _create_lead(tmp_path, "needs you", "xss", status="needs_recheck", impact="high")
    _create_lead(tmp_path, "closed", "ssrf", status="archived", impact="high")

    plan = goal.build_plan(program="example", objective="Find a new vulnerability", lead_root=tmp_path)

    backlog = plan["leads_backlog"]
    assert plan["lead_backlog_policy"] == "ranked-leads-worked-first"
    assert backlog["total_open"] == 7
    # status first (a proven low-impact lead outranks a noted high-impact one), then impact
    # high, medium, untagged, low; blocked leads last; archived never shown
    assert [row["title"] for row in backlog["shown"]] == [
        "proven high", "proven low", "noted high", "noted medium", "noted plain", "noted low", "needs you",
    ]
    assert backlog["shown"][0]["impact"] == "high" and backlog["shown"][0]["class"] == "ssrf"
    assert backlog["shown"][-1]["impact"] == "high" and backlog["shown"][-1]["status"] == "needs_recheck"
    assert backlog["order"] == "active before candidate before needs_recheck; impact high, medium, untagged, low"
    assert "needs_recheck lead is operator-blocked" in backlog["how_to_work"]
    assert plan["opening_contract"][1] == goal.UNLOCKED_GADGET_STEP
    assert plan["opening_contract"][2] == goal.CLOSE_GADGET_STEP
    assert plan["opening_contract"][3] == goal.LEAD_BACKLOG_STEP  # after unlocked and close-to-bug gadgets
    assert plan["opening_contract"][-1].endswith("incomplete mapping is not a reason to interrupt it.")
    assert any("worked through /leads by testing" in line for line in plan["research_contract"])


def test_focused_goal_filters_backlog_to_its_class_and_host(tmp_path: Path) -> None:
    _create_lead(tmp_path, "idor thing", "idor")
    _create_lead(tmp_path, "ssrf here", "ssrf", impact="high", url="https://app.example/preview")
    _create_lead(tmp_path, "ssrf elsewhere", "ssrf", impact="high", url="https://admin.example.com/import")

    plan = goal.build_plan(program="example", objective="Assess SSRF in preview",
                           url="https://app.example/preview", vulnerability_class="ssrf", lead_root=tmp_path)

    assert [row["title"] for row in plan["leads_backlog"]["shown"]] == ["ssrf here"]
    assert plan["leads_backlog"]["scope"] == {"class": "ssrf", "host": "app.example", "family": "web_bounty", "lane": "web"}
    assert any("ranked leads that touch the named surface first" in step for step in plan["opening_contract"])

    classless = goal.build_plan(program="example", objective="Look at preview",
                                url="https://app.example/preview", lead_root=tmp_path)
    assert [row["title"] for row in classless["leads_backlog"]["shown"]] == ["ssrf here"]
    assert any("another class or surface waits for a broad run" in step for step in classless["opening_contract"])

    schemeless = goal.build_plan(program="example", objective="Look at preview",
                                 url="app.example/preview", lead_root=tmp_path)
    assert [row["title"] for row in schemeless["leads_backlog"]["shown"]] == ["ssrf here"]
    assert schemeless["leads_backlog"]["scope"]["host"] == "app.example"


def test_continuation_works_the_backlog_only_after_the_chain_closes(tmp_path: Path) -> None:
    _create_lead(tmp_path, "warm", "ssrf")
    plan = goal.build_plan(program="example", objective="Continue the warm URL validation lead", lead_root=tmp_path)
    assert plan["lead_backlog_policy"] == "ranked-leads-worked-first"
    steps = plan["opening_contract"]
    assert steps[1].startswith("Preserve warm/hot continuity")
    assert steps[2].startswith("Once that chain closes or pauses, work the plan's unlocked_gadgets")
    assert "then its close-to-bug gadgets" in steps[2]
    assert "then its ranked lead backlog" in steps[2]


def test_plan_without_a_lead_store_still_prints_and_other_modes_carry_no_exception(tmp_path: Path) -> None:
    plan = goal.build_plan(program="never-seen", objective="Find a new vulnerability",
                           lead_root=tmp_path / "missing")
    assert plan["leads_backlog"]["total_open"] == 0 and plan["leads_backlog"]["shown"] == []

    tech = goal.build_plan(program="example", objective="Understand the sanitizer library", lead_root=tmp_path)
    assert tech["leads_backlog"] == {"applicable": False, "total_open": 0, "shown": []}
    assert tech["lead_backlog_policy"] == "not-applicable"
    assert not any("lead backlog" in line for line in tech["research_contract"])


def test_search_rank_honors_status_and_summary_labels_the_class(tmp_path: Path, capsys) -> None:
    _create_lead(tmp_path, "noted", "idor")
    _create_lead(tmp_path, "proven", "ssrf", status="active", impact="high", extra_tags=("reflected",))
    _create_lead(tmp_path, "blocked", "ssrf", status="needs_recheck")
    capsys.readouterr()  # drop the create-path lines before capturing the listings

    assert leads.main(["search", "--program", "example", "--root", str(tmp_path), "--rank"]) == 0
    rows = [line.split("\t") for line in capsys.readouterr().out.splitlines()]
    assert [(row[0], row[4]) for row in rows] == [("active", "high"), ("candidate", "-"), ("needs_recheck", "-")]

    assert leads.main(["search", "--program", "example", "--root", str(tmp_path), "--rank", "--status", "candidate"]) == 0
    rows = [line.split("\t") for line in capsys.readouterr().out.splitlines()]
    assert [row[0] for row in rows] == ["candidate"]

    assert leads.main(["summary", "--program", "example", "--root", str(tmp_path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "open leads: 3 (active 1, candidate 1, needs_recheck 1)"
    assert lines[1] == "needs you (needs_recheck): 1"
    # MapStore stores tags sorted; a known class tag labels the lead, else every non-lead, non-impact tag is listed
    assert lines[2] == "by class: ssrf 2, idor 1"

    assert leads.main(["summary", "--program", "example", "--root", str(tmp_path), "--class", "ssrf"]) == 0
    assert capsys.readouterr().out.splitlines()[2] == "by class: ssrf 2"
