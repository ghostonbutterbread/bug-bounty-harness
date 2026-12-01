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
                 impact: str | None = None) -> None:
    argv = [
        "create", "--program", "example", "--root", str(root), "--class", vuln_class,
        "--surface", "api", "--title", title, "--observed-basis", "reflection observed",
        "--candidate-chain", "input -> consumer", "--exact-unknown", "which consumer",
        "--next-discriminator", "owned marker", "--evidence-ref", "attempt:run:A-1", "--status", status,
    ]
    if impact:
        argv += ["--impact", impact]
    assert leads.main(argv) == 0


def test_plan_carries_ranked_open_leads_and_works_them_first(tmp_path: Path) -> None:
    _create_lead(tmp_path, "noted low", "ssrf", impact="low")
    _create_lead(tmp_path, "noted plain", "idor")
    _create_lead(tmp_path, "proven high", "ssrf", status="active", impact="high")
    _create_lead(tmp_path, "needs you", "xss", status="needs_recheck")
    _create_lead(tmp_path, "closed", "ssrf", status="archived")

    plan = goal.build_plan(program="example", objective="Find a new vulnerability", lead_root=tmp_path)

    backlog = plan["leads_backlog"]
    assert plan["lead_backlog_policy"] == "ranked-leads-worked-first"
    assert backlog["total_open"] == 4
    assert [row["title"] for row in backlog["shown"]] == ["proven high", "noted plain", "noted low", "needs you"]
    assert backlog["shown"][0]["impact"] == "high" and backlog["shown"][0]["class"] == "ssrf"
    assert plan["opening_contract"][1] == goal.LEAD_BACKLOG_STEP
    assert plan["opening_contract"][-1].endswith("incomplete mapping is not a reason to interrupt it.")
    assert any("worked by testing" in line for line in plan["research_contract"])


def test_focused_class_goal_filters_backlog_to_its_class(tmp_path: Path) -> None:
    _create_lead(tmp_path, "idor thing", "idor")
    _create_lead(tmp_path, "ssrf thing", "ssrf", impact="high")

    plan = goal.build_plan(program="example", objective="Assess SSRF in preview",
                           url="https://app.example/preview", vulnerability_class="ssrf", lead_root=tmp_path)

    assert [row["title"] for row in plan["leads_backlog"]["shown"]] == ["ssrf thing"]
    assert any("ranked leads for this class" in step for step in plan["opening_contract"])


def test_plan_without_a_lead_store_still_prints(tmp_path: Path) -> None:
    plan = goal.build_plan(program="never-seen", objective="Find a new vulnerability",
                           lead_root=tmp_path / "missing")
    assert plan["leads_backlog"]["total_open"] == 0 and plan["leads_backlog"]["shown"] == []

    tech = goal.build_plan(program="example", objective="Understand the sanitizer library", lead_root=tmp_path)
    assert tech["leads_backlog"] == {"applicable": False, "total_open": 0, "shown": []}
    assert tech["lead_backlog_policy"] == "not-applicable"


def test_search_rank_lists_goal_order_and_summary_counts(tmp_path: Path, capsys) -> None:
    _create_lead(tmp_path, "noted", "idor")
    _create_lead(tmp_path, "proven", "ssrf", status="active", impact="high")
    _create_lead(tmp_path, "blocked", "ssrf", status="needs_recheck")
    capsys.readouterr()  # drop the create-path lines before capturing the listings

    assert leads.main(["search", "--program", "example", "--root", str(tmp_path), "--rank"]) == 0
    rows = [line.split("\t") for line in capsys.readouterr().out.splitlines()]
    assert [(row[0], row[1], row[4]) for row in rows] == [
        ("active", "api", "high"), ("candidate", "api", "-"), ("needs_recheck", "api", "-"),
    ]

    assert leads.main(["summary", "--program", "example", "--root", str(tmp_path)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "open leads: 3 (active 1, candidate 1, needs_recheck 1)"
    assert lines[1] == "needs you: 1"
    assert lines[2] == "by class: ssrf 2, idor 1"
