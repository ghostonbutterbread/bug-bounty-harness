"""Review contracts for the ranked lead backlog: a goal or campaign works ranked leads first, by testing them."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def skill(name):
    return " ".join((ROOT / "skills" / name / "SKILL.md").read_text().split())


def reference(relpath):
    return " ".join((ROOT / "skills" / relpath).read_text().split())


def test_goal_plan_carries_and_works_the_ranked_backlog():
    text = skill("bug-goals")
    assert "The plan carries `leads_backlog`" in text
    assert "A lead is worked, never only read" in text
    assert "each one taken from the backlog gets a `/leads` disposition before the run ends" in text
    assert "Begin with scope, the plan's `unlocked_gadgets`, its `close_gadgets`, then the plan's ranked lead backlog" in text
    assert "re-observe each unlocked chain's supplier and waiter" in text
    assert "re-observe each lead's surface on the live app" in text


def test_leads_skill_names_the_goal_start_exception_and_the_ranking():
    text = skill("leads")
    assert "Goal and campaign starts are the exception" in text
    assert "never by being read" in text
    assert "`search --rank` lists open leads in goal-opening order" in text
    assert "`--impact` on `create` stores the `impact-<level>` tag" in text


def test_hunter_loop_keeps_freshness_except_for_a_tested_backlog():
    assert "tested, not read" in skill("hunter-loop")
    freshness = reference("hunter-loop/references/freshness-and-memory.md")
    assert "Goal and campaign starts are the one exception" in freshness
    assert "a tested lead is the opposite of that drift" in freshness


def test_bunny_packets_carry_the_class_backlog_and_status_shows_it():
    assert "give each hunter packet the program's unlocked chains" in skill("bunny-collaborative")
    assert "then its close-to-bug gadgets, then the ranked class backlog" in skill("bunny-collaborative")
    assert "ranked leads for the packet's class" in reference("bunny/references/dispatch.md")
    assert "leaves a backlog lead on another class or surface for a broad run" in reference("bunny/references/dispatch.md")
    assert "leads.py summary --program" in skill("status")
