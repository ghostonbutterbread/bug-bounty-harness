"""Review contracts: goal plans and Bunny packets work close-to-bug gadgets first, by testing them."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def text(relpath: str) -> str:
    return " ".join((ROOT / "skills" / relpath).read_text().split())


def test_goal_and_campaign_starts_work_close_gadgets_before_leads():
    goals = text("bug-goals/SKILL.md")
    assert "Ahead of the leads the plan carries `unlocked_gadgets` and `close_gadgets`" in goals
    assert "Begin with scope, the plan's `unlocked_gadgets`, its `close_gadgets`, then the plan's ranked lead backlog" in goals
    assert "the plan's `unlocked_gadgets`, `close_gadgets` and ranked leads on that host" in goals
    assert "plan's unlocked_gadgets (prove each supplied chain), then its close-to-bug gadgets, then its ranked lead backlog — tested, not read" in text("hunter-loop/SKILL.md")
    assert "give each hunter packet the program's unlocked chains" in text("bunny-collaborative/SKILL.md")
    assert "then its close-to-bug gadgets, then the ranked class backlog" in text("bunny-collaborative/SKILL.md")
    assert "--tags gadget,close-to-bug --intent gadget" in text("bunny/references/dispatch.md")


def test_map_store_owns_tag_mechanics_and_defers_the_test_to_impact_escalation():
    store = text("map-store/SKILL.md")
    assert "that test has not run yet (`impact-escalation` runs it when it can)" in store
    assert "MapStore refuses the tag on an entry without `gadget`" in store
    assert "so updating the promotion record clears it" in store
    assert "reports tagged non-gadgets as `not_gadget` drift" in text("map-store/references/map-store-reference.md")
