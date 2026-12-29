"""A /goal hunt must be able to end honestly at a bounded or operator-gated stop."""
from pathlib import Path

from agents.skill_text import norm

ROOT = Path(__file__).resolve().parents[1] / "skills" / "bug-goals"


def test_goal_runner_guidance_admits_bounded_and_operator_gated_stops():
    skill = norm((ROOT / "SKILL.md").read_text(encoding="utf-8"))
    assert "for goal wording that admits a bounded stop, and for runner re-fires" in skill
    assert "references/goal-runner-stops.md" in skill
    ref = norm((ROOT / "references" / "goal-runner-stops.md").read_text(encoding="utf-8"))
    for phrase in ("name both terminal states", "or reach a bug-goals",
                   "Ask Ryushe to clear or reword the goal", "Do not re-loop",
                   "--decision bounded-stop", "still operator-gated: <checkpoint time or receipt>",
                   "never turns the negative into a claimed finding"):
        assert phrase in ref, phrase


def test_a_likely_duplicate_or_impractical_find_does_not_end_the_goal():
    from scripts import goal_router

    raw = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    section = norm(raw.split("## Found a bug? Check whether it ends the goal", 1)[1].split("\n## ", 1)[0])
    for phrase in ("This goes for every bug type", "You judge it", "duplicate-intelligence.md",
                   "log it, write the report quickly, and get back to hunting for something more novel",
                   "the goal is still open", "If it's new to us, practical and not a likely duplicate, it meets the goal",
                   "unknown, not likely, so it still counts",
                   "what has to be true before it works", "whether the attacker can get the ID",
                   "For any other class, ask the same thing",
                   "Access anyone can sign up or pay for is realistic", 'like "find XSS", doesn\'t say so'):
        assert norm(phrase) in section, phrase
    # the plan says it too, for a run that only reads the plan
    assert any("does not complete the goal" in line and "more novel" in line
               for line in goal_router.HUNT_DONE_SURFACE)
    # one rule for every class: the XSS skill doesn't carry its own copy
    xss = norm((ROOT.parent / "xss" / "SKILL.md").read_text(encoding="utf-8"))
    assert "duplicate risk and keep going" not in xss
    ref = norm((ROOT / "references" / "goal-runner-stops.md").read_text(encoding="utf-8"))
    assert "a new, practical XSS on <target> that isn't a likely" in ref


def test_a_bug_we_already_had_does_not_complete_a_hunt_goal():
    """2026-12-29: a hunt goal was called done with a finding from an earlier run."""
    from scripts import goal_router

    raw = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    opening = norm(raw.split("# Bug Goals", 1)[1].split("\n## ", 1)[0])
    assert "A goal to find a vulnerability means a new one, even when it doesn't say so" in opening
    assert 'The exception is a goal about an old bug, like "escalate D20" or a retest' in opening
    rule = [line for line in goal_router.HUNT_DONE_SURFACE if "means a new one" in line]
    assert len(rule) == 1 and "unless the goal is about that bug" in rule[0]
    assert rule[0] in goal_router.completion_contract("broad-program")
    assert rule[0] in goal_router.completion_contract("focused-surface")
    assert goal_router.completion_contract("revalidation") == []
