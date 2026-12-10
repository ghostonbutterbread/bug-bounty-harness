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
