"""Independent runs must see each other's in-flight lane before duplicating it."""
from pathlib import Path

from agents.skill_text import norm

HUNT = Path(__file__).resolve().parents[1] / "skills" / "hunt"


def test_hunt_checks_and_records_an_in_progress_lane_claim():
    skill = norm((HUNT / "SKILL.md").read_text(encoding="utf-8"))
    assert "Lane claim:" in skill and "references/lane-claim.md" in skill
    ref = norm((HUNT / "references" / "lane-claim.md").read_text(encoding="utf-8"))
    for phrase in ("bbh agents/coverage.py brief --program <program>",
                   "another run's recent inprogress item", "assessmentrunid",
                   "--status inprogress", "--agent <agent-id> --run-id <run-id> --evidence-ref attempt:",
                   "instead of waiting for a pivot"):
        assert phrase in ref, phrase
