"""Independent runs must see each other's in-flight lane before duplicating it."""
from pathlib import Path

from agents.skill_text import norm

HUNT = Path(__file__).resolve().parents[1] / "skills" / "hunt" / "SKILL.md"


def test_hunt_checks_and_records_an_in_progress_lane_claim():
    text = norm(HUNT.read_text(encoding="utf-8"))
    for phrase in ("Lane claim:", "bbh agents/coverage.py brief --program <program>",
                   "another run's recent inprogress row", "assessmentrunid",
                   "assess it inprogress with --agent, --run-id and that Attempt as --evidence-ref", "do not wait for a pivot"):
        assert phrase in text, phrase
