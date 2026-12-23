#!/usr/bin/env python3
"""Regression coverage for the manual-places-to-hunt skill contract."""

from pathlib import Path
import unittest

from agents.skill_text import raw, together


ROOT = Path(__file__).resolve().parents[1]


class ManualPlacesToHuntSkillTests(unittest.TestCase):
    def test_skill_is_registered_and_read_only_by_default(self) -> None:
        skill_path = ROOT / "skills" / "manual-places-to-hunt" / "SKILL.md"
        text = skill_path.read_text()
        registry = (ROOT / "SKILL_REGISTRY.md").read_text()

        self.assertIn("name: manual-places-to-hunt", text)
        self.assertIn("This is an evidence-synthesis skill, not a live-testing lane.", text)
        self.assertIn("By default it is\nread-only", text)
        self.assertIn("current-run Attempts", text)
        self.assertIn("It does not create\na separate manual-findings database", text)
        self.assertIn("manual-places-to-hunt", registry)
        self.assertIn("`/manual {program} [--run <run-id>] [--historical]`", registry)

    def test_skill_preserves_canonical_owners_and_live_action_gate(self) -> None:
        text = raw(ROOT / "skills" / "manual-places-to-hunt" / "SKILL.md")

        for owner in ("Attempts", "MapStore", "Hypothesis Ledger", "Bounty Notes"):
            self.assertIn(owner, text)
        # d8c49d36 dropped "only after the user requests it": the hunting run now
        # does permitted live actions before the queue exists. This skill itself
        # still sends nothing and only presents what is left.
        together(text, "live action", "hunting run performs it",
                 "normal live/account/payment/social/device policies",
                 "this skill performs nothing", "operator-only")


if __name__ == "__main__":
    unittest.main()
