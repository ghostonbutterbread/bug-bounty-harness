"""Redirect-following tests need an owned redirector; agents must not start ingress tunnels."""
from pathlib import Path

from agents.skill_text import norm

ROOT = Path(__file__).resolve().parents[1] / "skills" / "ssrf"


def test_redirect_family_names_the_missing_redirector_and_the_blocked_route():
    skill = norm((ROOT / "SKILL.md").read_text(encoding="utf-8"))
    assert "none is provisioned and ngrok-style tunnels are denied" in skill
    pack = norm((ROOT / "references" / "technique-packs" / "parser-redirect.md").read_text(encoding="utf-8"))
    for phrase in ("no approved owned redirector is provisioned", "denied by the agent permission layer",
                   "so do not start one", "in-scope open redirect", "--blocker-type environment",
                   "keep testing the other families"):
        assert phrase in pack, phrase
