"""gRPC-web outcomes must be classified from the trailer frame, not headers alone."""
from pathlib import Path

from agents.skill_text import norm

ROOT = Path(__file__).resolve().parents[1] / "skills" / "error-intelligence"


def test_grpc_web_status_is_read_from_the_trailer_frame():
    skill = norm((ROOT / "SKILL.md").read_text(encoding="utf-8"))
    assert "status is normally in the body's trailer frame, not a header" in skill
    ref = norm((ROOT / "references" / "error-behavior-signals.md").read_text(encoding="utf-8"))
    for phrase in ("(0x80) marks the trailer frame", "grpc-web-text from base64 first",
                   "only on a trailers-only response", "the outcome is unknown, not success"):
        assert phrase in ref, phrase
