"""Auth material passed to curl must not leave copies in synced trees."""
from pathlib import Path

from agents.skill_text import norm

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "proxy-curl" / "SKILL.md"
REFERENCE = ROOT / "skills" / "proxy-curl" / "references" / "secret-curl-config.md"


def test_secret_curl_config_guidance_is_reachable_and_complete():
    assert "references/secret-curl-config.md" in SKILL.read_text(encoding="utf-8")
    text = norm(REFERENCE.read_text(encoding="utf-8"))
    for phrase in ("curl -K -", "outside ~/Shared", "sync-conflict", "mode 600",
                   'Escape \\ as \\\\ and " as \\"', "trap", "XDGRUNTIMEDIR"):
        assert phrase in text, phrase
