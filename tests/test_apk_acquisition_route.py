"""Mobile packets must name a working APK route instead of scraping bot-gated mirrors."""
from pathlib import Path

from agents.skill_text import norm

ROOT = Path(__file__).resolve().parents[1] / "skills"


def test_apk_acquisition_routes_signer_check_and_packet_prerequisite():
    skill = norm((ROOT / "android-adb" / "SKILL.md").read_text(encoding="utf-8"))
    assert "references/apk-acquisition.md" in skill
    ref = norm((ROOT / "android-adb" / "references" / "apk-acquisition.md").read_text(encoding="utf-8"))
    for phrase in ("Do not spend a run scraping APK mirrors", "pm path <package>", "pull every split",
                   "chromium-test", "captcha-policy", "blocked", "apksigner verify --print-certs",
                   ".well-known/assetlinks.json", "sha256certfingerprints", "unverified, not proven fake"):
        assert phrase in ref, phrase
    dispatch = norm((ROOT / "bunny" / "references" / "dispatch.md").read_text(encoding="utf-8"))
    assert "Artifact route named." in dispatch
    assert "blocked, not a mirror-scraping run" in dispatch
