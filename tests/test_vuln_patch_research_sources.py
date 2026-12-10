"""Advisory fallbacks and partial-clone history search for patch research."""
from pathlib import Path

from agents.skill_text import norm

ROOT = Path(__file__).resolve().parents[1] / "skills" / "vulnerability-patch-research"


def test_advisory_fallbacks_and_partial_clone_history_search_are_reachable():
    skill = norm((ROOT / "SKILL.md").read_text(encoding="utf-8"))
    assert "Advisory APIs that return data, and history search on partial clones: references/advisory-and-history-sources.md" in skill
    ref = norm((ROOT / "references" / "advisory-and-history-sources.md").read_text(encoding="utf-8"))
    for phrase in ("services.nvd.nist.gov/rest/json/cves/2.0", "api.osv.dev/v1/vulns/", "gh api", "Patchstack",
                   "render client-side", "returned HTTP 410", "blob:none", "git show <ref>:<path>",
                   "git diff <old-tag> <new-tag> -- <path>"):
        assert phrase in ref, phrase
