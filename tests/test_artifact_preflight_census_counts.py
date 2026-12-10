"""Census instruments that silently under-report on minified or symlinked corpora."""
from pathlib import Path

from agents.skill_text import norm

ROOT = Path(__file__).resolve().parents[1] / "skills" / "artifact-decomposition-preflight"


def test_preflight_names_line_counts_symlinks_and_aliased_constructors():
    skill = norm((ROOT / "SKILL.md").read_text(encoding="utf-8"))
    ref = norm((ROOT / "references" / "instrument-failures.md").read_text(encoding="utf-8"))
    assert "find -L and rg -L" in skill
    assert "rg -c and grep -c count matching lines" in skill
    assert "rg -o | wc -l" in skill
    assert "Be=ht.Function" in skill.replace(" ", "")
    for phrase in ("rg skips symlinked files and directories unless given -L",
                   "count matching lines, not occurrences", "rg --count-matches",
                   "Aliased constructor", ".Function property reads"):
        assert phrase in ref, phrase
