"""The "A control stopped you" block is written once and carried word for word by the class skills."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = ROOT / "skills/map-store/references/control-records.md"
COPIES = ("skills/xss/SKILL.md", "skills/upload-surface/SKILL.md", "skills/ssrf/SKILL.md", "skills/lfi/SKILL.md")
BLOCK = re.compile(r"<!-- control-log:start -->\n(.*?)\n<!-- control-log:end -->", re.S)


def _block(path: Path) -> str:
    found = BLOCK.findall(path.read_text(encoding="utf-8"))
    assert len(found) == 1, f"{path.relative_to(ROOT)} should carry the control-log block exactly once"
    return found[0]


def test_canonical_block_carries_the_one_call_log():
    text = _block(CANONICAL)
    for needed in ('"control"', '"verdict"', '"bypass"', "immediate", "chain", '"next"', '"unsure": true',
                   "controls.py add", "--next-control", "not a control"):
        assert needed in text


@pytest.mark.parametrize("copy", COPIES)
def test_class_skills_carry_the_block_word_for_word(copy: str):
    assert _block(ROOT / copy) == _block(CANONICAL), f"{copy}: copy the block from {CANONICAL.relative_to(ROOT)}"


def test_bunny_packets_carry_the_controls_line():
    dispatch = (ROOT / "skills/bunny/references/dispatch.md").read_text(encoding="utf-8")
    assert "\nControls: a control that stops you and could lead to a bug gets logged on the Attempt" in dispatch
