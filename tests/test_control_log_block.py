"""Control logging has one rule owner and one tool doc that matches the code.

The rule (log any control that stops a test; a blocker gets no card) lives in the always-loaded
``general-security-testing-policy`` (AI Policies). XSS keeps a one-hop reminder of the obligation
because it is its primary hunt; other class skills do not copy the rule.
``map-store``'s control-records reference documents what the tools do with it, and the Bunny packet
line carries it to workers.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from agents.controls import BYPASS_KINDS, VERDICTS

ROOT = Path(__file__).resolve().parents[1]
RECORDS = ROOT / "skills/map-store/references/control-records.md"
CLASS_SKILLS = ("xss", "upload-surface", "ssrf", "lfi", "idor", "sqli", "ssti", "access-control")


def _section(text: str, heading: str) -> str:
    start = text.index(heading)
    end = text.find("\n## ", start + len(heading))
    return text[start:] if end < 0 else text[start:end]


def test_control_records_documents_the_one_call_log():
    section = _section(RECORDS.read_text(encoding="utf-8"), "## Log it in one call")
    for needed in ("general-security-testing-policy", "*Control capture*", "attempt-recording-policy",
                   '"control"', '"verdict"', '"bypass"', '"next"', '"unsure":', "vuln_class",
                   "controls.py add", "--class", "--next-control"):
        assert needed in section, needed
    for value in (*VERDICTS, *BYPASS_KINDS):
        assert f"`{value}`" in section, f"control-records.md should list {value!r}"


@pytest.mark.parametrize("name", CLASS_SKILLS)
def test_class_skills_leave_the_rule_to_the_general_policy(name: str):
    path = ROOT / "skills" / name / "SKILL.md"
    if not path.exists():
        pytest.skip(f"{name} has no SKILL.md here")
    text = path.read_text(encoding="utf-8")
    assert "control-log:start" not in text and "A control stopped you? Log it." not in text, (
        f"{name}: the control-logging rule is owned by general-security-testing-policy (*Control capture*)")


def test_bunny_packets_carry_the_controls_line():
    dispatch = (ROOT / "skills/bunny/references/dispatch.md").read_text(encoding="utf-8")
    assert "\nControls: a control that stops a test gets logged on the Attempt, whatever the class" in dispatch
    assert "*Control capture*" in dispatch and "is a blocker, not a control" in dispatch


def test_xss_main_keeps_control_logging_obligation_visible():
    text = _section((ROOT / "skills/xss/SKILL.md").read_text(encoding="utf-8"), "## Control first")
    for phrase in (
        "log it in the same turn on its MapStore control card",
        "It is a control",
        "not a blocker",
        '"control"',
        '"verdict"',
        '"bypass"',
        "encoded", "stripped", "rejected", "raw", "truncated", "transformed",
        "immediate", "chain", "unknown",
        "bbh agents/controls.py add",
        "attempt-recording-policy",
        "map-store",
    ):
        assert phrase in text, phrase
