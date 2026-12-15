"""Review contracts for live-first validation: a found lead is tested before it is recorded.

Canonical owner: AI Policies ``general-security-testing-policy`` ``references/testing-posture.md``
(*Live-first validation*). These pins keep the BBH record owners from silently
re-admitting an unverified lead as an end state.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def skill(name):
    return " ".join((ROOT / "skills" / name / "SKILL.md").read_text().split())


def test_leads_are_validated_before_a_selected_surface_is_left():
    text = skill("leads")
    assert "Leads do not choose the target" in text
    assert "its `active` and `candidate` leads with a permitted discriminator are validated in this run before it is left" in text
    assert "the card records why any was not sent" in text
    assert "after the remediation-first pass" in text
    assert "operator-only (`blocker-first-analysis`, `account-testing-policy`)" in text


def test_specialists_test_before_recording_and_warm_chains_probe_before_pivoting():
    text = skill("hunter-loop")
    assert "runs an in-scope discriminator for a viable angle" in text
    assert "send the next discriminating probe on the same vector before pivoting" in text
    assert "permitted discriminator on the current surface is validated in this run" in text


def test_candidate_checkpoint_is_not_a_return_point_and_the_gate_needs_a_reason():
    text = skill("bunny-collaborative")
    assert "A `candidate` checkpoint is not a return point" in text
    assert "an Attempt-recorded result for its named discriminator this segment" in text
    assert "or a recorded reason it was not sent" in text
    assert "an untried discriminator with no recorded reason is not closure" in text


def test_capture_is_the_fallback_in_the_hypothesis_ledger():
    text = skill("hypothesis-ledger")
    assert "capture is the fallback" in text
    assert "capture the result of one that was sent" in text
    assert "tested at the next checkpoint before new mapping" in text
    assert "a static read does not retire it" in text
    assert "capture does not either" in text


def test_map_store_candidate_keeps_its_vocabulary():
    text = skill("map-store")
    assert "`candidate`: promising, not yet proven reusable" in text
    assert "recorded as a `/leads` card or Hypothesis Ledger item, not promoted as a MapStore gadget or fact" in text


def test_agent_audit_measures_validation_debt():
    text = skill("agent-audit")
    assert "Flag validation debt" in text
    assert "no covering Attempt and no recorded reason" in text
