import pytest

from agents.finding_visibility import (
    is_closed_finding, normalize_submission, stored_submission, visible_for_default_work,
)


def test_submission_record_tracks_state_and_optional_result() -> None:
    assert normalize_submission(None) == {"state": "not_submitted"}
    assert normalize_submission({"state": "submitted", "report": "H1-12"}) == {
        "state": "submitted",
        "report": "H1-12",
    }
    assert normalize_submission({"state": "submitted", "result": "duplicate"}) == {
        "state": "submitted",
        "result": "duplicate",
    }


def test_default_work_excludes_confirmed_and_submission_closed_findings() -> None:
    findings = [
        {"fid": "D01", "status": "active"},
        {"fid": "D02", "status": "confirmed"},
        {"fid": "D03", "submission": {"state": "submitted"}},
        {"fid": "D04", "submission": {"state": "dropped", "result": "duplicate"}},
        {"fid": "D05", "submission": {"state": "not_submitted", "result": "duplicate"}},
        {"fid": "D06", "submission": {"state": "not_submitted", "result": "valid"}},
        {"fid": "D07", "current": {"review_tier": "CONFIRMED"}},
    ]

    assert [item["fid"] for item in visible_for_default_work(findings)] == ["D01", "D06"]
    assert [item["fid"] for item in visible_for_default_work(findings, include_closed=True)] == ["D01", "D02", "D03", "D04", "D05", "D06", "D07"]
    assert is_closed_finding(findings[1]) is True
    assert is_closed_finding(findings[2]) is True
    assert is_closed_finding(findings[4]) is True
    assert is_closed_finding(findings[6]) is True


def test_a_saved_record_with_an_old_value_still_reads_and_writes_stay_strict() -> None:
    assert stored_submission({"submission": {"state": "raw", "report": "H1-12"}}) == {
        "state": "not_submitted", "report": "H1-12"}
    assert stored_submission({"submission": {"state": "submitted", "result": "paid", "outcome": "closed"}}) == {
        "state": "submitted"}
    assert is_closed_finding({"submission": {"state": "unsubmitted"}}) is False
    assert is_closed_finding({"submission": {"state": "submitted-closed"}}) is True
    with pytest.raises(ValueError, match="invalid submission state"):
        normalize_submission({"state": "raw"})
