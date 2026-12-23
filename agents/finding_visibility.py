"""Finding visibility rules for default work-selection surfaces."""

from __future__ import annotations

from typing import Any

SUBMISSION_STATES = frozenset({"not_submitted", "submitted", "dropped"})
SUBMISSION_RESULTS = frozenset({"valid", "duplicate"})
# Non-paying closes other than duplicate. They live under "outcome", not
# "result": every runtime reading the shared ledger validates "result" against
# the two values above, while older readers ignore an unknown key.
SUBMISSION_OUTCOMES = frozenset({"informative", "not_applicable", "out_of_scope"})


def normalize_submission(
    value: Any,
    *,
    report: str | None = None,
    result: str | None = None,
    outcome: str | None = None,
    bounty: str | None = None,
) -> dict[str, str]:
    """Return the small, operator-owned submission record for one finding."""
    incoming = value if isinstance(value, dict) else {}
    state = str(incoming.get("state") or "not_submitted").strip().lower()
    if state not in SUBMISSION_STATES:
        raise ValueError(f"invalid submission state: {state}; use one of {sorted(SUBMISSION_STATES)}")
    normalized = {"state": state}
    report_value = str((incoming.get("report") if report is None else report) or "").strip()
    if report_value:
        normalized["report"] = report_value
    result_value = str((incoming.get("result") if result is None else result) or "").strip().lower()
    if result_value:
        if result_value not in SUBMISSION_RESULTS:
            raise ValueError(f"invalid submission result: {result_value}; use one of {sorted(SUBMISSION_RESULTS)}")
        normalized["result"] = result_value
    outcome_value = str((incoming.get("outcome") if outcome is None else outcome) or "").strip().lower()
    if outcome_value:
        if outcome_value not in SUBMISSION_OUTCOMES:
            raise ValueError(f"invalid submission outcome: {outcome_value}; use one of {sorted(SUBMISSION_OUTCOMES)}")
        normalized["outcome"] = outcome_value
    bounty_value = str((incoming.get("bounty") if bounty is None else bounty) or "").strip()
    if bounty_value:
        normalized["bounty"] = bounty_value
    return normalized


def stored_submission(finding: dict[str, Any]) -> dict[str, str]:
    """A saved finding's submission record, for readers.

    Older findings carry states no writer accepts any more (``raw``, ``unsubmitted``).
    One of them must not fail the whole lane's read, so an unknown state reads as
    not submitted, and an unknown result or outcome is left out.
    """
    value = finding.get("submission")
    saved = dict(value) if isinstance(value, dict) else {}
    if str(saved.get("state") or "").strip().lower() == "submitted-closed":
        saved["state"] = "submitted"  # an old spelling of a real submission, never open work
    for key, known in (("state", SUBMISSION_STATES), ("result", SUBMISSION_RESULTS), ("outcome", SUBMISSION_OUTCOMES)):
        if str(saved.get(key) or "").strip().lower() not in known:
            saved.pop(key, None)
    return normalize_submission(saved)


def submission_state(finding: dict[str, Any]) -> str:
    return stored_submission(finding)["state"]


def is_confirmed_finding(finding: dict[str, Any]) -> bool:
    """Recognize both top-level and current v2 proof status."""
    current = finding.get("current")
    fields = [finding, current] if isinstance(current, dict) else [finding]
    return any(
        str(field.get("status") or "").strip().lower() == "confirmed"
        or str(field.get("review_tier") or field.get("tier") or "").strip().upper() == "CONFIRMED"
        for field in fields
    )


def is_closed_finding(finding: dict[str, Any]) -> bool:
    """True when a finding is visible for lookup/dedupe, not default new work."""
    submission = stored_submission(finding)
    return (
        is_confirmed_finding(finding)
        or submission["state"] != "not_submitted"
        or submission.get("result") == "duplicate"
    )


def visible_for_default_work(findings: list[dict[str, Any]], *, include_closed: bool = False) -> list[dict[str, Any]]:
    if include_closed:
        return list(findings)
    return [finding for finding in findings if not is_closed_finding(finding)]
