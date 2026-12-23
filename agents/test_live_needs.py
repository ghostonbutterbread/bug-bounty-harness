from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "agents" / "live_needs.py"
PROGRAM = "demo"


def _env() -> dict[str, str]:
    env = os.environ.copy()
    core_source = env.get("BOUNTY_CORE_TEST_SOURCE")
    if core_source:
        env["PYTHONPATH"] = core_source
    return env


def test_live_needs_honors_harness_shared_base_when_root_is_omitted(tmp_path: Path) -> None:
    shared_base = tmp_path / "shared" / "web_bounty"
    env = {**_env(), "HARNESS_SHARED_BASE": str(shared_base)}
    result = subprocess.run(
        [
            sys.executable,
            str(CLI),
            "create",
            "--program",
            PROGRAM,
            "--kind",
            "dom-state",
            "--title",
            "Shared base smoke",
            "--question",
            "Does the lane resolve through HARNESS_SHARED_BASE?",
            "--done-when",
            "A need is stored under the configured shared base.",
            "--target-json",
            '{"host":"app.example.test"}',
            "--created-by",
            "agent-a",
            "--run-id",
            "run-1",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert (shared_base / PROGRAM / "web" / "live_needs" / "live_needs.sqlite").exists()


def _run(
    tmp_path: Path,
    *args: str,
    expect: int = 0,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [sys.executable, str(CLI), "--root", str(tmp_path), *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=_env(),
    )
    if check:
        assert result.returncode == expect, (
            f"expected exit {expect}, got {result.returncode}\n"
            f"stdout: {result.stdout}\nstderr: {result.stderr}"
        )
    return result


def run_cli(tmp_path: Path, *args: str, expect: int = 0) -> dict:
    result = _run(tmp_path, *args, expect=expect)
    return json.loads(result.stdout)


def create_need(
    tmp_path: Path,
    *,
    kind: str = "dom-state",
    title: str = "Inspect invite dialog controls",
    question: str = "Which controls exist in the invite people dialog?",
    done_when: str = "A DOM control capture lists the dialog inputs and buttons.",
    subject: str | None = None,
    target: dict | None = None,
    target_host: str = "app.example.test",
    clues: object | None = None,
    evidence_refs: tuple[str, ...] = (),
    wake_when: str | None = None,
    priority: str = "normal",
    created_by: str = "agent-a",
    run_id: str = "run-1",
    dedupe_key: str | None = None,
) -> dict:
    target_json = target if target is not None else {"host": target_host, "path": "/settings/people"}
    args = [
        "create",
        "--program",
        PROGRAM,
        "--kind",
        kind,
        "--title",
        title,
        "--question",
        question,
        "--done-when",
        done_when,
        "--target-json",
        json.dumps(target_json),
        "--clues-json",
        json.dumps(clues if clues is not None else []),
        "--priority",
        priority,
        "--created-by",
        created_by,
        "--run-id",
        run_id,
    ]
    if subject is not None:
        args.extend(["--subject", subject])
    if wake_when is not None:
        args.extend(["--wake-when", wake_when])
    if dedupe_key is not None:
        args.extend(["--dedupe-key", dedupe_key])
    for ref in evidence_refs:
        args.extend(["--evidence-ref", ref])
    return run_cli(tmp_path, *args)


def claim_need(
    tmp_path: Path,
    need_id: str,
    *,
    agent_id: str = "looker-a",
    run_id: str = "look-run-1",
    ttl_seconds: int = 60,
) -> dict:
    return run_cli(
        tmp_path,
        "claim",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--agent-id",
        agent_id,
        "--run-id",
        run_id,
        "--ttl-seconds",
        str(ttl_seconds),
    )


def seed_captures(tmp_path: Path, *ids: str) -> None:
    """Put captured surface/control rows in the live map that receipts must point at."""
    app_map = tmp_path / "web_bounty" / PROGRAM / "web" / "recon" / "maps" / "_app"
    app_map.mkdir(parents=True, exist_ok=True)
    for value in ids:
        name = "surface-nodes.jsonl" if value.startswith("SN-") else "dom-controls.jsonl"
        with (app_map / name).open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"id": value}) + "\n")


def test_create_dedupes_active_need_and_attaches_requesters_and_evidence(tmp_path):
    first = create_need(tmp_path, evidence_refs=("attempt:1",))
    assert first["status"] == "queued"
    assert first["need_id"].startswith("LN-")
    assert first["deduplicated"] is False
    assert len(first["dedupe_key"]) == 64
    assert first["evidence_refs"] == ["attempt:1"]

    second = create_need(
        tmp_path,
        title="Different title for the same logical need",
        evidence_refs=("attempt:2", "attempt:1"),
        created_by="agent-b",
        run_id="run-2",
    )
    assert second["need_id"] == first["need_id"]
    assert second["deduplicated"] is True
    assert second["evidence_refs"] == ["attempt:1", "attempt:2"]

    shown = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", first["need_id"])
    assert [row["agent_id"] for row in shown["requesters"]] == ["agent-a", "agent-b"]
    assert shown["requesters"][0]["evidence_refs"] == ["attempt:1"]
    assert shown["requesters"][1]["evidence_refs"] == ["attempt:2", "attempt:1"]
    assert [event["event_type"] for event in shown["events"]] == ["created", "requested"]
    assert shown["events"][1]["payload"]["deduplicated"] is True
    assert shown["events"][1]["actor"] == "agent-b"

    explicit_one = create_need(
        tmp_path,
        kind="chunk-surface",
        question="Which chunk loads the invite flow?",
        dedupe_key="manual-key",
        priority="high",
    )
    explicit_two = create_need(
        tmp_path,
        kind="chunk-surface",
        question="A different question using the same explicit key",
        dedupe_key="manual-key",
    )
    assert explicit_one["need_id"] != first["need_id"]
    assert explicit_two["need_id"] == explicit_one["need_id"]
    assert explicit_two["deduplicated"] is True


def test_repeat_raises_priority_and_says_when_the_need_is_not_queued(tmp_path):
    first = create_need(tmp_path)
    run_cli(tmp_path, "block", "--program", PROGRAM, "--need-id", first["need_id"],
            "--reason", "no account", "--actor", "agent-a")
    repeat = create_need(tmp_path, priority="high", clues=["chunk 42"], created_by="agent-b", run_id="run-2")
    assert (repeat["need_id"], repeat["priority"], repeat["status"]) == (first["need_id"], "high", "blocked")
    assert "reopen" in repeat["note"]
    shown = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", first["need_id"])
    assert shown["events"][-1]["payload"]["clues"] == ["chunk 42"]
    lower = create_need(tmp_path, priority="low", created_by="agent-c", run_id="run-3")
    assert lower["priority"] == "high"


def test_claim_conflict_expiry_takeover_and_stale_token_rejection(tmp_path):
    need = create_need(tmp_path)
    need_id = need["need_id"]
    first = claim_need(tmp_path, need_id, agent_id="agent-a", run_id="run-1", ttl_seconds=1)
    assert first["status"] == "claimed"
    assert first["owner"] == {"agent_id": "agent-a", "run_id": "run-1"}
    assert first["claim_token"]
    assert first["expires_at"]
    token_one = first["claim_token"]

    conflict = _run(
        tmp_path,
        "claim",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--agent-id",
        "agent-b",
        "--run-id",
        "run-2",
        expect=2,
    )
    assert "already claimed" in conflict.stderr
    assert token_one not in conflict.stderr

    time.sleep(1.15)
    second = claim_need(tmp_path, need_id, agent_id="agent-b", run_id="run-2", ttl_seconds=30)
    assert second["status"] == "claimed"
    assert second["takeover"] is True
    assert second["claim_token"] != token_one
    assert second["owner"] == {"agent_id": "agent-b", "run_id": "run-2"}

    stale = _run(
        tmp_path,
        "renew",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token_one,
        "--agent-id",
        "agent-a",
        "--run-id",
        "run-1",
        "--ttl-seconds",
        "30",
        expect=2,
    )
    assert "stale" in stale.stderr

    shown = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", need_id)
    event_types = [event["event_type"] for event in shown["events"]]
    assert event_types[:4] == ["created", "claimed", "expired", "claimed"]
    assert shown["claim"]["agent_id"] == "agent-b"
    assert shown["claim"]["active"] is True
    assert token_one not in json.dumps(shown)
    assert second["claim_token"] not in json.dumps(shown)


def test_renew_requires_matching_token_agent_and_run_and_never_leaks_token(tmp_path):
    need = create_need(tmp_path)
    need_id = need["need_id"]
    claimed = claim_need(tmp_path, need_id, agent_id="looker-a", run_id="run-7", ttl_seconds=5)
    token = claimed["claim_token"]
    original_expiry = claimed["expires_at"]

    wrong_token = _run(
        tmp_path,
        "renew",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        "not-the-token",
        "--agent-id",
        "looker-a",
        "--run-id",
        "run-7",
        expect=2,
    )
    assert "stale" in wrong_token.stderr or "invalid" in wrong_token.stderr

    wrong_agent = _run(
        tmp_path,
        "renew",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--agent-id",
        "looker-b",
        "--run-id",
        "run-7",
        expect=2,
    )
    assert "stale" in wrong_agent.stderr or "invalid" in wrong_agent.stderr

    wrong_run = _run(
        tmp_path,
        "renew",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--agent-id",
        "looker-a",
        "--run-id",
        "run-8",
        expect=2,
    )
    assert "stale" in wrong_run.stderr or "invalid" in wrong_run.stderr

    renewed = run_cli(
        tmp_path,
        "renew",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--agent-id",
        "looker-a",
        "--run-id",
        "run-7",
        "--ttl-seconds",
        "60",
    )
    assert renewed["status"] == "claimed"
    assert renewed["expires_at"] > original_expiry
    assert renewed["claim"]["active"] is True
    assert renewed["claim"]["claim_token"] == "REDACTED"
    assert token not in json.dumps(renewed)

    shown = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", need_id)
    listed = run_cli(tmp_path, "list", "--program", PROGRAM)
    assert shown["claim"]["claim_token"] == "REDACTED"
    assert listed["needs"][0]["claim"]["claim_token"] == "REDACTED"
    assert token not in json.dumps(shown)
    assert token not in json.dumps(listed)
    assert [event["event_type"] for event in shown["events"]] == ["created", "claimed", "renewed"]

    db_path = tmp_path / "web_bounty" / PROGRAM / "web" / "live_needs" / "live_needs.sqlite"
    assert db_path.exists()
    assert token.encode() not in db_path.read_bytes()
    assert hashlib.sha256(token.encode()).hexdigest().encode() in db_path.read_bytes()
    with sqlite3.connect(db_path) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"


def test_fulfill_predicates_and_receipt_preservation(tmp_path):
    seed_captures(tmp_path, "SN-111111111111", "DC-222222222222")
    need = create_need(tmp_path)
    need_id = need["need_id"]
    claim = claim_need(tmp_path, need_id)
    token = claim["claim_token"]

    missing_assertion = _run(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--outcome",
        "fulfilled",
        "--surface-node",
        "SN-111111111111",
        expect=2,
    )
    assert "matched-assertion" in missing_assertion.stderr

    missing_ref = _run(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--outcome",
        "fulfilled",
        "--matched-assertion",
        "Invite dialog is visible for the owner",
        expect=2,
    )
    assert "result reference" in missing_ref.stderr

    missing_blocked_reason = _run(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--outcome",
        "blocked",
        expect=2,
    )
    assert "blocked" in missing_blocked_reason.stderr

    missing_gap = _run(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--outcome",
        "partial",
        expect=2,
    )
    assert "partial" in missing_gap.stderr

    fulfilled = run_cli(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--outcome",
        "fulfilled",
        "--surface-node",
        "SN-111111111111",
        "--dom-control",
        "DC-222222222222",
        "--ref",
        "attempt:42",
        "--matched-assertion",
        "Invite dialog is visible for the owner",
        "--observed-build",
        "20261221-22-00ae55b",
        "--auth-state",
        "user:blue",
    )
    assert fulfilled["status"] == "fulfilled"
    receipt = fulfilled["receipt"]
    assert receipt["outcome"] == "fulfilled"
    assert receipt["surface_nodes"] == ["SN-111111111111"]
    assert receipt["dom_controls"] == ["DC-222222222222"]
    assert receipt["refs"] == ["attempt:42"]
    assert receipt["matched_assertions"] == ["Invite dialog is visible for the owner"]
    assert receipt["observed_build"] == "20261221-22-00ae55b"
    assert receipt["auth_state"] == "user:blue"

    shown = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", need_id)
    assert shown["need"]["status"] == "fulfilled"
    assert shown["receipt"] == receipt
    assert shown["result"] == receipt
    assert shown["events"][-1]["event_type"] == "fulfilled"
    assert shown["events"][-1]["payload"]["surface_nodes"] == ["SN-111111111111"]
    assert token not in json.dumps(shown)

    post_fulfill_renew = _run(
        tmp_path,
        "renew",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token,
        "--agent-id",
        "looker-a",
        "--run-id",
        "look-run-1",
        expect=2,
    )
    assert "stale" in post_fulfill_renew.stderr


def test_fulfill_partial_and_blocked_outcomes_accept_gaps_and_wake_condition(tmp_path):
    seed_captures(tmp_path, "SN-aaaaaaaaaaaa")
    partial_need = create_need(
        tmp_path,
        question="Partial DOM capture?",
        title="Partial DOM capture",
    )
    partial_claim = claim_need(tmp_path, partial_need["need_id"])
    assert partial_claim["claim_token"].startswith("lnt_")
    partial = run_cli(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        partial_need["need_id"],
        "--claim-token",
        partial_claim["claim_token"],
        "--outcome",
        "partial",
        "--surface-node",
        "SN-aaaaaaaaaaaa",
        "--gap",
        "Dialog only rendered in the top frame",
    )
    assert partial["status"] == "partial"
    assert partial["receipt"]["gaps"] == ["Dialog only rendered in the top frame"]
    assert partial["receipt"]["surface_nodes"] == ["SN-aaaaaaaaaaaa"]

    blocked_need = create_need(
        tmp_path,
        question="Blocked DOM capture?",
        title="Blocked DOM capture",
    )
    blocked_claim = claim_need(tmp_path, blocked_need["need_id"])
    blocked = run_cli(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        blocked_need["need_id"],
        "--claim-token",
        blocked_claim["claim_token"],
        "--outcome",
        "blocked",
        "--gap",
        "Invite email inbox is not accessible",
        "--wake-when",
        "Owned inbox access is restored",
    )
    assert blocked["status"] == "blocked"
    assert blocked["need"]["block"]["wake_when"] == "Owned inbox access is restored"
    assert blocked["receipt"]["gaps"] == ["Invite email inbox is not accessible"]
    assert blocked["receipt"]["wake_when"] == "Owned inbox access is restored"


def test_consume_then_reopen_preserves_receipt_in_events_and_requeues(tmp_path):
    seed_captures(tmp_path, "DC-333333333333")
    need = create_need(tmp_path)
    need_id = need["need_id"]
    claim = claim_need(tmp_path, need_id)
    token_one = claim["claim_token"]
    fulfilled = run_cli(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token_one,
        "--outcome",
        "fulfilled",
        "--dom-control",
        "DC-333333333333",
        "--matched-assertion",
        "Email field exists in the dialog",
    )
    original_receipt = fulfilled["receipt"]

    consumed = run_cli(
        tmp_path,
        "consume",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
    )
    assert consumed["status"] == "consumed"
    assert consumed["need"]["receipt"] == original_receipt

    shown_consumed = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", need_id)
    assert shown_consumed["need"]["status"] == "consumed"
    assert shown_consumed["events"][-1]["event_type"] == "consumed"

    reopened = run_cli(
        tmp_path,
        "reopen",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--reason",
        "A new build changed the dialog layout",
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
    )
    assert reopened["status"] == "queued"
    assert reopened["revision"] == 2
    assert reopened["need"]["claim"] is None
    assert reopened["need"]["receipt"] is None

    shown = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", need_id)
    assert [event["event_type"] for event in shown["events"]] == [
        "created",
        "claimed",
        "fulfilled",
        "consumed",
        "reopened",
    ]
    reopened_event = shown["events"][-1]
    assert reopened_event["payload"]["previous_status"] == "consumed"
    assert reopened_event["payload"]["previous_receipt"] == original_receipt
    assert reopened_event["payload"]["previous_result"] == original_receipt
    assert reopened_event["payload"]["revision"] == 2

    reclaim = claim_need(tmp_path, need_id, agent_id="looker-b", run_id="run-9")
    assert reclaim["claim_token"] != token_one
    stale = _run(
        tmp_path,
        "renew",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--claim-token",
        token_one,
        "--agent-id",
        "looker-a",
        "--run-id",
        "look-run-1",
        expect=2,
    )
    assert "stale" in stale.stderr


def test_list_pagination_filters_claimable_and_no_item_loss(tmp_path):
    first = create_need(
        tmp_path,
        kind="dom-state",
        title="First",
        question="First unique question?",
        target_host="app.example.test",
        priority="high",
        created_by="agent-a",
        run_id="run-1",
    )
    second = create_need(
        tmp_path,
        kind="route-trigger",
        title="Second",
        question="Second unique question?",
        target_host="api.example.test",
        priority="normal",
        created_by="agent-b",
        run_id="run-2",
    )
    third = create_need(
        tmp_path,
        kind="chunk-surface",
        title="Third",
        question="Third unique question?",
        target_host="app.example.test",
        priority="low",
        created_by="agent-a",
        run_id="run-3",
    )
    fourth = create_need(
        tmp_path,
        kind="dom-state",
        title="Fourth",
        question="Fourth unique question?",
        target_host="app.example.test",
        priority="normal",
        created_by="agent-c",
        run_id="run-4",
    )
    all_ids = {need["need_id"] for need in (first, second, third, fourth)}

    default = run_cli(tmp_path, "list", "--program", PROGRAM)
    assert default["total"] == 4
    assert default["returned"] == 4
    assert default["offset"] == 0
    assert default["next_offset"] is None
    assert {need["need_id"] for need in default["needs"]} == all_ids

    page_one = run_cli(tmp_path, "list", "--program", PROGRAM, "--limit", "2", "--offset", "0")
    assert page_one["total"] == 4
    assert page_one["returned"] == 2
    assert page_one["offset"] == 0
    assert page_one["next_offset"] == 2
    page_two = run_cli(tmp_path, "list", "--program", PROGRAM, "--limit", "2", "--offset", "2")
    assert page_two["returned"] == 2
    assert page_two["next_offset"] is None
    page_ids = {need["need_id"] for need in page_one["needs"] + page_two["needs"]}
    assert page_ids == all_ids

    beyond = run_cli(tmp_path, "list", "--program", PROGRAM, "--offset", "99")
    assert beyond["total"] == 4
    assert beyond["returned"] == 0
    assert beyond["next_offset"] is None

    by_kind = run_cli(tmp_path, "list", "--program", PROGRAM, "--kind", "dom-state")
    assert {need["need_id"] for need in by_kind["needs"]} == {first["need_id"], fourth["need_id"]}
    by_host = run_cli(tmp_path, "list", "--program", PROGRAM, "--host", "api.example.test")
    assert [need["need_id"] for need in by_host["needs"]] == [second["need_id"]]
    by_creator = run_cli(tmp_path, "list", "--program", PROGRAM, "--created-by", "agent-a")
    assert {need["need_id"] for need in by_creator["needs"]} == {first["need_id"], third["need_id"]}
    by_run = run_cli(tmp_path, "list", "--program", PROGRAM, "--run-id", "run-2")
    assert [need["need_id"] for need in by_run["needs"]] == [second["need_id"]]

    claim_need(tmp_path, first["need_id"], agent_id="looker-a", run_id="look-run")
    claimable = run_cli(tmp_path, "list", "--program", PROGRAM, "--claimable")
    assert claimable["total"] == 3
    assert first["need_id"] not in {need["need_id"] for need in claimable["needs"]}

    queued_and_claimed = run_cli(
        tmp_path,
        "list",
        "--program",
        PROGRAM,
        "--status",
        "queued,claimed",
    )
    assert queued_and_claimed["total"] == 4
    claimed_only = run_cli(tmp_path, "list", "--program", PROGRAM, "--status", "claimed")
    assert claimed_only["total"] == 1
    assert claimed_only["needs"][0]["need_id"] == first["need_id"]

    repeat_status = run_cli(
        tmp_path,
        "list",
        "--program",
        PROGRAM,
        "--status",
        "queued",
        "--status",
        "claimed",
    )
    assert repeat_status["total"] == 4

    invalid_status = _run(
        tmp_path,
        "list",
        "--program",
        PROGRAM,
        "--status",
        "bogus",
        expect=2,
    )
    assert "invalid status" in invalid_status.stderr

    invalid_limit = _run(tmp_path, "list", "--program", PROGRAM, "--limit", "0", expect=2)
    assert "limit" in invalid_limit.stderr


def test_block_reopen_cancel_and_stale_lifecycle(tmp_path):
    need = create_need(tmp_path)
    need_id = need["need_id"]

    blocked = run_cli(
        tmp_path,
        "block",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--reason",
        "Requires an owned account with the paid feature",
        "--blocker-key",
        "paid-feature",
        "--wake-when",
        "An owned account has the feature enabled",
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
    )
    assert blocked["status"] == "blocked"
    assert blocked["need"]["block"] == {
        "reason": "Requires an owned account with the paid feature",
        "blocker_key": "paid-feature",
        "wake_when": "An owned account has the feature enabled",
    }

    reopened = run_cli(
        tmp_path,
        "reopen",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--reason",
        "Feature is now enabled on the owned account",
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
    )
    assert reopened["status"] == "queued"
    assert reopened["revision"] == 2
    assert reopened["need"]["block"] is None

    claim = claim_need(tmp_path, need_id)
    token = claim["claim_token"]
    missing_token = _run(
        tmp_path,
        "block",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--reason",
        "Blocked while claimed",
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
        expect=2,
    )
    assert "claim token" in missing_token.stderr

    wrong_token = _run(
        tmp_path,
        "block",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--reason",
        "Blocked while claimed",
        "--claim-token",
        "wrong-token",
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
        expect=2,
    )
    assert "stale" in wrong_token.stderr or "invalid" in wrong_token.stderr

    blocked_claimed = run_cli(
        tmp_path,
        "block",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--reason",
        "Blocked while claimed",
        "--claim-token",
        token,
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
    )
    assert blocked_claimed["status"] == "blocked"

    reopened_again = run_cli(
        tmp_path,
        "reopen",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--reason",
        "Retry after block",
        "--actor",
        "coordinator",
    )
    assert reopened_again["status"] == "queued"
    assert reopened_again["revision"] == 3

    cancelled = run_cli(
        tmp_path,
        "cancel",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--reason",
        "Target route was removed",
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
    )
    assert cancelled["status"] == "cancelled"
    assert cancelled["need"]["terminal"]["reason"] == "Target route was removed"
    assert cancelled["need"]["terminal"]["closed_by"] == "coordinator"

    show_cancelled = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", need_id)
    assert [event["event_type"] for event in show_cancelled["events"]] == [
        "created",
        "blocked",
        "reopened",
        "claimed",
        "blocked",
        "reopened",
        "cancelled",
    ]
    assert show_cancelled["events"][-1]["actor"] == "coordinator"

    for command in (
        ["claim", "--program", PROGRAM, "--need-id", need_id, "--agent-id", "a", "--run-id", "r"],
        [
            "reopen",
            "--program",
            PROGRAM,
            "--need-id",
            need_id,
            "--reason",
            "try again",
            "--actor",
            "coordinator",
        ],
        [
            "cancel",
            "--program",
            PROGRAM,
            "--need-id",
            need_id,
            "--reason",
            "again",
            "--actor",
            "coordinator",
        ],
        [
            "stale",
            "--program",
            PROGRAM,
            "--need-id",
            need_id,
            "--reason",
            "old",
            "--actor",
            "coordinator",
        ],
    ):
        _run(tmp_path, *command, expect=2)

    stale_need = create_need(
        tmp_path,
        question="Is this surface stale?",
        title="Stale surface",
    )
    stale = run_cli(
        tmp_path,
        "stale",
        "--program",
        PROGRAM,
        "--need-id",
        stale_need["need_id"],
        "--reason",
        "Surface no longer exists",
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
    )
    assert stale["status"] == "stale"
    assert stale["need"]["terminal"]["reason"] == "Surface no longer exists"
    _run(
        tmp_path,
        "claim",
        "--program",
        PROGRAM,
        "--need-id",
        stale_need["need_id"],
        "--agent-id",
        "a",
        "--run-id",
        "r",
        expect=2,
    )
    _run(
        tmp_path,
        "reopen",
        "--program",
        PROGRAM,
        "--need-id",
        stale_need["need_id"],
        "--reason",
        "again",
        "--actor",
        "coordinator",
        expect=2,
    )


def test_active_dedupe_does_not_merge_unreachable_or_cancelled_needs(tmp_path):
    first = create_need(tmp_path, question="Same question for unreachable?")
    claim = claim_need(tmp_path, first["need_id"])
    unreachable = run_cli(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        first["need_id"],
        "--claim-token",
        claim["claim_token"],
        "--outcome",
        "unreachable",
        "--gap",
        "The target build does not expose this dialog",
    )
    assert unreachable["status"] == "unreachable"

    second = create_need(tmp_path, question="Same question for unreachable?")
    assert second["need_id"] != first["need_id"]
    assert second["deduplicated"] is False

    run_cli(
        tmp_path,
        "cancel",
        "--program",
        PROGRAM,
        "--need-id",
        second["need_id"],
        "--reason",
        "No longer needed",
        "--actor",
        "coordinator",
    )
    third = create_need(tmp_path, question="Same question for unreachable?")
    assert third["need_id"] != second["need_id"]
    assert third["deduplicated"] is False


def test_concurrent_claims_allow_exactly_one_winner(tmp_path):
    need = create_need(tmp_path)
    need_id = need["need_id"]
    base = [
        sys.executable,
        str(CLI),
        "--root",
        str(tmp_path),
        "claim",
        "--program",
        PROGRAM,
        "--need-id",
        need_id,
        "--ttl-seconds",
        "30",
    ]
    processes = [
        subprocess.Popen(
            [*base, "--agent-id", "agent-a", "--run-id", "run-1"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=_env(),
        ),
        subprocess.Popen(
            [*base, "--agent-id", "agent-b", "--run-id", "run-2"],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=_env(),
        ),
    ]
    results = []
    for process in processes:
        stdout, stderr = process.communicate(timeout=30)
        results.append((process.returncode, stdout, stderr))
    assert sorted(code for code, _stdout, _stderr in results) == [0, 2]
    winners = [json.loads(stdout) for code, stdout, _stderr in results if code == 0]
    losers = [stderr for code, _stdout, stderr in results if code == 2]
    assert len(winners) == 1
    assert winners[0]["status"] == "claimed"
    assert "already claimed" in losers[0]
    shown = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", need_id)
    assert [event["event_type"] for event in shown["events"]] == ["created", "claimed"]
    assert shown["claim"]["agent_id"] == winners[0]["agent_id"]


def test_reopen_rejects_conflicting_active_need_after_consumed_or_unreachable(tmp_path):
    seed_captures(tmp_path, "SN-aaaaaaaaaaaa")
    consumed_first = create_need(tmp_path, question="Consumed reopen collision")
    claim = claim_need(tmp_path, consumed_first["need_id"])
    run_cli(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        consumed_first["need_id"],
        "--claim-token",
        claim["claim_token"],
        "--outcome",
        "fulfilled",
        "--surface-node",
        "SN-aaaaaaaaaaaa",
        "--matched-assertion",
        "state captured",
    )
    run_cli(
        tmp_path,
        "consume",
        "--program",
        PROGRAM,
        "--need-id",
        consumed_first["need_id"],
        "--actor",
        "coordinator",
    )
    consumed_replacement = create_need(tmp_path, question="Consumed reopen collision")
    assert consumed_replacement["need_id"] != consumed_first["need_id"]
    consumed_reopen = _run(
        tmp_path,
        "reopen",
        "--program",
        PROGRAM,
        "--need-id",
        consumed_first["need_id"],
        "--reason",
        "Reopen old request",
        "--actor",
        "coordinator",
        expect=2,
    )
    assert "active need" in consumed_reopen.stderr

    unreachable_first = create_need(tmp_path, question="Unreachable reopen collision")
    claim_unreachable = claim_need(tmp_path, unreachable_first["need_id"])
    run_cli(
        tmp_path,
        "fulfill",
        "--program",
        PROGRAM,
        "--need-id",
        unreachable_first["need_id"],
        "--claim-token",
        claim_unreachable["claim_token"],
        "--outcome",
        "unreachable",
        "--gap",
        "dialog not available",
    )
    unreachable_replacement = create_need(tmp_path, question="Unreachable reopen collision")
    assert unreachable_replacement["need_id"] != unreachable_first["need_id"]
    unreachable_reopen = _run(
        tmp_path,
        "reopen",
        "--program",
        PROGRAM,
        "--need-id",
        unreachable_first["need_id"],
        "--reason",
        "Reopen old request",
        "--actor",
        "coordinator",
        expect=2,
    )
    assert "active need" in unreachable_reopen.stderr


def test_block_event_preserves_claim_expired_boolean(tmp_path):
    need = create_need(tmp_path)
    claim = claim_need(tmp_path, need["need_id"])
    blocked = run_cli(
        tmp_path,
        "block",
        "--program",
        PROGRAM,
        "--need-id",
        need["need_id"],
        "--reason",
        "Blocked while claimed",
        "--claim-token",
        claim["claim_token"],
        "--actor",
        "coordinator",
        "--run-id",
        "run-c",
    )
    assert blocked["status"] == "blocked"
    shown = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", need["need_id"])
    blocked_event = next(event for event in shown["events"] if event["event_type"] == "blocked")
    assert blocked_event["payload"]["claim_expired"] is False
    assert "claim_token_expired" not in blocked_event["payload"]


def test_fulfill_rejects_ids_that_were_never_captured(tmp_path):
    seed_captures(tmp_path, "SN-111111111111")
    need_id = create_need(tmp_path)["need_id"]
    token = claim_need(tmp_path, need_id)["claim_token"]
    fulfill = (
        "fulfill", "--program", PROGRAM, "--need-id", need_id, "--claim-token", token,
        "--outcome", "fulfilled", "--matched-assertion", "dialog captured",
        "--surface-node", "SN-111111111111",
    )
    rejected = _run(tmp_path, *fulfill, "--dom-control", "DC-999999999999", expect=2)
    assert "not in the live map: DC-999999999999" in rejected.stderr

    # The claim survives the typo, so the looker can retry with the right ID.
    assert run_cli(tmp_path, *fulfill)["status"] == "fulfilled"


def test_needs_for_one_chunk_or_state_merge_despite_different_wording(tmp_path):
    chunk = "https://static.canva.com/web/invite-dialog.8f3a.js"
    first = create_need(
        tmp_path, kind="chunk-trigger", question="Which UI state loads this chunk?",
        target={"host": "www.canva.com", "chunk": chunk},
    )
    second = create_need(
        tmp_path, kind="chunk-trigger", question="What do I click to get this loaded?",
        target={"host": "WWW.canva.com", "chunk": chunk + "#sha256=abc"}, clues=["Invite people"],
        created_by="agent-b", run_id="run-2",
    )
    assert second["need_id"] == first["need_id"]
    joined = run_cli(tmp_path, "show", "--program", PROGRAM, "--need-id", first["need_id"])["events"][-1]["payload"]
    assert joined["question"] == "What do I click to get this loaded?"
    assert joined["clues"] == ["Invite people"]

    other = create_need(
        tmp_path, kind="chunk-trigger", question="Which UI state loads this chunk?",
        target={"host": "www.canva.com", "chunk": chunk.replace("8f3a", "9c4b")},
    )
    assert other["need_id"] != first["need_id"]

    # Two design IDs are one route, but a route alone does not say what is missing.
    dialogs = [
        create_need(tmp_path, question=question, target={"host": "www.canva.com", "route": route, "state_key": "share"})
        for question, route in (("a?", "/design/DAGabc123XYZ/edit"), ("b?", "/design/DAFxyz987QRS/edit"))
    ]
    assert dialogs[0]["need_id"] == dialogs[1]["need_id"]
    writers = [
        create_need(tmp_path, question=question, target={"host": "www.canva.com", "route": "/settings/people"})
        for question in ("Which field feeds sink A?", "Which field feeds sink B?")
    ]
    assert writers[0]["need_id"] != writers[1]["need_id"]
