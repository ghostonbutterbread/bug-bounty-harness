from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "agents" / "blockers.py"


def run_cli(tmp_path: Path, *args: str) -> dict:
    env = os.environ.copy()
    core_source = env.get("BOUNTY_CORE_TEST_SOURCE")
    if core_source:
        env["PYTHONPATH"] = core_source
    result = subprocess.run([sys.executable, str(CLI), "--root", str(tmp_path), *args], cwd=ROOT, capture_output=True, text=True, env=env, check=True)
    return json.loads(result.stdout)


def record_external_blocker(tmp_path: Path, *, run_id: str = "run-1", blocker_key: str = "human-verification") -> dict:
    return run_cli(
        tmp_path, "record", "--program", "ad-signal", "--producer", "access-control", "--run-id", run_id,
        "--subject", "https://ads.example.test/campaigns", "--test-scope", "access-control:horizontal:campaign",
        "--blocker-key", blocker_key, "--blocker-type", "auth-state",
        "--reason", "normal setup completed but human-only identity verification is pending", "--unblock-condition", "Ryushe completes identity verification",
        "--remediation-evidence", "attempt: owned signup and normal setup completed; verification prompt requires human action",
        "--account-ref", "green", "--account-ref", "magenta", "--fixture", "campaign",
    )


def test_check_finds_known_external_blocker_and_preserves_its_next_action(tmp_path):
    record_external_blocker(tmp_path)
    checked = run_cli(
        tmp_path, "check", "--program", "ad-signal", "--subject", "https://ads.example.test/campaigns",
        "--test-scope", "access-control:horizontal:campaign", "--blocker-key", "human-verification",
    )

    assert checked["known_blocker"] is True
    assert checked["blockers"][0]["unblock_condition"] == "Ryushe completes identity verification"
    assert "known blocker is not permission to stop" in checked["remediation_first"]
    assert "If the prerequisite remains outside" in checked["next_action"]


def test_open_blocker_requires_remediation_evidence(tmp_path):
    result = subprocess.run(
        [
            sys.executable, str(CLI), "--root", str(tmp_path), "record", "--program", "ad-signal",
            "--producer", "access-control", "--run-id", "run-1", "--subject", "https://ads.example.test/campaigns",
            "--test-scope", "access-control:horizontal:campaign", "--blocker-key", "human-verification",
            "--blocker-type", "auth-state", "--reason", "human verification pending",
            "--unblock-condition", "Ryushe completes identity verification",
        ],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": os.environ.get("BOUNTY_CORE_TEST_SOURCE", "")},
    )
    assert result.returncode != 0
    assert "remediation-evidence" in result.stderr


def test_completion_brief_lists_only_open_blockers_from_that_run(tmp_path):
    record_external_blocker(tmp_path, run_id="run-current")
    record_external_blocker(tmp_path, run_id="run-other", blocker_key="other-fixture")
    brief = run_cli(tmp_path, "brief", "--program", "ad-signal", "--run-id", "run-current")

    assert brief["open_blocker_count"] == 1
    assert brief["what_happened"] == "The run completed with 1 external blocker(s) left open."
    assert brief["next_to_push"] == ["Ryushe completes identity verification"]
    assert brief["open_blockers"][0]["blocker_key"] == "human-verification"


def test_resolved_event_removes_open_blocker_from_check_and_brief(tmp_path):
    record_external_blocker(tmp_path, run_id="run-current")
    resolved = run_cli(
        tmp_path, "record", "--program", "ad-signal", "--producer", "access-control", "--run-id", "run-resolution",
        "--subject", "https://ads.example.test/campaigns", "--test-scope", "access-control:horizontal:campaign",
        "--blocker-key", "human-verification", "--blocker-type", "auth-state", "--state", "resolved",
        "--reason", "normal owned fixture verified after human setup",
    )
    assert resolved["lifecycle"] == "resolved"

    checked = run_cli(
        tmp_path, "check", "--program", "ad-signal", "--subject", "https://ads.example.test/campaigns",
        "--test-scope", "access-control:horizontal:campaign", "--blocker-key", "human-verification",
    )
    brief = run_cli(tmp_path, "brief", "--program", "ad-signal", "--run-id", "run-current")
    assert checked["known_blocker"] is False
    assert brief["open_blocker_count"] == 0


def test_blocker_cli_has_no_coverage_gate(tmp_path):
    result = subprocess.run(
        [sys.executable, str(CLI), "--root", str(tmp_path), "query", "--program", "ad-signal", "--intent", "coverage"],
        cwd=ROOT, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": os.environ.get("BOUNTY_CORE_TEST_SOURCE", "")},
    )
    assert result.returncode != 0
    assert "coverage" in result.stderr


def test_check_does_not_require_or_create_a_blocker(tmp_path):
    (tmp_path / "web_bounty" / "ad-signal" / "web").mkdir(parents=True)
    checked = run_cli(
        tmp_path, "check", "--program", "ad-signal", "--subject", "https://ads.example.test/campaigns",
        "--test-scope", "access-control:horizontal:campaign",
    )

    assert checked == {
        "known_blocker": False, "blockers": [], "related_blockers": [], "open_blockers_total": 0,
        "remediation_first": "First determine whether this agent can now clear the prerequisite through normal authorized work, including permitted signup/free-trial enrollment, owned-account or fixture creation, feature setup, or bounded login recovery. If it can, perform that work and freshly verify the flow; a known blocker is not permission to stop.",
        "next_action": "No known external blocker matches this scope. Continue normal work; record one only after feasible authorized remediation is exhausted and the remaining action is outside the agent's authority.",
    }


def record_open(tmp_path: Path, *, run_id: str, subject: str, scope: str = "bola:orders", key: str = "second-tenant") -> dict:
    return run_cli(
        tmp_path, "record", "--program", "ad-signal", "--producer", "a", "--run-id", run_id, "--subject", subject,
        "--test-scope", scope, "--blocker-key", key, "--blocker-type", "account-capability", "--reason", "one tenant only",
        "--unblock-condition", "a second tenant", "--remediation-evidence", "tried",
    )


def close(tmp_path: Path, *, state: str, subject: str, scope: str = "bola:orders", key: str = "second-tenant") -> dict:
    return run_cli(
        tmp_path, "record", "--program", "ad-signal", "--producer", "b", "--run-id", "run-close", "--subject", subject,
        "--test-scope", scope, "--blocker-key", key, "--blocker-type", "account-capability", "--reason", "done",
        "--state", state,
    )


def open_subjects(tmp_path: Path) -> dict[str, list[str]]:
    """The open subjects each read reports for the one key these tests use."""
    base = ("--program", "ad-signal")
    checked = run_cli(tmp_path, "check", *base, "--subject", "x", "--test-scope", "y", "--blocker-key", "second-tenant")
    return {name: sorted(row["subject"] for row in rows) for name, rows in {
        "check": checked["blockers"],
        "list": run_cli(tmp_path, "list", *base)["open_blockers"],
        "active": run_cli(tmp_path, "query", *base, "--intent", "active")["events"],
    }.items()}


def test_every_read_agrees_on_what_a_shared_blocker_key_still_blocks(tmp_path):
    record_open(tmp_path, run_id="run-1", subject="GET /orders")
    record_open(tmp_path, run_id="run-2", subject="GET /invoices")
    assert set(map(tuple, open_subjects(tmp_path).values())) == {("GET /invoices", "GET /orders")}
    # A later run hitting the same blocker does not take it out of the first run's brief.
    record_open(tmp_path, run_id="run-2", subject="GET /orders")
    brief = run_cli(tmp_path, "brief", "--program", "ad-signal", "--run-id", "run-1")
    assert [row["subject"] for row in brief["open_blockers"]] == ["GET /orders"]

    close(tmp_path, state="superseded", subject="GET /orders")
    assert set(map(tuple, open_subjects(tmp_path).values())) == {("GET /invoices",)}
    close(tmp_path, state="resolved", subject="GET /somewhere-else")
    assert set(map(tuple, open_subjects(tmp_path).values())) == {()}
    assert run_cli(tmp_path, "brief", "--program", "ad-signal", "--run-id", "run-2")["open_blocker_count"] == 0
    record_open(tmp_path, run_id="run-3", subject="GET /refunds")
    assert set(map(tuple, open_subjects(tmp_path).values())) == {("GET /refunds",)}


def test_active_query_honors_the_blocker_key(tmp_path):
    record_open(tmp_path, run_id="run-1", subject="GET /orders")
    record_open(tmp_path, run_id="run-1", subject="GET /orders", key="egress")
    active = run_cli(tmp_path, "query", "--program", "ad-signal", "--intent", "active", "--blocker-key", "egress")
    assert [row["blocker_key"] for row in active["events"]] == ["egress"]


def test_a_redacted_subject_is_still_found_by_the_words_that_recorded_it(tmp_path):
    place = ("--program", "ad-signal", "--subject", "GET /orders?token=abc123", "--test-scope", "authorization:orders")
    stored = record_open(tmp_path, run_id="run-1", subject="GET /orders?token=abc123", scope="authorization:orders",
                         key="session:second-tenant")
    assert "REDACTED" in stored["subject"] and "REDACTED" in stored["test_scope"] and "REDACTED" in stored["blocker_key"]
    assert run_cli(tmp_path, "check", *place)["known_blocker"] is True
    assert run_cli(tmp_path, "check", *place, "--blocker-key", "session:second-tenant")["known_blocker"] is True
    for intent in ("active", "events"):
        assert len(run_cli(tmp_path, "query", *place, "--intent", intent)["events"]) == 1
    # Two redacted scopes have nothing in common just because both say REDACTED.
    other = run_cli(tmp_path, "check", "--program", "ad-signal", "--subject", "avatar upload", "--test-scope", "password:reset")
    assert other["related_blockers"] == []


def test_same_subject_or_scope_leads_the_related_blockers(tmp_path):
    record_open(tmp_path, run_id="run-1", subject="export worker invoice pdf download", scope="ssrf:worker", key="a-words")
    record_open(tmp_path, run_id="run-1", subject="PATCH /members", scope="race:export", key="b-scope")
    record_open(tmp_path, run_id="run-1", subject="invoice export worker", scope="lfi", key="c-subject")
    checked = run_cli(tmp_path, "check", "--program", "ad-signal", "--subject", "invoice export worker",
                      "--test-scope", "race:export")
    assert [row["blocker_key"] for row in checked["related_blockers"]] == ["c-subject", "b-scope", "a-words"]


def test_brief_counts_every_open_blocker_past_the_limit(tmp_path):
    for key in ("a", "b"):
        run_cli(tmp_path, "record", "--program", "acme", "--producer", "hunter", "--run-id", "run", "--subject", key,
                "--test-scope", key, "--blocker-key", key, "--blocker-type", "auth-state", "--reason", "r",
                "--unblock-condition", "u", "--remediation-evidence", "attempt:run:1")
    out = run_cli(tmp_path, "brief", "--program", "acme", "--run-id", "run", "--limit", "1")
    assert (out["open_blocker_count"], len(out["open_blockers"])) == (2, 1)
    assert "2 external blocker(s)" in out["what_happened"] and "Showing 1" in out["what_happened"]


def test_a_read_of_a_lane_that_does_not_exist_says_so_and_creates_nothing(tmp_path):
    """"No known blocker" for a mistyped program was the same answer as for a real one."""
    place = ("--subject", "s", "--test-scope", "t")
    for args in (("check", "--program", "ad-signl", *place), ("list", "--program", "ad-signl"),
                 ("query", "--program", "ad-signl")):
        assert "no program lane at" in run_cli(tmp_path, *args)["warning"]
    assert list(tmp_path.iterdir()) == []


def test_query_keeps_the_newest_events_and_counts_the_rest(tmp_path):
    for number in range(4):
        record_open(tmp_path, run_id=f"run-{number}", subject=f"https://a.example.test/{number}")
    shown = run_cli(tmp_path, "query", "--program", "ad-signal", "--limit", "2")
    assert [row["run_id"] for row in shown["events"]] == ["run-2", "run-3"]
    assert shown["older_not_shown"] == 2
    assert "older_not_shown" not in run_cli(tmp_path, "query", "--program", "ad-signal")
