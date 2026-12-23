from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


def test_attempts_module_cli_fails_with_actionable_library_guidance(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    for command in (
        [sys.executable, "-m", "agents.attempts", "add", "--help"],
        [sys.executable, str(root / "agents/attempts.py"), "add", "--help"],
    ):
        result = subprocess.run(
            command, cwd=root, capture_output=True, text=True, check=False,
            env={**os.environ, "HOME": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1"},
        )
        assert result.returncode != 0
        assert "library" in result.stderr.lower()
        assert "agents.attempts" in result.stderr
        assert "docs/attempt-recording-contract.md" in result.stderr
        assert "bbh scripts/append_attempt.py --help" in result.stderr
    assert list(tmp_path.iterdir()) == []


def test_append_attempt_writes_required_fields_and_redacts_secrets(tmp_path: Path) -> None:
    from agents.attempts import append_attempt

    path = tmp_path / "attempts.jsonl"
    append_attempt(
        path,
        {
            "timestamp": "2026-08-06T00:00:00Z",
            "tool": "xss_framework",
            "target": "https://example.test/search?q=needle&nonce=secret-nonce",
            "outcome": "cold",
            "stop_reason": "marker_absent_raw_response",
            "request_headers": {"Cookie": "session=secret-cookie"},
        },
    )

    row = json.loads(path.read_text(encoding="utf-8"))
    assert row["outcome"] == "cold"
    assert "secret-nonce" not in json.dumps(row)
    assert "secret-cookie" not in json.dumps(row)
    assert row["request_headers"]["Cookie"] == "REDACTED"


def test_append_attempt_redacts_sensitive_key_value_forms_in_nonsecret_fields(tmp_path: Path) -> None:
    from agents.attempts import append_attempt

    path = tmp_path / "attempts.jsonl"
    append_attempt(
        path,
        {
            "timestamp": "2026-08-06T00:00:00Z",
            "tool": "xss_framework",
            "target": "https://example.test/search?q=needle",
            "outcome": "cold",
            "stop_reason": "raw_response_only_inconclusive",
            "body_snippet": "password=hunter2; session: session-value; cookie=crumb; token: bearer-token",
        },
    )

    serialized = path.read_text(encoding="utf-8")
    assert "password=REDACTED" in serialized
    assert "session: REDACTED" in serialized
    assert "cookie=REDACTED" in serialized
    assert "token: REDACTED" in serialized
    for secret in ("hunter2", "session-value", "crumb", "bearer-token"):
        assert secret not in serialized


def test_append_attempt_rejects_missing_required_fields(tmp_path: Path) -> None:
    from agents.attempts import append_attempt

    try:
        append_attempt(tmp_path / "attempts.jsonl", {"tool": "xss_framework"})
    except ValueError as exc:
        assert "timestamp" in str(exc)
    else:
        raise AssertionError("missing required fields must be rejected")


def test_attempts_are_written_as_core_events_and_queryable_by_generic_fields(tmp_path: Path) -> None:
    from agents.attempts import append_attempt, read_attempts

    path = tmp_path / "attempts.jsonl"
    stored = append_attempt(
        path,
        {
            "timestamp": "2026-08-06T00:00:00Z",
            "tool": "xss_framework",
            "target": "https://example.test/search?q=needle",
            "outcome": "warm",
            "stop_reason": "context_character_differential",
            "vuln_class": "xss",
        },
    )

    assert stored["schema_version"] == 1
    assert stored["producer"] == "xss_framework"
    assert stored["subject"] == "https://example.test/search?q=needle"
    assert stored["reason"] == "context_character_differential"
    assert stored["attempt_id"].startswith("A-")
    assert read_attempts(path, where={"vuln_class": "xss"}) == [stored]


def test_resolve_attempts_path_uses_generic_run_stream_not_vulnerability_filenames(tmp_path: Path) -> None:
    from agents.attempts import resolve_attempts_path

    path = resolve_attempts_path(
        "Example Program",
        run_id="run-test-001",
        lane="recon",
        root_override=tmp_path,
    )

    assert path == tmp_path / "web_bounty" / "Example_Program" / "recon" / "attempts" / "_runs" / "run-test-001" / "attempts.jsonl"
    assert "xss" not in str(path).lower()



def test_read_attempt_bucket_queries_all_runs_and_filters_without_exact_run_path(tmp_path: Path) -> None:
    from agents.attempts import append_attempt, read_attempt_bucket, resolve_attempts_path

    first = resolve_attempts_path("example", run_id="run-001", lane="recon", root_override=tmp_path)
    second = resolve_attempts_path("example", run_id="run-002", lane="recon", root_override=tmp_path)
    for path, timestamp, vuln_class in (
        (first, "2026-08-06T00:00:00Z", "lfi"),
        (second, "2026-08-07T00:00:00Z", "xss"),
    ):
        append_attempt(path, {
            "timestamp": timestamp,
            "tool": "test_agent",
            "target": "https://example.test/check",
            "outcome": "inert",
            "stop_reason": "test_fixture",
            "vuln_class": vuln_class,
        })

    all_rows = read_attempt_bucket("example", lane="recon", root_override=tmp_path)
    assert [row["vuln_class"] for row in all_rows] == ["xss", "lfi"]
    assert read_attempt_bucket("example", lane="recon", root_override=tmp_path, where={"vuln_class": "lfi"})[0]["run_id"] == "run-001"


def _bucket_attempt(outcome: str, timestamp: str = "2026-08-06T00:00:00Z") -> dict:
    return {"timestamp": timestamp, "tool": "test_agent", "target": "https://example.test/check",
            "outcome": outcome, "stop_reason": "test_fixture"}


def test_read_attempt_bucket_keeps_the_newest_matches_and_the_latest_written_runs(tmp_path: Path) -> None:
    from agents.attempts import append_attempt, read_attempt_bucket, resolve_attempts_path

    def stream(run_id: str) -> Path:
        return resolve_attempts_path("example", run_id=run_id, lane="web", root_override=tmp_path)

    for number in range(8):  # a batch shares one timestamp, so order within the file decides
        append_attempt(stream("aaa-newest-run"), _bucket_attempt(f"n{number}", "2026-08-09T00:00:00Z"))
    for number in range(3):  # sorts after the newest run by name, was written before it
        append_attempt(stream(f"zzz-old-{number}"), _bucket_attempt(f"old{number}"))
        os.utime(stream(f"zzz-old-{number}"), (1, 1))

    rows = read_attempt_bucket("example", lane="web", root_override=tmp_path, limit=3, run_limit=1)
    assert [row["outcome"] for row in rows] == ["n7", "n6", "n5"]


def test_attempts_need_a_lane(tmp_path: Path) -> None:
    from agents.attempts import read_attempt_bucket, resolve_attempts_path

    with pytest.raises(TypeError, match="lane"):
        read_attempt_bucket("example", root_override=tmp_path)
    with pytest.raises(TypeError, match="lane"):
        resolve_attempts_path("example", run_id="run-1", root_override=tmp_path)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("empty", [None, "", "  "])
def test_a_null_or_blank_required_field_is_missing(tmp_path: Path, empty: object) -> None:
    from agents.attempts import REQUIRED_ATTEMPT_FIELDS, append_attempt

    path = tmp_path / "attempts.jsonl"
    for field in REQUIRED_ATTEMPT_FIELDS:
        with pytest.raises(ValueError, match=f"missing required fields: {field}"):
            append_attempt(path, {**_bucket_attempt("inert"), field: empty})
    assert not path.exists()


def test_append_after_an_unterminated_last_line_keeps_both_rows(tmp_path: Path) -> None:
    from agents.attempts import append_attempt, read_attempts

    path = tmp_path / "attempts.jsonl"
    path.write_text(json.dumps(_bucket_attempt("hand-written")), encoding="utf-8")  # no newline
    append_attempt(path, _bucket_attempt("second"))
    append_attempt(path, _bucket_attempt("third"))
    assert [row["outcome"] for row in read_attempts(path)] == ["hand-written", "second", "third"]
    assert "\n\n" not in path.read_text(encoding="utf-8")


def test_resolve_attempts_path_without_create_leaves_storage_untouched(tmp_path: Path) -> None:
    from agents.attempts import resolve_attempts_path

    created = resolve_attempts_path("example", run_id="run-1", lane="web", root_override=tmp_path / "a")
    resolved = resolve_attempts_path("example", run_id="run-1", lane="web", root_override=tmp_path / "b", create=False)

    assert (tmp_path / "a/web_bounty/example/web/context/target_profile.json").is_file()
    assert resolved.relative_to(tmp_path / "b") == created.relative_to(tmp_path / "a")
    assert not (tmp_path / "b").exists()


def test_resolve_attempts_path_rejects_path_like_run_id(tmp_path: Path) -> None:
    from agents.attempts import resolve_attempts_path

    for invalid_run_id in ("../escape", ".", ".."):
        try:
            resolve_attempts_path("example", run_id=invalid_run_id, lane="web", root_override=tmp_path)
        except ValueError as exc:
            assert "path-safe" in str(exc)
        else:
            raise AssertionError(f"path-like run ID was accepted: {invalid_run_id!r}")
