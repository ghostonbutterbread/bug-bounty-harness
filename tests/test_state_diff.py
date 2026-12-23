"""Offline tests for the deterministic state snapshot normalizer/differ."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from agents.state_diff import path_within

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "state_diff.py"


def _run(args: list[str], tmp_path: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        cwd=tmp_path,
    )


def _write(tmp_path: Path, name: str, value: object) -> Path:
    path = tmp_path / name
    if isinstance(value, str):
        path.write_text(value, encoding="utf-8")
    else:
        path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _changes_by_path(result: dict) -> dict[str, dict]:
    return {change["path"]: change for change in result["changes"]}


def test_normalize_drops_volatile_sorts_redacts_and_applies_filters(tmp_path: Path) -> None:
    snapshot = {
        "zeta": 1,
        "alpha": {"Timestamp": "t", "server_time": 2, "keep": "yes"},
        "updated_at": "drop by pattern",
        "Created_At": "drop case-insensitively",
        "meta": {"drop": True},
        "meta2": {"stay": True},
        "password": "hunter2",
        "Access_Token": "secret-token",
        "cookie": "sid=secret-cookie",
        "Authorization": "Bearer secret-auth",
        "api_key": "secret-key",
        "apikey": "secret-key-2",
        "private_key": "secret-private",
        "otp": "123456",
        "recovery": "recovery-code",
        "verification": "verify-code",
        "credential": "cred-value",
        "nested": {
            "secret": {"nested": "secret-value"},
            "visible": [{"idx": 2, "token": "array-token"}, {"idx": 1}],
        },
        "items": [{"value": "first"}, {"value": "second"}],
    }
    source = _write(tmp_path, "snapshot.json", snapshot)

    result = _run(
        [
            "normalize",
            "--input",
            str(source),
            "--ignore-field",
            "*_at",
            "--ignore-path",
            "/meta",
            "--ignore-path",
            "/items/0",
        ],
        tmp_path,
    )

    assert result.returncode == 0, result.stderr
    normalized = json.loads(result.stdout)
    assert list(normalized) == sorted(normalized)
    assert list(normalized["alpha"]) == ["keep"]
    assert list(normalized["nested"]["visible"][0]) == ["idx", "token"]
    assert normalized["meta2"] == {"stay": True}
    assert "meta" not in normalized
    assert "updated_at" not in normalized and "Created_At" not in normalized
    assert normalized["items"] == [{"value": "second"}]
    assert normalized["nested"]["secret"] == "[REDACTED]"
    for key in ("password", "Access_Token", "cookie", "Authorization", "api_key", "apikey",
                "private_key", "otp", "recovery", "verification", "credential"):
        assert normalized[key] == "[REDACTED]", key
    assert normalized["nested"]["visible"][0]["token"] == "[REDACTED]"
    for secret in ("hunter2", "secret-token", "secret-cookie", "secret-auth", "secret-key",
                   "secret-private", "123456", "recovery-code", "verify-code", "cred-value",
                   "secret-value", "array-token"):
        assert secret not in result.stdout


def test_redaction_catches_credential_keys_and_values_without_benign_overmatch(tmp_path: Path) -> None:
    snapshot = {
        "session_id": "session-value",
        "sid": "sid-value",
        "auth": "auth-value",
        "X-Auth": "xauth-value",
        "sessionId": "camel-session-value",
        "footprint": "keep-footprint",
        "secretary": "keep-secretary",
        "note": "Bearer abcdefgh123456",
        "blob": "eyJabcdefgh.abcdefghij.abcdefghijk",
        "link": "https://user:pass@example.test/path",
    }
    source = _write(tmp_path, "snapshot.json", snapshot)
    result = _run(["normalize", "--input", str(source)], tmp_path)
    assert result.returncode == 0, result.stderr
    normalized = json.loads(result.stdout)
    for key in ("session_id", "sid", "auth", "X-Auth", "sessionId", "note", "blob", "link"):
        assert normalized[key] == "[REDACTED]", key
    assert normalized["footprint"] == "keep-footprint"
    assert normalized["secretary"] == "keep-secretary"
    for secret in ("session-value", "sid-value", "auth-value", "xauth-value",
                   "camel-session-value", "abcdefgh123456", "user:pass"):
        assert secret not in result.stdout

def test_normalize_no_default_ignore_and_output_file(tmp_path: Path) -> None:
    snapshot = {
        "timestamp": "2026-01-01T00:00:00Z",
        "server_time": 1,
        "request_id": "req",
        "trace_id": "trace",
        "csrf": "csrf-value",
        "csrf_token": "csrf-secret",
        "nonce": "nonce-value",
        "safe": {"b": 2, "a": 1},
    }
    source = _write(tmp_path, "snapshot.json", snapshot)
    output = tmp_path / "normalized.json"

    result = _run(["normalize", "--input", str(source), "--output", str(output), "--no-default-ignore"], tmp_path)

    assert result.returncode == 0, result.stderr
    assert result.stdout == ""
    normalized = json.loads(output.read_text(encoding="utf-8"))
    for key in ("timestamp", "server_time", "request_id", "trace_id", "csrf", "nonce"):
        assert key in normalized
    assert normalized["csrf_token"] == "[REDACTED]"
    assert list(normalized["safe"]) == ["a", "b"]
    assert "csrf-secret" not in output.read_text(encoding="utf-8")


def test_diff_identical_snapshots_has_no_changes(tmp_path: Path) -> None:
    snapshot = {
        "readers": {"sessions": [{"id": "a", "role": "reader"}, {"id": "b", "role": "reader"}]},
        "timestamp": "different-one",
        "server_time": 1,
    }
    before = _write(tmp_path, "before.json", snapshot)
    after = _write(tmp_path, "after.json", {**snapshot, "timestamp": "different-two", "server_time": 99})

    result = _run(["diff", "--before", str(before), "--after", str(after), "--json"], tmp_path)

    assert result.returncode == 0, result.stderr
    body = json.loads(result.stdout)
    assert body == {
        "ok": True,
        "assertions": [],
        "changes": [],
        "summary": {"added": 0, "removed": 0, "changed": 0},
    }


def test_diff_reports_nested_added_removed_changed_and_markdown(tmp_path: Path) -> None:
    before = _write(tmp_path, "before.json", {
        "user": {"name": "same", "role": "reader", "old": 1},
        "removed": {"x": 2},
        "items": [1, 2],
    })
    after = _write(tmp_path, "after.json", {
        "user": {"name": "same", "role": "admin", "added": True},
        "added": {"y": 3},
        "items": [1, 2],
    })

    as_json = _run(["diff", "--before", str(before), "--after", str(after), "--json"], tmp_path)
    assert as_json.returncode == 0, as_json.stderr
    body = json.loads(as_json.stdout)
    assert body["ok"] is True
    changes = _changes_by_path(body)
    assert changes["/user/role"] == {
        "path": "/user/role", "change": "changed", "before": "reader", "after": "admin",
    }
    assert changes["/user/old"] == {
        "path": "/user/old", "change": "removed", "before": 1, "after": None,
    }
    assert changes["/user/added"] == {
        "path": "/user/added", "change": "added", "before": None, "after": True,
    }
    assert changes["/removed"] == {
        "path": "/removed", "change": "removed", "before": {"x": 2}, "after": None,
    }
    assert changes["/added"] == {
        "path": "/added", "change": "added", "before": None, "after": {"y": 3},
    }
    assert "/items" not in changes
    assert body["summary"] == {"added": 2, "removed": 2, "changed": 1}

    markdown = _run(["diff", "--before", str(before), "--after", str(after)], tmp_path)
    assert markdown.returncode == 0, markdown.stderr
    text = markdown.stdout
    assert "added: 2" in text
    assert "removed: 2" in text
    assert "changed: 1" in text
    assert "## Assertions" in text
    assert "## Changes" in text
    assert "/user/role" in text
    assert '"reader" -> "admin"' in text


def test_keyed_arrays_ignore_reorder_and_report_keyed_add_remove(tmp_path: Path) -> None:
    base = {
        "readers": {
            "sessions": [
                {"id": "a", "role": "reader", "token": "secret-a"},
                {"id": "b", "role": "reader"},
            ],
        },
    }
    reordered = {
        "readers": {
            "sessions": [
                {"id": "b", "role": "reader"},
                {"id": "a", "role": "reader", "token": "secret-a"},
            ],
        },
    }
    before = _write(tmp_path, "before.json", base)
    reordered_file = _write(tmp_path, "reordered.json", reordered)

    reorder_result = _run(
        ["diff", "--before", str(before), "--after", str(reordered_file), "--json"], tmp_path
    )
    assert reorder_result.returncode == 0, reorder_result.stderr
    body = json.loads(reorder_result.stdout)
    assert body["changes"] == []
    assert body["summary"] == {"added": 0, "removed": 0, "changed": 0}

    changed = {
        "readers": {
            "sessions": [
                {"id": "b", "role": "reader"},
                {"id": "c", "role": "writer", "password": "secret-c"},
                {"id": "a", "role": "admin", "token": "secret-a-rotated"},
            ],
        },
    }
    changed_file = _write(tmp_path, "changed.json", changed)
    diff_result = _run(
        ["diff", "--before", str(before), "--after", str(changed_file), "--json"], tmp_path
    )
    assert diff_result.returncode == 0, diff_result.stderr
    result = json.loads(diff_result.stdout)
    changes = _changes_by_path(result)
    assert changes["/readers/sessions/[id=a]/role"] == {
        "path": "/readers/sessions/[id=a]/role",
        "change": "changed",
        "before": "reader",
        "after": "admin",
    }
    assert changes["/readers/sessions/[id=c]"] == {
        "path": "/readers/sessions/[id=c]",
        "change": "added",
        "before": None,
        "after": {"id": "c", "password": "[REDACTED]", "role": "writer"},
    }
    assert "/readers/sessions/[id=b]" not in changes
    assert changes["/readers/sessions/[id=a]/token"]["after"] == "[REDACTED]"
    assert result["summary"] == {"added": 1, "removed": 0, "changed": 2}
    assert "secret-a" not in diff_result.stdout
    assert "secret-c" not in diff_result.stdout


def test_secret_redaction_preserves_added_and_removed_keys(tmp_path: Path) -> None:
    before = _write(tmp_path, "before.json", {
        "account": {
            "password": "old-password-value",
            "profile": {"token": "old-token-value"},
        },
        "otp": "111111",
    })
    after = _write(tmp_path, "after.json", {
        "account": {
            "password": "new-password-value",
            "profile": {"token": "new-token-value", "secret_new": "brand-new-secret"},
        },
        "api_key": "brand-new-key",
    })

    result = _run(["diff", "--before", str(before), "--after", str(after), "--json"], tmp_path)
    assert result.returncode == 0, result.stderr
    body = json.loads(result.stdout)
    changes = _changes_by_path(body)
    for path in ("/account/password", "/account/profile/token"):
        assert changes[path] == {"path": path, "change": "changed", "before": "[REDACTED]", "after": "[REDACTED]"}
    assert changes["/account/profile/secret_new"] == {
        "path": "/account/profile/secret_new",
        "change": "added",
        "before": None,
        "after": "[REDACTED]",
    }
    assert changes["/api_key"] == {
        "path": "/api_key",
        "change": "added",
        "before": None,
        "after": "[REDACTED]",
    }
    assert changes["/otp"] == {
        "path": "/otp",
        "change": "removed",
        "before": "[REDACTED]",
        "after": None,
    }
    for secret in ("old-password-value", "new-password-value", "old-token-value",
                   "new-token-value", "brand-new-secret", "brand-new-key", "111111"):
        assert secret not in result.stdout


def test_ignore_filters_apply_to_diff_without_overmatching_prefixes(tmp_path: Path) -> None:
    before = _write(tmp_path, "before.json", {
        "meta": {"x": 1},
        "meta2": {"x": 1},
        "updated_at": "old",
        "csrf_token": "old-csrf",
        "keep": 1,
    })
    after = _write(tmp_path, "after.json", {
        "meta": {"x": 2},
        "meta2": {"x": 2},
        "updated_at": "new",
        "csrf_token": "new-csrf",
        "keep": 2,
    })

    result = _run(
        [
            "diff",
            "--before",
            str(before),
            "--after",
            str(after),
            "--ignore-field",
            "updated_*",
            "--ignore-path",
            "/meta",
            "--json",
        ],
        tmp_path,
    )

    assert result.returncode == 0, result.stderr
    body = json.loads(result.stdout)
    changes = _changes_by_path(body)
    assert "/meta" not in changes and "/meta/x" not in changes
    assert "/updated_at" not in changes
    assert "/csrf_token" not in changes
    assert changes["/meta2/x"]["change"] == "changed"
    assert changes["/keep"]["change"] == "changed"
    assert body["summary"] == {"added": 0, "removed": 0, "changed": 2}


def test_arrays_without_shared_unique_identity_compare_by_index(tmp_path: Path) -> None:
    before = _write(tmp_path, "before.json", {
        "nums": [1, 2],
        "dupes": [{"id": "same", "v": 1}, {"id": "same", "v": 2}],
    })
    after = _write(tmp_path, "after.json", {
        "nums": [1, 3],
        "dupes": [{"id": "same", "v": 2}, {"id": "same", "v": 1}],
    })

    result = _run(["diff", "--before", str(before), "--after", str(after), "--json"], tmp_path)
    assert result.returncode == 0, result.stderr
    changes = _changes_by_path(json.loads(result.stdout))
    assert changes["/nums/1"]["change"] == "changed"
    assert changes["/dupes/0/v"]["before"] == 1 and changes["/dupes/0/v"]["after"] == 2
    assert changes["/dupes/1/v"]["before"] == 2 and changes["/dupes/1/v"]["after"] == 1


def test_expect_changed_and_unchanged_assertions_exit_codes(tmp_path: Path) -> None:
    before = _write(tmp_path, "before.json", {
        "readers": {"sessions": [{"id": "a", "role": "reader"}, {"id": "b", "role": "reader"}]},
    })
    after = _write(tmp_path, "after.json", {
        "readers": {"sessions": [{"id": "a", "role": "admin"}, {"id": "b", "role": "reader"}]},
    })

    pass_changed = _run(
        [
            "diff",
            "--before",
            str(before),
            "--after",
            str(after),
            "--expect-changed",
            "/readers/sessions",
            "--expect-unchanged",
            "/readers/sessions/[id=b]",
            "--json",
        ],
        tmp_path,
    )
    assert pass_changed.returncode == 0, pass_changed.stderr
    passed = json.loads(pass_changed.stdout)
    assert passed["ok"] is True
    assert passed["assertions"] == [
        {"path": "/readers/sessions", "expect": "changed", "ok": True},
        {"path": "/readers/sessions/[id=b]", "expect": "unchanged", "ok": True},
    ]

    fail_changed = _run(
        [
            "diff",
            "--before",
            str(before),
            "--after",
            str(after),
            "--expect-changed",
            "/read",
            "--json",
        ],
        tmp_path,
    )
    assert fail_changed.returncode == 1
    failed = json.loads(fail_changed.stdout)
    assert failed["ok"] is False
    assert failed["assertions"] == [{"path": "/read", "expect": "changed", "ok": False}]

    fail_unchanged = _run(
        [
            "diff",
            "--before",
            str(before),
            "--after",
            str(after),
            "--expect-unchanged",
            "/readers/sessions",
            "--json",
        ],
        tmp_path,
    )
    assert fail_unchanged.returncode == 1
    assert json.loads(fail_unchanged.stdout)["assertions"] == [
        {"path": "/readers/sessions", "expect": "unchanged", "ok": False},
    ]

    markdown_fail = _run(
        [
            "diff",
            "--before",
            str(before),
            "--after",
            str(after),
            "--expect-unchanged",
            "/readers/sessions",
        ],
        tmp_path,
    )
    assert markdown_fail.returncode == 1
    assert "FAIL expect unchanged: `/readers/sessions`" in markdown_fail.stdout


def test_changed_secret_fails_expect_unchanged_and_never_prints_its_value_or_shape(tmp_path: Path) -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    before = _write(tmp_path, "before.json", {
        "user": {"recovery_email": "old@example.test", "name": "same"},
        "secret": {"inner-old-key": "one", "count": 1},
        "keys": [{"key": jwt + "aaaaaaaaaaaaaaaaaaaaaaaa", "role": "user"}],
        "blob": jwt + "cccccccccccccccccccccccc",
    })
    after = _write(tmp_path, "after.json", {
        "user": {"recovery_email": "attacker@example.test", "name": "same"},
        "secret": {"inner-new-key": "two", "count": 2},
        "keys": [{"key": jwt + "bbbbbbbbbbbbbbbbbbbbbbbb", "role": "user"}],
        "blob": jwt + "dddddddddddddddddddddddd",
    })
    for output in (["--json"], []):
        result = _run(["diff", "--before", str(before), "--after", str(after),
                       "--expect-unchanged", "/user", *output], tmp_path)
        assert result.returncode == 1, result.stderr
        for secret in ("example.test", "inner-old", "inner-new", "eyJ", "aaaa", "bbbb", "cccc", "dddd"):
            assert secret not in result.stdout, secret
    body = json.loads(_run(["diff", "--before", str(before), "--after", str(after), "--json"], tmp_path).stdout)
    assert body["changes"] == [
        {"path": path, "change": "changed", "before": "[REDACTED]", "after": "[REDACTED]"}
        for path in ("/blob", "/keys/0/key", "/secret", "/user/recovery_email")
    ]


def test_same_secret_passes_expect_unchanged(tmp_path: Path) -> None:
    snapshot = _write(tmp_path, "snapshot.json", {"user": {"recovery_email": "me@example.test"}})
    result = _run(["diff", "--before", str(snapshot), "--after", str(snapshot),
                   "--expect-unchanged", "/user/recovery_email", "--json"], tmp_path)
    assert result.returncode == 0, result.stdout
    body = json.loads(result.stdout)
    assert body["changes"] == [] and "already_redacted" not in body


def test_expect_unchanged_fails_on_a_pointer_that_matches_nothing(tmp_path: Path) -> None:
    before = _write(tmp_path, "before.json", {"items": [{"id": "a", "role": "user"}], "csrf_token": "x"})
    after = _write(tmp_path, "after.json", {"items": [{"id": "a", "role": "admin"}], "csrf_token": "x"})
    for pointer in ("/typo", "/items/0/role", "/items/[id=zz]", "/items/[id=a]/role/deeper", "/csrf_token"):
        result = _run(["diff", "--before", str(before), "--after", str(after),
                       "--expect-unchanged", pointer, "--json"], tmp_path)
        assert result.returncode == 1, pointer
        assertion = json.loads(result.stdout)["assertions"][0]
        assert assertion["ok"] is False and "nothing at this path" in assertion["reason"], pointer


def test_snapshots_redacted_before_the_diff_are_not_called_unchanged(tmp_path: Path) -> None:
    normalized = []
    for name, email in (("before", "old@example.test"), ("after", "new@example.test")):
        raw = _write(tmp_path, f"{name}.json", {"user": {"recovery_email": email, "name": "same"}})
        normalized.append(str(tmp_path / f"{name}.norm.json"))
        assert _run(["normalize", "--input", str(raw), "--output", normalized[-1]], tmp_path).returncode == 0
    args = ["diff", "--before", normalized[0], "--after", normalized[1]]

    result = _run([*args, "--expect-unchanged", "/user", "--json"], tmp_path)
    assert result.returncode == 1
    body = json.loads(result.stdout)
    assert body["already_redacted"] == ["/user/recovery_email"]
    assert "diff the raw snapshots" in body["assertions"][0]["reason"]
    assert _run([*args, "--expect-unchanged", "/user/name"], tmp_path).returncode == 0
    assert "- `/user/recovery_email`" in _run(args, tmp_path).stdout


def test_path_within_handles_slash_and_bracket_boundaries() -> None:
    assert path_within("/readers/sessions/[id=a]/role", "/readers/sessions")
    assert path_within("/readers/sessions[id=a]/role", "/readers/sessions")
    assert path_within("/readers/sessions/[id=a]/role", "/readers/sessions/[id=a]")
    assert not path_within("/readers2/x", "/readers")
    assert path_within("/readers/sessions/[id=a]/role", "/")


def test_usage_parse_missing_and_pointer_errors_exit_2_without_traceback(tmp_path: Path) -> None:
    valid = _write(tmp_path, "valid.json", {"a": 1})
    invalid = _write(tmp_path, "invalid.json", "{not json")
    missing = tmp_path / "missing.json"

    cases = [
        ["normalize", "--input", str(missing)],
        ["normalize", "--input", str(invalid)],
        ["diff", "--before", str(valid), "--after", str(missing)],
        ["diff", "--before", str(valid), "--after", str(invalid)],
        ["diff", "--before", str(valid), "--after", str(valid), "--expect-changed", "no-slash"],
        ["diff", "--before", str(valid), "--after", str(valid), "--expect-unchanged", "bad"],
        ["normalize", "--input", str(valid), "--ignore-path", "no-slash"],
        ["normalize"],
    ]
    for args in cases:
        result = _run(args, tmp_path)
        assert result.returncode == 2, (args, result.returncode, result.stdout, result.stderr)
        assert result.stdout == ""
        assert "Traceback" not in result.stderr
        lines = [line for line in result.stderr.strip().splitlines() if line.strip()]
        assert len(lines) == 1, (args, result.stderr)
        assert "error" in lines[0].lower() or "state_diff:" in lines[0]
