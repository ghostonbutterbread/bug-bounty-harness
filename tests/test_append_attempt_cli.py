"""Offline tests for the shell Attempts writer (`bbh scripts/append_attempt.py`)."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import bounty_core
import pytest

from agents.attempts import REQUIRED_ATTEMPT_FIELDS
from agents.storage_resolver import resolve_storage

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "append_attempt.py"
ATTEMPT = {
    "tool": "xss-probe",
    "target": "https://app.example/search?q=REDACTED",
    "outcome": "inert",
    "stop_reason": "marker HTML-encoded",
    "vuln_class": "xss",
    "payload_family": "html-break",
}


def _shared(tmp_path: Path, program: str = "example", lane: str = "web") -> Path:
    shared = tmp_path / "shared"
    resolve_storage(program, lane=lane, root_override=shared, create=True)
    return shared


def _run(args: list[str], tmp_path: Path, *, stdin: str | None = None, env: dict | None = None,
         command: list[str] | None = None) -> subprocess.CompletedProcess:
    environment = {**os.environ, "HOME": str(tmp_path / "home"), "PYTHONDONTWRITEBYTECODE": "1"}
    environment.update(env or {})
    return subprocess.run(
        [*(command or [sys.executable, str(SCRIPT)]), *args],
        input=stdin if stdin is not None else "",
        capture_output=True, text=True, check=False, env=environment, cwd=tmp_path,
    )


def _resolver_args(shared: Path, run_id: str = "xss-search-20261124") -> list[str]:
    return ["--program", "example", "--lane", "web", "--run-id", run_id, "--root", str(shared)]


def test_records_attempt_into_resolved_run_stream(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    result = _run(
        [*_resolver_args(shared), "--timestamp-now", "--agent-id", "hunter", "--model-id", "model-x"],
        tmp_path, stdin=json.dumps(ATTEMPT),
    )

    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    expected = shared / "web_bounty/example/web/attempts/_runs/xss-search-20261124/attempts.jsonl"
    assert receipt["path"] == str(expected)
    assert receipt["run_id"] == "xss-search-20261124"
    assert receipt["attempt_id"].startswith("A-")
    rows = [json.loads(line) for line in expected.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 1
    row = rows[0]
    assert all(str(row[field]).strip() for field in REQUIRED_ATTEMPT_FIELDS)
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", row["timestamp"])
    assert (row["attempt_id"], row["run_id"], row["vuln_class"]) == (receipt["attempt_id"], "xss-search-20261124", "xss")
    assert row["producer"] == "xss-probe" and row["ai_reviewed_by"]


def test_json_option_with_explicit_timestamp_and_secret_redaction(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    attempt = {
        **ATTEMPT,
        "timestamp": "2026-11-24T00:00:00Z",
        "target": "https://app.example/search?q=needle&nonce=secret-nonce",
        "request_headers": {"Cookie": "session=secret-cookie"},
        "body_snippet": "password=hunter2; token: bearer-token",
    }
    result = _run([*_resolver_args(shared), "--json", json.dumps(attempt)], tmp_path)

    assert result.returncode == 0, result.stderr
    stored = Path(json.loads(result.stdout)["path"]).read_text(encoding="utf-8")
    assert json.loads(stored)["timestamp"] == "2026-11-24T00:00:00Z"
    for secret in ("secret-nonce", "secret-cookie", "hunter2", "bearer-token"):
        assert secret not in stored
        assert secret not in result.stdout + result.stderr


def test_missing_required_fields_are_rejected_without_writing(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    incomplete = {key: value for key, value in ATTEMPT.items() if key != "stop_reason"}
    result = _run(_resolver_args(shared), tmp_path, stdin=json.dumps(incomplete))

    assert result.returncode == 2
    assert "attempt missing required fields: timestamp, stop_reason" in result.stderr
    assert "--timestamp-now" in result.stderr
    assert "Traceback" not in result.stderr
    assert not (shared / "web_bounty/example/web/attempts").exists()


@pytest.mark.parametrize(
    ("args", "stdin", "message"),
    [
        (["--timestamp-now"], json.dumps({**ATTEMPT, "timestamp": "2026-11-24T00:00:00Z"}), "conflicts"),
        ([], "{not json", "not valid JSON"),
        ([], json.dumps([]), "nonempty array of objects"),
        ([], json.dumps([ATTEMPT, "inert"]), "nonempty array of objects"),
        ([], json.dumps(3), "JSON object or a nonempty array"),
    ],
)
def test_malformed_input_is_rejected_without_writing(tmp_path: Path, args, stdin, message) -> None:
    shared = _shared(tmp_path)
    result = _run([*_resolver_args(shared), *args], tmp_path, stdin=stdin)

    assert result.returncode == 2
    assert message in result.stderr
    assert not (shared / "web_bounty/example/web/attempts").exists()


def test_turn_batch_records_every_attempt_in_one_call(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    second = {**ATTEMPT, "payload_family": "attribute-break", "outcome": "reflected unencoded"}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps([ATTEMPT, second]))

    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    rows = [json.loads(line) for line in Path(receipt["path"]).read_text(encoding="utf-8").splitlines()]
    assert [row["attempt_id"] for row in rows] == [entry["attempt_id"] for entry in receipt["attempts"]]
    assert [row["payload_family"] for row in rows] == ["html-break", "attribute-break"]
    assert len({row["attempt_id"] for row in rows}) == 2
    assert all(row["timestamp"] and row["run_id"] == "xss-search-20261124" for row in rows)


def test_turn_batch_with_one_bad_attempt_writes_nothing(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    incomplete = {key: value for key, value in ATTEMPT.items() if key != "outcome"}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps([ATTEMPT, incomplete]))

    assert result.returncode == 2
    assert "attempt 2 of 2: attempt missing required fields: outcome; nothing was written" in result.stderr
    assert not (shared / "web_bounty/example/web/attempts").exists()


def test_turn_batch_checks_the_writer_envelope_before_any_write(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path,
                  stdin=json.dumps([ATTEMPT, {**ATTEMPT, "subject": ""}]))

    assert result.returncode == 2
    assert "attempt 2 of 2: event missing required fields: subject; nothing was written" in result.stderr
    assert not (shared / "web_bounty/example/web/attempts").exists()


def test_uninitialized_program_lane_is_refused_without_creating_it(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    args = ["--program", "exmaple", "--lane", "web", "--run-id", "run-1", "--root", str(shared), "--timestamp-now"]
    result = _run(args, tmp_path, stdin=json.dumps(ATTEMPT))

    assert result.returncode == 2
    assert "program lane not found" in result.stderr
    assert "bbh scripts/program_init.py exmaple --lane web" in result.stderr
    assert not (shared / "web_bounty" / "exmaple").exists()


def test_exact_path_mode_and_destination_option_errors(tmp_path: Path) -> None:
    stream = tmp_path / "lane/attempts/_runs/packet-run/attempts.jsonl"
    result = _run(["--path", str(stream), "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["run_id"] == "packet-run"
    assert json.loads(stream.read_text(encoding="utf-8"))["run_id"] == "packet-run"

    conflict = _run(["--path", str(stream), "--program", "example", "--timestamp-now"], tmp_path,
                    stdin=json.dumps(ATTEMPT))
    assert conflict.returncode == 2 and "--path cannot be combined with --program" in conflict.stderr

    missing = _run(["--program", "example", "--lane", "web", "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT))
    assert missing.returncode == 2 and "missing --run-id" in missing.stderr
    assert len(stream.read_text(encoding="utf-8").splitlines()) == 1


def _tree(root: Path) -> list[str]:
    return sorted(str(path.relative_to(root)) for path in root.rglob("*")) if root.exists() else []


def test_json_run_id_must_match_destination_run(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    runs = shared / "web_bounty/example/web/attempts/_runs"
    conflict = _run([*_resolver_args(shared, "run-a"), "--timestamp-now"], tmp_path,
                    stdin=json.dumps({**ATTEMPT, "run_id": "run-b"}))
    assert conflict.returncode == 2
    assert "does not match the destination run 'run-a'" in conflict.stderr
    assert not runs.exists()

    stream = tmp_path / "lane/attempts/_runs/packet-run/attempts.jsonl"
    path_conflict = _run(["--path", str(stream), "--timestamp-now"], tmp_path,
                         stdin=json.dumps({**ATTEMPT, "run_id": "other"}))
    assert path_conflict.returncode == 2 and "does not match" in path_conflict.stderr
    assert not stream.exists()

    for run_id in ("run-a", None, ""):
        ok = _run([*_resolver_args(shared, "run-a"), "--timestamp-now"], tmp_path,
                  stdin=json.dumps({**ATTEMPT, "run_id": run_id}))
        assert ok.returncode == 0, ok.stderr
    rows = [json.loads(line) for line in (runs / "run-a/attempts.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [row["run_id"] for row in rows] == ["run-a"] * 3
    assert [path.name for path in runs.iterdir()] == ["run-a"]


@pytest.mark.parametrize("flag", ["--program", "--lane"])
@pytest.mark.parametrize("value", [".", "..", " .. ", "", "a/b", "..\\x"])
def test_path_like_program_or_lane_is_rejected_before_storage_access(tmp_path: Path, flag, value) -> None:
    shared = _shared(tmp_path)
    before = _tree(shared)
    values = {"--program": "example", "--lane": "web", flag: value}
    for root_args in (["--root", str(shared)], []):  # explicit root and the HOME default
        args = ["--program", values["--program"], "--lane", values["--lane"], "--run-id", "run-1", *root_args]
        result = _run([*args, "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT))
        assert result.returncode == 2
        assert f"{flag} must be a plain name" in result.stderr
    assert _tree(shared) == before
    assert not (tmp_path / "home").exists()


def test_closed_or_empty_stdin_reports_missing_input(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    closed = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path,
                  command=["sh", "-c", 'exec "$@" <&-', "sh", sys.executable, str(SCRIPT)])
    empty = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin="  \n")
    blank_json = _run([*_resolver_args(shared), "--timestamp-now", "--json", " "], tmp_path)
    for result in (closed, empty, blank_json):
        assert result.returncode == 2
        assert "no attempt JSON; pass --json or a quoted heredoc" in result.stderr
        assert "Traceback" not in result.stderr and "JSON" not in result.stdout
    assert not (shared / "web_bounty/example/web/attempts").exists()


def test_null_timestamp_is_absent_and_null_or_nonstring_required_fields_are_rejected(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    ok = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps({**ATTEMPT, "timestamp": None}))
    assert ok.returncode == 0, ok.stderr
    assert json.loads(Path(json.loads(ok.stdout)["path"]).read_text(encoding="utf-8"))["timestamp"]

    bad = {**ATTEMPT, "tool": None, "target": 5, "outcome": [], "stop_reason": {}}
    result = _run([*_resolver_args(shared, "run-bad"), "--timestamp-now"], tmp_path, stdin=json.dumps(bad))
    assert result.returncode == 2
    assert "attempt missing required fields: tool, target, outcome, stop_reason" in result.stderr
    assert "required nonempty string fields" in result.stderr
    assert not (shared / "web_bounty/example/web/attempts/_runs/run-bad").exists()


def test_receipt_path_is_absolute_and_normalized(tmp_path: Path) -> None:
    result = _run(["--path", "x/../rel/attempts/_runs/run-a/attempts.jsonl", "--timestamp-now"], tmp_path,
                  stdin=json.dumps(ATTEMPT))
    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    assert receipt["path"] == str(tmp_path / "rel/attempts/_runs/run-a/attempts.jsonl")
    assert receipt["run_id"] == "run-a" and Path(receipt["path"]).is_file()


@pytest.mark.parametrize("run_id", ["token=hunter2", "Bearer hunter2", ".hunter2", "user:hunter2@x"])
def test_secret_looking_run_ids_are_rejected_unechoed(tmp_path: Path, run_id: str) -> None:
    shared = _shared(tmp_path)
    by_flag = _run([*_resolver_args(shared, run_id), "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT))
    by_path = _run(["--path", str(tmp_path / f"lane/attempts/_runs/{run_id}/attempts.jsonl"), "--timestamp-now"],
                   tmp_path, stdin=json.dumps(ATTEMPT))
    for result in (by_flag, by_path):
        assert result.returncode == 2
        assert "never put secrets in a run ID" in result.stderr
        assert "hunter2" not in result.stdout + result.stderr
    assert not (shared / "web_bounty/example/web/attempts").exists()
    assert not (tmp_path / "lane").exists()


def test_recording_does_not_rescaffold_lane_or_rewrite_target_profile(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    lane = shared / "web_bounty/example/web"
    profile = lane / "context/target_profile.json"
    profile.write_text('{"sentinel": "operator-owned"}\n', encoding="utf-8")
    shutil.rmtree(lane / "reports")
    before = _tree(lane)

    result = _run([*_resolver_args(shared, "run-a"), "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT))

    assert result.returncode == 0, result.stderr
    assert profile.read_text(encoding="utf-8") == '{"sentinel": "operator-owned"}\n'
    added = sorted(set(_tree(lane)) - set(before))
    assert added == ["attempts", "attempts/_runs", "attempts/_runs/run-a", "attempts/_runs/run-a/attempts.jsonl"]


def test_missing_custom_lane_does_not_suggest_program_init(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    result = _run(["--program", "example", "--lane", "xss", "--family", "web_bounty", "--run-id", "run-1",
                   "--root", str(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT))
    assert result.returncode == 2
    assert "program lane not found" in result.stderr and "custom lanes are created by the tool" in result.stderr
    assert "program_init" not in result.stderr
    assert not (shared / "web_bounty/example/xss").exists()


def _fake_runtime_checkout(tmp_path: Path) -> Path:
    """A selected checkout whose runtime interpreter sees only its own Core."""
    checkout = tmp_path / "runtime-beta"
    (checkout / "scripts").mkdir(parents=True)
    for name in ("bbh", "bbh.py", "memory_limit.py", "append_attempt.py"):
        shutil.copy2(ROOT / "scripts" / name, checkout / "scripts" / name)
    (checkout / "agents").symlink_to(ROOT / "agents", target_is_directory=True)
    python = checkout / ".venv" / "bin" / "python"
    python.parent.mkdir(parents=True)
    core_parent = Path(bounty_core.__file__).resolve().parents[1]
    python.write_text(
        f'#!/bin/sh\nPYTHONPATH="$PYTHONPATH:{core_parent}" exec "{sys.executable}" "$@"\n', encoding="utf-8"
    )
    python.chmod(0o755)
    return checkout


def _stale_core(tmp_path: Path, *, importable_package: bool = True) -> Path:
    """A bounty-core clone that predates provenance.py, as found on Hoster."""
    stale = tmp_path / ("stale-bounty-core" if importable_package else "broken-bounty-core")
    shutil.copytree(
        Path(bounty_core.__file__).resolve().parent, stale / "bounty_core",
        ignore=shutil.ignore_patterns("provenance.py", "__pycache__"),
    )
    if importable_package:
        # An older package __init__ does not reference provenance; only the writer's import fails.
        (stale / "bounty_core" / "__init__.py").write_text('"""Stale Bounty Core."""\n', encoding="utf-8")
    return stale


def test_bbh_dispatch_records_attempt_despite_stale_pythonpath(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    checkout = _fake_runtime_checkout(tmp_path)
    stale = _stale_core(tmp_path)
    launcher = tmp_path / "bin" / "bbh"
    launcher.parent.mkdir()
    launcher.symlink_to(checkout / "scripts" / "bbh")
    env = {"PYTHONPATH": str(stale), "HARNESS_ROOT": "/definitely/not/the-selected-checkout"}

    # Papercut reproduction: the improvised interpreter/PYTHONPATH fails, actionably.
    direct = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT), env=env,
                  command=[sys.executable, str(checkout / "scripts" / "append_attempt.py")])
    assert direct.returncode != 0
    assert "bounty_core.provenance" in direct.stderr
    assert str(stale / "bounty_core") in direct.stderr
    assert "bbh scripts/append_attempt.py" in direct.stderr and "--install-python-deps" in direct.stderr
    assert "Traceback" not in direct.stderr

    dispatched = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT), env=env,
                      command=[str(launcher), "scripts/append_attempt.py"])
    assert dispatched.returncode == 0, dispatched.stderr
    stream = Path(json.loads(dispatched.stdout)["path"])
    assert stream.is_relative_to(shared / "web_bounty/example/web/attempts/_runs")
    assert json.loads(stream.read_text(encoding="utf-8"))["outcome"] == "inert"


@pytest.mark.parametrize("importable_package", [True, False])
def test_library_import_failure_names_runtime_and_remedy(tmp_path: Path, importable_package: bool) -> None:
    stale = _stale_core(tmp_path, importable_package=importable_package)
    result = subprocess.run(
        [sys.executable, "-c", "import agents.attempts"],
        capture_output=True, text=True, check=False, cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": f"{stale}{os.pathsep}{ROOT}", "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert result.returncode != 0
    # Type and module name are preserved for callers that catch ImportError subclasses.
    assert "ModuleNotFoundError: agents.attempts cannot load" in result.stderr
    assert "bounty_core.provenance" in result.stderr
    assert sys.executable in result.stderr
    assert str(stale / "bounty_core" / "__init__.py") in result.stderr
    assert "bbh scripts/append_attempt.py" in result.stderr and "--install-python-deps" in result.stderr


def test_documented_commands_use_only_supported_options() -> None:
    spec = importlib.util.spec_from_file_location("append_attempt_cli", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    supported = {option for action in module.build_parser()._actions for option in action.option_strings}
    commands = [
        line
        for doc in ("docs/attempt-recording-contract.md", "docs/bbh-launcher.md", "scripts/README.md")
        for line in (ROOT / doc).read_text(encoding="utf-8").splitlines()
        if "bbh scripts/append_attempt.py --" in line
    ]
    assert len(commands) >= 3
    for line in commands:
        used = set(re.findall(r"(?<![\w-])--[a-z][a-z-]*", line.split("append_attempt.py", 1)[1]))
        assert used and used <= supported, (line, used - supported)


def test_receipt_routes_blocked_and_signal_outcomes_to_the_next_skill(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    blocked = {**ATTEMPT, "outcome": "blocked by WAF (403)"}
    signal = {**ATTEMPT, "payload_family": "svg-onload", "outcome": "executed in owned browser"}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps([blocked, signal, blocked]))

    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith('{"next": ['), "next must lead the receipt so truncated output keeps it"
    hints = json.loads(result.stdout)["next"]
    assert len(hints) == 2
    assert hints[0].startswith("blocked:") and "blocker-first-analysis" in hints[0] and "waf-live-policy" in hints[0]
    assert "control card" in hints[0] and "agents/controls.py" in hints[0]
    assert hints[1].startswith("signal:") and "impact-escalation" in hints[1]


def test_neutral_outcome_carries_no_routing_hint(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(ATTEMPT))

    assert result.returncode == 0, result.stderr
    assert "next" not in json.loads(result.stdout)


def test_canary_only_attempt_receipt_asks_for_an_executable_payload(tmp_path: Path) -> None:
    shared = _shared(tmp_path / "canary")
    canary = {**ATTEMPT, "tool": "canary", "payload_family": "canary", "outcome": "marker reflected",
              "stop_reason": "HTML-encoded"}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(canary))
    assert result.returncode == 0, result.stderr
    hints = json.loads(result.stdout)["next"]
    assert any(hint.startswith("canary-only:") and "executable payload" in hint for hint in hints)

    executed_shared = _shared(tmp_path / "executed")
    executed = {**ATTEMPT, "tool": "xss-probe", "payload_family": "canary-test",
                "payload": "<img src=x onerror=alert(1)>", "outcome": "marker reflected",
                "stop_reason": "HTML-encoded"}
    result2 = _run([*_resolver_args(executed_shared), "--timestamp-now"], tmp_path,
                   stdin=json.dumps(executed))
    assert result2.returncode == 0, result2.stderr
    assert "canary-only:" not in result2.stdout


def test_stop_reason_verdict_routes_even_when_the_outcome_is_descriptive(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    confirmed = {**ATTEMPT, "outcome": "200 with UserId 27 and B's products returned to A",
                 "stop_reason": "confirmed read BOLA"}
    parked = {**ATTEMPT, "outcome": "provisioner proxy-unavailable", "stop_reason": "blocker; parked as lead"}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps([confirmed, parked]))

    assert result.returncode == 0, result.stderr
    hints = json.loads(result.stdout)["next"]
    assert hints[0].startswith("signal: load impact-escalation")
    assert hints[1].startswith("blocked: load blocker-first-analysis")
    assert "impact-escalation" in result.stdout[:200]


@pytest.mark.parametrize("stop_reason", [
    "marker rendered inert, no script executed", "not executed", "defence not bypassed", "could not be confirmed",
    "couldn't be confirmed", "tested, not-vulnerable",
])
def test_negated_signal_words_do_not_route_to_impact_and_keep_the_canary_hint(tmp_path: Path, stop_reason: str) -> None:
    attempt = {**ATTEMPT, "payload_family": "canary", "outcome": "reflected as text", "stop_reason": stop_reason}
    result = _run([*_resolver_args(_shared(tmp_path)), "--timestamp-now"], tmp_path, stdin=json.dumps(attempt))
    assert result.returncode == 0, result.stderr
    hints = json.loads(result.stdout)["next"]
    assert [hint.split(":")[0] for hint in hints] == ["canary-only"]


@pytest.mark.parametrize("stop_reason", [
    "not filtered and executed in Chrome 159", "no filter; payload executed", "inline no-CSP delivery confirmed",
])
def test_a_signal_beside_an_unrelated_negation_still_routes_to_impact(tmp_path: Path, stop_reason: str) -> None:
    attempt = {**ATTEMPT, "outcome": "200", "stop_reason": stop_reason}
    result = _run([*_resolver_args(_shared(tmp_path)), "--timestamp-now"], tmp_path, stdin=json.dumps(attempt))
    assert json.loads(result.stdout)["next"][0].startswith("signal:")


# -- fields the writer wipes, and streams another tool left unterminated ---------------------------------

@pytest.mark.parametrize("value", [
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "c2VjcmV0LXNlc3Npb24tdmFsdWUtMTIzNDU2Nzg5MA==",
    "3f2504e0-4f89-41d3-9a0c-0305e82c3301",
])
def test_real_values_under_secret_axis_names_stay_redacted_and_are_never_echoed(tmp_path: Path, value: str) -> None:
    attempt = {**ATTEMPT, "axes": {"token": value, "cookie": value, "csrf": value}}
    result = _run([*_resolver_args(_shared(tmp_path)), "--timestamp-now"], tmp_path, stdin=json.dumps(attempt))
    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    stored = Path(receipt["path"]).read_text(encoding="utf-8")
    assert json.loads(stored)["axes"] == {"token": "REDACTED", "cookie": "REDACTED", "csrf": "REDACTED"}
    assert value not in stored + result.stdout + result.stderr
    assert receipt["redacted"] == ["axes.token", "axes.cookie", "axes.csrf"]


def test_receipt_names_wiped_labels_and_the_spelling_it_suggests_works_in_the_grid(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    wiped = {**ATTEMPT, "auth_state": "anonymous", "axes": {"token": "absent", "origin": "foreign"}}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps([wiped, wiped]))
    receipt = json.loads(result.stdout)
    assert receipt["redacted"] == ["auth_state", "axes.token"]
    assert '"tok"' in receipt["redacted_fix"] and "never rename a field to keep a real value" in receipt["redacted_fix"]

    labels = ("absent", "other-user", "malformed")
    renamed = [{**ATTEMPT, "auth_as": "anonymous", "axes": {"tok": label, "origin": "foreign"}} for label in labels]
    receipt = json.loads(_run([*_resolver_args(shared, "run-2"), "--timestamp-now"], tmp_path,
                              stdin=json.dumps(renamed)).stdout)
    assert "redacted" not in receipt and "redacted_fix" not in receipt
    grid = _run(["--path", receipt["path"], "--axis", "tok=" + ",".join(labels), "--axis", "origin=foreign", "--json"],
                tmp_path, command=[sys.executable, str(ROOT / "scripts/render_grid.py")])
    assert (json.loads(grid.stdout)["filled"], json.loads(grid.stdout)["total"]) == (3, 3)


def test_a_redacted_url_value_is_named_without_the_axis_advice(tmp_path: Path) -> None:
    attempt = {**ATTEMPT, "target": "https://app.example/cb?code=abc123"}
    receipt = json.loads(_run([*_resolver_args(_shared(tmp_path)), "--timestamp-now"], tmp_path,
                              stdin=json.dumps(attempt)).stdout)
    assert receipt["redacted"] == ["target"] and "redacted_fix" not in receipt


# -- logging a control from the attempt itself ---------------------------------------------------------

BLOCKED = {**ATTEMPT, "outcome": "blocked", "stop_reason": "sanitizer stripped the handler",
           "control": "search answer sanitizer", "verdict": "stripped", "bypass": "chain",
           "next": "a page script that acts on data-* attributes"}


def _card(shared: Path, control_id: str) -> dict:
    path = shared / "web_bounty/example/web/recon/maps/_behaviors" / control_id / "control.json"
    return json.loads(path.read_text(encoding="utf-8"))


def test_control_on_an_attempt_files_the_card_and_records_the_sighting(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(BLOCKED))

    assert result.returncode == 0, result.stderr
    receipt = json.loads(result.stdout)
    assert receipt["controls"] == [{"control_id": "search-answer-sanitizer", "filed": True}]
    assert receipt["next"][0] == ("blocked: load blocker-first-analysis before changing payloads; status/challenge: "
                                  "http-status-live-policy; WAF: waf-live-policy + waf; logged on control card "
                                  "search-answer-sanitizer")
    card = _card(shared, "search-answer-sanitizer")
    assert (card["bypass"], card["next_hop"], card["vuln_class"]) == (
        "chain", "a page script that acts on data-* attributes", "xss")
    assert card["stops"] == "sanitizer stripped the handler"
    row = json.loads(Path(receipt["path"]).read_text(encoding="utf-8").splitlines()[0])
    assert (row["control_id"], row["verdict"]) == ("search-answer-sanitizer", "stripped")
    assert not {"control", "bypass", "next", "unsure"} & set(row)


def test_the_same_control_again_joins_its_card(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    first = {**BLOCKED, "target": "https://app.example/search?q=one"}
    second = {**BLOCKED, "target": "https://app.example/search?q=two", "verdict": "encoded", "unsure": True}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps([first, second]))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["controls"] == [{"control_id": "search-answer-sanitizer", "filed": True}]
    again = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(first))
    assert json.loads(again.stdout)["controls"] == [
        {"control_id": "search-answer-sanitizer", "filed": False, "matched": ["same name"]}]
    behaviors = shared / "web_bounty/example/web/recon/maps/_behaviors"
    assert [path.name for path in behaviors.iterdir() if path.is_dir()] == ["search-answer-sanitizer"]


@pytest.mark.parametrize(("change", "message"), [
    ({"verdict": None}, "needs its verdict"),
    ({"control_id": "x"}, "not both"),
    ({"bypass": "maybe"}, "bypass must be one of"),
    ({"unsure": "yes"}, "unsure must be true or false"),
    ({"target": "search box on app.example"}, "full URL"),
])
def test_control_fields_are_checked_before_anything_is_written(tmp_path: Path, change: dict, message: str) -> None:
    shared = _shared(tmp_path)
    attempt = {key: value for key, value in {**BLOCKED, **change}.items() if value is not None}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(attempt))
    assert result.returncode == 2 and message in result.stderr
    assert not (shared / "web_bounty/example/web/recon/maps/_behaviors").exists()
    assert not (shared / "web_bounty/example/web/attempts/_runs").exists()


def test_control_works_with_an_exact_lane_stream(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    stream = shared / "web_bounty/example/web/attempts/_runs/packet-run/attempts.jsonl"
    result = _run(["--path", str(stream), "--timestamp-now"], tmp_path, stdin=json.dumps(BLOCKED))
    assert result.returncode == 0, result.stderr
    assert _card(shared, "search-answer-sanitizer")["run_ids"] == ["packet-run"]


def test_a_blocked_attempt_without_a_card_gets_the_fields_to_add(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    attempt = {**ATTEMPT, "outcome": "blocked", "stop_reason": "403 from the edge"}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(attempt))
    hint = json.loads(result.stdout)["next"][0]
    assert '"control": "<short name>"' in hint and '"bypass": "immediate|chain|unknown"' in hint
    assert '"unsure": true' in hint and "only stops you working is a blocker, not a control" in hint
    assert "--class <vuln class>" in hint


def test_a_batch_with_a_bad_attempt_files_no_card(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    behaviors = shared / "web_bounty/example/web/recon/maps/_behaviors"
    typo = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path,
                stdin=json.dumps([BLOCKED, {**ATTEMPT, "control_id": "no-such-card", "verdict": "stripped"}]))
    assert typo.returncode == 2 and "names no control card" in typo.stderr
    two_lines = {**BLOCKED, "control": "second control", "stop_reason": "line one\nline two"}
    broken = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps([BLOCKED, two_lines]))
    assert broken.returncode == 2 and "stop_reason must be one line" in broken.stderr
    assert "attempt 2 of 2" in broken.stderr and "--stops" not in broken.stderr
    assert not behaviors.exists() or not any(path.is_dir() for path in behaviors.iterdir())


def test_a_target_token_never_reaches_the_card(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    attempt = {**BLOCKED, "target": "https://app.example/search?q=x&access_token=sekrit123&nonce=abc"}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(attempt))
    assert result.returncode == 0, result.stderr
    maps = shared / "web_bounty/example/web/recon/maps"
    for path in maps.rglob("*"):
        assert "sekrit123" not in str(path)
        if path.is_file() and path.suffix in (".md", ".json", ".jsonl"):
            assert "sekrit123" not in path.read_text(encoding="utf-8"), path


def test_a_later_attempt_in_the_batch_fills_what_the_first_left_unknown(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    first = {key: value for key, value in BLOCKED.items() if key not in ("bypass", "next")}
    later = {**BLOCKED, "unsure": True}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps([first, later]))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["controls"] == [{"control_id": "search-answer-sanitizer", "filed": True}]
    card = _card(shared, "search-answer-sanitizer")
    assert (card["bypass"], card["next_hop"], card["unsure"]) == (
        "chain", "a page script that acts on data-* attributes", True)


def test_the_blocked_hint_never_asks_to_resend_the_attempt(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    attempt = {**ATTEMPT, "outcome": "blocked", "stop_reason": "403 from the edge"}
    hint = json.loads(_run([*_resolver_args(shared), "--timestamp-now"], tmp_path,
                           stdin=json.dumps(attempt)).stdout)["next"][0]
    assert "resend" not in hint and "already recorded" in hint and "controls.py add" in hint


def test_an_empty_control_beside_a_card_id_leaves_no_naming_fields(tmp_path: Path) -> None:
    shared = _shared(tmp_path)
    _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(BLOCKED))
    attempt = {**BLOCKED, "control": "", "control_id": "search-answer-sanitizer"}
    result = _run([*_resolver_args(shared), "--timestamp-now"], tmp_path, stdin=json.dumps(attempt))
    assert result.returncode == 0, result.stderr
    row = json.loads(Path(json.loads(result.stdout)["path"]).read_text(encoding="utf-8").splitlines()[-1])
    assert row["control_id"] == "search-answer-sanitizer" and not {"control", "bypass", "next", "unsure"} & set(row)
