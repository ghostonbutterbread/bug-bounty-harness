"""read_attempts.py answers "what was already tried here" without hiding rows."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RUN = [sys.executable, str(ROOT / "scripts/read_attempts.py"), "--program", "demo", "--lane", "web"]


def row(number: int, target: str, **extra) -> dict:
    return {"timestamp": f"2026-12-01T00:00:{number:02d}Z", "tool": "t", "producer": "t", "subject": target,
            "target": target, "outcome": f"outcome {number}", "reason": "r", "stop_reason": "r",
            "attempt_id": f"A-{number}", "vuln_class": "xss", "payload_family": "marker", **extra}


@pytest.fixture
def shared(tmp_path):
    runs = tmp_path / "web_bounty/demo/web/attempts/_runs"
    for run, rows in {
        "one": [row(1, "https://app.example/a"), row(2, "GET https://api.example/x; https://app.example/b"),
                row(3, "app.example/c", vuln_class="access-control/idor")],
        "two": [row(4, "https://api.example/y?next=https://app.example/z", vuln_class="stored-xss"),
                row(5, "https://app.example/a/deep", vuln_class="", payload="<b TAB>")],
    }.items():
        (runs / run).mkdir(parents=True)
        (runs / run / "attempts.jsonl").write_text(
            "".join(json.dumps({**item, "run_id": run}) + "\n" for item in rows))
    with (runs / "two/attempts.jsonl").open("a") as handle:
        handle.write("{broken\n")
    return tmp_path


def read(shared: Path, *args: str) -> dict:
    run = subprocess.run([*RUN, "--root", str(shared), "--json", *args],
                         capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def ids(result: dict) -> list[str]:
    return [item["attempt_id"] for item in result["attempts"]]


@pytest.mark.parametrize("args, expected", [
    ((), ["A-5", "A-4", "A-3", "A-2", "A-1"]),
    (("--host", "app.example"), ["A-5", "A-3", "A-2", "A-1"]),  # second URL in a row, and no scheme
    (("--host", "https://APP.example/"), ["A-5", "A-3", "A-2", "A-1"]),
    (("--host", "api.example"), ["A-4", "A-2"]),
    (("--url", "https://app.example/a"), ["A-5", "A-1"]),
    (("--class", "xss"), ["A-4", "A-2", "A-1"]),  # stored-xss is an alias
    (("--class", "idor"), ["A-3"]),
    (("--text", "tab <b"), ["A-5"]),
    (("--run-id", "one"), ["A-3", "A-2", "A-1"]),
    (("--limit", "2", "--offset", "1"), ["A-4", "A-3"]),
    (("--host", "nothing.example"), []),
])
def test_filters(shared, args, expected):
    assert ids(read(shared, *args)) == expected


def test_what_was_left_out_is_counted(shared):
    result = read(shared, "--host", "app.example", "--class", "xss", "--limit", "1")
    assert (result["matched"], result["shown"], result["recorded"]) == (2, 1, 5)
    assert (result["unreadable"], result["without_class"]) == (1, 1)
    text = subprocess.run([*RUN, "--root", str(shared), "--class", "xss", "--limit", "1"],
                          capture_output=True, text=True, timeout=60).stdout
    assert text.startswith("3 of 5 recorded attempts match; showing 1\n")
    assert "1 recorded line(s) could not be read" in text
    assert "1 more fit the rest but have no class recorded" in text
    assert "sent so far: marker x3" in text


def test_a_missing_store_is_an_error_not_an_empty_history(tmp_path):
    run = subprocess.run([*RUN, "--root", str(tmp_path)], capture_output=True, text=True, timeout=60)
    assert run.returncode == 2 and "no attempts are stored at" in run.stderr
    assert list(tmp_path.iterdir()) == []
