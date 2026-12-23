"""Offline tests for the read-only Attempts grid CLI (`bbh scripts/render_grid.py`)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from agents.attempts import resolve_attempts_path
from agents.storage_resolver import resolve_storage

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "render_grid.py"


def _event(**fields: object) -> dict:
    event = {
        "timestamp": "2026-12-15T00:00:00Z",
        "tool": "xss-probe",
        "target": "https://app.example/search?q=probe",
        "outcome": "inert",
        "stop_reason": "no execution",
    }
    event.update(fields)
    return event


def _write_stream(path: Path, rows: list[dict | str], *, raw_tail: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for row in rows:
        lines.append(row if isinstance(row, str) else json.dumps(row))
    if raw_tail:
        lines.append(raw_tail)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _run(args: list[str], tmp_path: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "HOME": str(tmp_path / "home"), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        cwd=tmp_path,
    )


def test_explicit_axes_missing_cell_markdown_and_json(tmp_path: Path) -> None:
    stream = _write_stream(
        tmp_path / "attempts.jsonl",
        [
            _event(attempt_id="A-11111111111111111111111111111111", outcome="inert",
                   variable_changed="char=backtick; context=title"),
            _event(attempt_id="A-22222222222222222222222222222222", outcome="blocked",
                   variable_changed="char=backtick; context=attr"),
        ],
    )
    axis_args = ["--axis", "char=backtick,quote", "--axis", "context=title,attr"]

    markdown = _run(["--path", str(stream), *axis_args], tmp_path)
    assert markdown.returncode == 0, markdown.stderr
    assert "Filled:** 2/4 cells" in markdown.stdout
    assert "| char \\ context | title | attr |" in markdown.stdout
    assert "A-11111111/inert" in markdown.stdout
    assert "| quote | . | . |" in markdown.stdout

    payload = _run(["--path", str(stream), "--json", *axis_args], tmp_path)
    assert payload.returncode == 0, payload.stderr
    data = json.loads(payload.stdout)
    assert data["axes"] == ["char", "context"]
    assert data["values"] == {"char": ["backtick", "quote"], "context": ["title", "attr"]}
    assert data["scanned"] == 2
    assert data["matched"] == 2
    assert data["filled"] == 2
    assert data["total"] == 4
    assert data["unlabeled"] == 0
    cells = {(c["values"]["char"], c["values"]["context"]): c for c in data["cells"]}
    assert cells[("backtick", "title")]["filled"] is True
    assert cells[("backtick", "title")]["attempts"][0]["attempt_id"].startswith("A-1111")
    assert cells[("quote", "title")] == {
        "values": {"char": "quote", "context": "title"},
        "filled": False,
        "attempts": [],
    }
    assert cells[("quote", "attr")]["filled"] is False


def test_inferred_axes_from_axes_dict_and_extra_values(tmp_path: Path) -> None:
    stream = _write_stream(
        tmp_path / "attempts.jsonl",
        [
            _event(attempt_id="A-a", axes={"char": "backtick", " context ": " title "}),
            _event(attempt_id="A-b", axes={"char": "quote", "context": "attr"}),
        ],
    )
    declared = _run(
        ["--path", str(stream), "--json", "--axis", "char=backtick", "--axis", "context=title"],
        tmp_path,
    )
    assert declared.returncode == 0, declared.stderr
    data = json.loads(declared.stdout)
    assert data["axes"] == ["char", "context"]
    assert data["values"] == {"char": ["backtick", "quote"], "context": ["title", "attr"]}
    assert data["filled"] == 2 and data["total"] == 4

    inferred = _run(["--path", str(stream), "--json"], tmp_path)
    assert inferred.returncode == 0, inferred.stderr
    inferred_data = json.loads(inferred.stdout)
    assert inferred_data["axes"] == ["char", "context"]
    assert inferred_data["values"] == {"char": ["backtick", "quote"], "context": ["title", "attr"]}
    assert inferred_data["filled"] == 2


def test_inferred_axes_variable_changed_parsed_and_fallback(tmp_path: Path) -> None:
    parsed = _write_stream(
        tmp_path / "parsed.jsonl",
        [_event(attempt_id="A-parse", variable_changed="char=backtick; context=title")],
    )
    result = _run(["--path", str(parsed), "--json"], tmp_path)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["axes"] == ["char", "context"]
    assert data["values"] == {"char": ["backtick"], "context": ["title"]}
    assert data["cells"][0]["filled"] is True

    single = _write_stream(
        tmp_path / "single.jsonl",
        [_event(attempt_id="A-single", variable_changed="char=backtick; noequals")],
    )
    result = _run(["--path", str(single), "--json"], tmp_path)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["axes"] == ["variable_changed"]
    assert data["values"] == {"variable_changed": ["char=backtick; noequals"]}

    payload_family = _write_stream(
        tmp_path / "family.jsonl",
        [_event(attempt_id="A-family", payload_family="html-break")],
    )
    result = _run(["--path", str(payload_family), "--json"], tmp_path)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["axes"] == ["payload_family"]
    assert data["values"] == {"payload_family": ["html-break"]}

    fallback = _write_stream(
        tmp_path / "fallback.jsonl",
        [_event(attempt_id="A-fallback", outcome="error")],
    )
    result = _run(["--path", str(fallback), "--json"], tmp_path)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["axes"] == ["unlabeled"]
    assert data["values"] == {"unlabeled": ["unlabeled"]}
    assert data["filled"] == 1

    markdown = _run(["--path", str(fallback)], tmp_path)
    assert markdown.returncode == 0, markdown.stderr
    assert "| unlabeled | filled | A-fallback/error |" in markdown.stdout

def test_declared_axis_named_unlabeled_does_not_crash(tmp_path: Path) -> None:
    stream = _write_stream(tmp_path / "fallback.jsonl", [_event(attempt_id="A-none")])
    result = _run(["--path", str(stream), "--json", "--axis", "unlabeled=x"], tmp_path)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["axes"] == ["unlabeled"]
    assert data["values"] == {"unlabeled": ["x"]}
    assert (data["filled"], data["total"], data["unlabeled"]) == (0, 1, 1)

def test_inferred_axes_handle_mixed_axis_sets_and_unlabeled_rows(tmp_path: Path) -> None:
    stream = _write_stream(
        tmp_path / "mixed.jsonl",
        [
            _event(attempt_id="A-one", axes={"char": "lt"}),
            _event(attempt_id="A-two", axes={"char": "gt", "context": "attr"}),
            _event(attempt_id="A-none", outcome="error"),
        ],
    )
    result = _run(["--path", str(stream), "--json"], tmp_path)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["axes"] == ["char", "context"]
    assert data["values"] == {"char": ["lt", "gt"], "context": ["attr", "(absent)"]}
    assert (data["filled"], data["total"], data["unlabeled"]) == (2, 4, 1)
    cells = {(cell["values"]["char"], cell["values"]["context"]): cell for cell in data["cells"]}
    assert cells[("lt", "(absent)")]["filled"] is True
    assert cells[("gt", "attr")]["filled"] is True
    assert cells[("lt", "attr")]["filled"] is False



def test_filters_apply_and_are_reported(tmp_path: Path) -> None:
    stream = _write_stream(
        tmp_path / "attempts.jsonl",
        [
            _event(attempt_id="A-1", target="https://APP.example/Search", subject="https://app.example/Search",
                   payload_family="html-break", control_id="C-1", method="GET",
                   variable_changed="char=backtick"),
            _event(attempt_id="A-2", subject="https://other.example/target", payload_family="quote-break",
                   control_id="C-2", method="GET", variable_changed="char=quote"),
            _event(attempt_id="A-3", target="https://app.example/other", payload_family="html-break",
                   control_id="C-1", method="POST", variable_changed="char=quote"),
        ],
    )
    args = [
        "--path", str(stream), "--json",
        "--target-contains", "search",
        "--payload-family", "html-break",
        "--control-id", "C-1",
        "--where", "method=GET",
    ]
    result = _run(args, tmp_path)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["scanned"] == 3
    assert data["matched"] == 1
    assert [a["attempt_id"] for c in data["cells"] for a in c["attempts"]] == ["A-1"]
    assert data["filters"] == {
        "target_contains": "search",
        "payload_family": "html-break",
        "control_id": "C-1",
        "where": {"method": "GET"},
    }

    subject_match = _run(
        ["--path", str(stream), "--json", "--target-contains", "TARGET", "--control-id", "C-2"],
        tmp_path,
    )
    assert subject_match.returncode == 0, subject_match.stderr
    assert json.loads(subject_match.stdout)["matched"] == 1


def test_reads_more_than_one_hundred_attempts_and_skips_damaged_lines(tmp_path: Path) -> None:
    rows: list[dict | str] = [
        _event(attempt_id=f"A-{index:032d}", variable_changed=f"step={index}")
        for index in range(150)
    ]
    rows.insert(0, "")
    rows.insert(0, "{not json")
    rows.insert(0, json.dumps({"timestamp": "2026-12-15T00:00:00Z", "tool": "x"}))
    stream = _write_stream(tmp_path / "attempts.jsonl", rows, raw_tail="{\"broken\": true")
    result = _run(["--path", str(stream), "--json"], tmp_path)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["scanned"] == 150
    assert data["skipped_invalid"] == 3
    assert data["matched"] == 150
    assert data["total"] == 150
    assert data["filled"] == 150
    assert data["values"]["step"] == [str(index) for index in range(150)]
    assert sum(len(cell["attempts"]) for cell in data["cells"]) == 150


def test_markdown_says_how_many_rows_it_could_not_read(tmp_path: Path) -> None:
    stream = _write_stream(tmp_path / "bad.jsonl", [{"attempt_id": "A-1", "outcome": "blocked", "payload_family": "x"}])
    result = _run(["--path", str(stream)], tmp_path)
    assert "- **Scanned:** 0\n- **Skipped (invalid):** 1 " in result.stdout
    assert "append_attempt.py" in result.stdout
    clean = _write_stream(tmp_path / "good.jsonl", [_event(attempt_id="A-2")])
    assert "Skipped" not in _run(["--path", str(clean)], tmp_path).stdout


def test_program_lane_run_id_resolution_and_missing_stream_errors(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    resolve_storage("example", lane="web", root_override=shared, create=True)
    stream = resolve_attempts_path(
        "example", run_id="run-grid", family="web_bounty", lane="web", root_override=shared, create=False
    )
    _write_stream(stream, [_event(attempt_id="A-program", variable_changed="char=backtick")])

    result = _run(
        [
            "--program", "example", "--lane", "web", "--run-id", "run-grid",
            "--root", str(shared), "--json",
        ],
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["stream"] == str(stream)
    assert data["matched"] == 1

    missing = _run(["--path", str(tmp_path / "missing.jsonl")], tmp_path)
    assert missing.returncode == 2
    assert "Traceback" not in missing.stderr
    assert len(missing.stderr.strip().splitlines()) == 1
    assert "not found" in missing.stderr

    missing_program = _run(
        [
            "--program", "example", "--lane", "web", "--run-id", "nope",
            "--root", str(shared),
        ],
        tmp_path,
    )
    assert missing_program.returncode == 2
    assert "Traceback" not in missing_program.stderr

    bad_axis = _run(["--path", str(stream), "--axis", "broken"], tmp_path)
    assert bad_axis.returncode == 2
    assert "Traceback" not in bad_axis.stderr
    assert len(bad_axis.stderr.strip().splitlines()) == 1
    assert "invalid --axis" in bad_axis.stderr


def test_three_axis_markdown_lists_remaining_values_and_missing_cells(tmp_path: Path) -> None:
    stream = _write_stream(
        tmp_path / "attempts.jsonl",
        [_event(attempt_id="A-three", axes={"char": "backtick", "context": "title", "quote": "double"})],
    )
    result = _run(
        [
            "--path", str(stream),
            "--axis", "char=backtick,quote",
            "--axis", "context=title,attr",
            "--axis", "quote=double,single",
        ],
        tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert "A-three/inert (quote=double)" in result.stdout
    assert "## Missing cells" in result.stdout
    assert "- char=quote, context=title, quote=double" in result.stdout
    assert "- char=backtick, context=title, quote=single" in result.stdout


def test_oversized_grid_is_refused_with_single_narrowing_error(tmp_path: Path) -> None:
    axes_a = {f"axis{index}": "a" for index in range(21)}
    axes_b = {f"axis{index}": "b" for index in range(21)}
    stream = _write_stream(
        tmp_path / "oversized.jsonl",
        [
            _event(attempt_id="A-oversize-a", axes=axes_a),
            _event(attempt_id="A-oversize-b", axes=axes_b),
        ],
    )
    for extra in ([], [arg for name in axes_a for arg in ("--axis", f"{name}=a,b")]):
        result = _run(["--path", str(stream), "--json", *extra], tmp_path)
        assert result.returncode == 2
        assert result.stdout == ""
        assert "Traceback" not in result.stderr
        assert len(result.stderr.strip().splitlines()) == 1
        assert "2097152" in result.stderr
        assert "1000000" in result.stderr
        assert "narrow" in result.stderr
        for flag in ("--axis", "--target-contains", "--payload-family", "--control-id", "--where"):
            assert flag in result.stderr

    markdown = _run(["--path", str(stream)], tmp_path)
    assert markdown.returncode == 2
    assert markdown.stdout == ""
    assert len(markdown.stderr.strip().splitlines()) == 1
    assert "Traceback" not in markdown.stderr
