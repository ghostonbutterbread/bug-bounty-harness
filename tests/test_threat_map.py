"""threat_map.py offline: no key in the code, and a failed step never looks like a result."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import threat_map


@pytest.fixture
def program(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(threat_map, "BASE_DIR", tmp_path)
    monkeypatch.setattr(threat_map, "TAVILY_KEY", "")
    ghost = tmp_path / "demo" / "ghost"
    ghost.mkdir(parents=True)
    (ghost / "findings_2026-12-01_0900.json").write_text('[{"vuln_type": "xss"}]', encoding="utf-8")
    return tmp_path / "demo"


def test_the_key_comes_only_from_the_environment():
    # Compared outside the asserts: pytest prints both sides of a failed one.
    path = Path(threat_map.__file__)
    env_only = 'TAVILY_KEY = os.getenv("TAVILY_KEY", "")\n' in path.read_text(encoding="utf-8")
    key_in_code = "tvly-" in path.read_text(encoding="utf-8")
    assert env_only
    assert not key_in_code


def test_a_missing_key_is_said_and_reaches_the_prompt(program, capsys):
    result = threat_map.run_threat_map("demo", use_claude=False)
    assert "nothing was searched: set TAVILY_KEY" in capsys.readouterr().out
    prompt = Path(result["output_path"]).read_text(encoding="utf-8")
    assert "Public report search is incomplete" in prompt
    assert "**xss**: 1 finding(s)" in prompt  # any saved findings file, not one fixed date


def test_a_refused_search_is_not_zero_reports(program, monkeypatch):
    import httpx

    answers = iter([SimpleNamespace(status_code=401), SimpleNamespace(status_code=200, json=lambda: {"results": [
        {"url": "https://bugcrowd.example.test/1", "title": "t", "content": "c"}]}), httpx.ConnectError("x"),
        SimpleNamespace(status_code=200, json=lambda: {"results": []})])

    def post(*args, **kwargs):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(threat_map, "TAVILY_KEY", "synthetic")
    monkeypatch.setattr(httpx, "post", post)
    reports, problems = threat_map.fetch_public_reports("demo", [])
    assert {name: len(found) for name, found in reports.items()} == {"hackerone": 0, "bugcrowd": 1, "intigriti": 0, "general": 0}
    assert problems == ["hackerone search failed: Tavily answered HTTP 401", "intigriti search failed: ConnectError"]


def test_the_prompt_never_reaches_a_shell(program, monkeypatch):
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, stdout="# report\n", stderr="")

    monkeypatch.setattr(threat_map.subprocess, "run", run)
    text = "a\nCLAUDEPROMPT\ntouch /tmp/never\n"
    out = program.parent / "chosen.md"
    assert threat_map.generate_with_claude(text, str(out)) == "# report\n"
    assert calls[0][0] == ["claude", "--print"] and calls[0][1]["input"] == text and not calls[0][1].get("shell")
    assert threat_map.run_threat_map("demo", output=str(out))["output_path"] == str(out)
    assert out.read_text(encoding="utf-8") == "# report\n"


@pytest.mark.parametrize("outcome", [subprocess.CompletedProcess([], 1, stdout="", stderr="not logged in"),
                                     FileNotFoundError("claude"), subprocess.TimeoutExpired("claude", 120)])
def test_a_failed_claude_run_saves_no_report(program, monkeypatch, outcome):
    def run(*args, **kwargs):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(threat_map.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="Claude CLI"):
        threat_map.run_threat_map("demo")
    assert [path.name for path in (program / "ghost/reports").iterdir()] == ["_threat_map_prompt.txt"]


def test_an_unknown_program_exits_with_an_error(tmp_path):
    result = subprocess.run([sys.executable, threat_map.__file__, "no-such-program"], capture_output=True, text=True,
                            env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"})
    assert result.returncode == 1 and "Program directory not found" in result.stderr
    assert "complete" not in result.stdout
