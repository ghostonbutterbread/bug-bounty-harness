"""A payload sweep whose requests failed must not exit like one that ran and found nothing."""
import json
import sys
from pathlib import Path

import pytest

from agents import bypass_harness, llm_harness, xss_framework

PAGE = "https://app.example.test/chat"


def code(run) -> int:
    """The exit code of a main(): a message counts as 1, as it does for Python."""
    try:
        return run() or 0
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else 0 if stop.code is None else 1


@pytest.mark.parametrize(("answers", "expected"), [
    ([None] * 4, 1), (["no", None, "no", None], 3), (["no"] * 4, 0),
], ids=["none answered", "half answered", "all answered"])
def test_chat_sweep(tmp_path: Path, monkeypatch, answers, expected) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(llm_harness.time, "sleep", lambda _: None)
    monkeypatch.setattr(llm_harness.LLMHarness, "profile_target", lambda self: {})
    left = iter(answers)
    monkeypatch.setattr(llm_harness.LLMHarness, "_send", lambda self, text, record_history: next(left))
    monkeypatch.setattr(sys, "argv", ["llm_harness.py", PAGE, "--program", "synthetic", "--max-turns", "4"])
    assert code(llm_harness.main) == expected


@pytest.mark.parametrize(("fails", "expected"), [
    (lambda turn: True, 1), (lambda turn: turn % 2, 3), (lambda turn: False, 0),
], ids=["none answered", "half answered", "all answered"])
def test_forbidden_sweep(tmp_path: Path, monkeypatch, capsys, fails, expected) -> None:
    """This one holds some header tests back on purpose. That is not the target failing to answer."""
    turns = iter(range(10_000))

    def answer(request):
        if fails(next(turns)):
            raise bypass_harness.httpx.ConnectError("reset")
        return bypass_harness.httpx.Response(403, text="no")

    real = bypass_harness.httpx.AsyncClient
    monkeypatch.setattr(bypass_harness.httpx, "AsyncClient",
                        lambda **more: real(transport=bypass_harness.httpx.MockTransport(answer)))
    monkeypatch.setattr(bypass_harness.BypassOrchestrator, "_check_scope", lambda self, url: True)
    monkeypatch.setattr(sys, "argv", ["bypass_harness.py", "--target", PAGE, "--type", "403", "--rps", "5000",
                                      "--output-dir", str(tmp_path)])
    assert code(bypass_harness.main) == expected
    assert "Deferred request attempts" in capsys.readouterr().out


@pytest.mark.parametrize(("fails", "expected"), [(True, 3), (False, 1)], ids=["payloads fail", "payloads answered"])
def test_reflected_sweep(tmp_path: Path, monkeypatch, fails, expected) -> None:
    def answer(request):
        value = request.url.params.get("q", "")
        if fails and "alert" in str(request.url):
            raise xss_framework.httpx.ConnectError("reset")
        return xss_framework.httpx.Response(200, text=f"<p>{value if value.isalnum() else 'removed'}</p>")

    def one_parameter(self, target):
        self.answered = 1
        return [xss_framework.DiscoveredParam(name="q", source="url", priority=1)]

    real = xss_framework.httpx.Client
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(xss_framework.time, "sleep", lambda _: None)
    monkeypatch.setattr(xss_framework.httpx, "Client",
                        lambda **more: real(transport=xss_framework.httpx.MockTransport(answer), **more))
    monkeypatch.setattr(xss_framework.ParameterDiscovery, "run", one_parameter)
    monkeypatch.setattr(sys, "argv", ["xss_framework.py", "--target", "https://app.example.test/?q=x",
                                      "--mode", "reflected", "--skip-scope"])
    assert code(xss_framework.main) == expected
    (report,) = (tmp_path / "Shared").rglob("xss_framework_*.json")
    gaps = json.loads(report.read_text())["partial_sources"]
    assert any(gap.startswith("reflected:payload in q") for gap in gaps) is fails
