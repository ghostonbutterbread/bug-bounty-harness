"""A failed step is reported, not passed off as an empty or negative result."""
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "agents"))

from agents import (  # noqa: E402
    browser_block_fix, google_dorker, retard_collaboration, ssrf_escalation, subdomain_agent, xss_browser_hunter,
    xss_browser_tester, xss_framework,
)
from agents.surface_index import build as surface_build  # noqa: E402
from agents.xss_bypasses import postmessage  # noqa: E402
from agents.xss_types import dom  # noqa: E402


class Down:
    """A session whose every request times out."""
    def get(self, *_args, **_kwargs):
        raise httpx.ReadTimeout("timed out")


# --- SSRF escalation

SSRF_PATHS = [ssrf_escalation.try_aws_metadata, ssrf_escalation.try_gcp_metadata, ssrf_escalation.try_k8s_escalation,
              ssrf_escalation.try_redis_escalation, ssrf_escalation.try_docker_escalation,
              ssrf_escalation.try_vault_escalation]


@pytest.fixture
def ssrf_config():
    return SimpleNamespace(ssrf_url="https://app.example/fetch", ssrf_param="url")


@pytest.mark.parametrize("attempt", SSRF_PATHS)
def test_ssrf_with_no_response_is_not_measured(attempt, ssrf_config, monkeypatch):
    monkeypatch.setattr(ssrf_escalation.httpx, "get", Down().get)
    path = attempt(ssrf_config)
    assert (path.outcome, path.success) == ("not measured", False)
    text = " ".join(path.escalation_steps)
    assert "NOT MEASURED" in text and "ReadTimeout" in text and "not accessible" not in text and "reached" not in text


def test_ssrf_with_some_responses_names_what_failed(ssrf_config, monkeypatch):
    replies = iter([httpx.Response(404), httpx.ReadTimeout("x"), httpx.Response(404), httpx.Response(404)])

    def get(*_args, **_kwargs):
        reply = next(replies)
        if isinstance(reply, Exception):
            raise reply
        return reply
    monkeypatch.setattr(ssrf_escalation.httpx, "get", get)
    path = ssrf_escalation.try_gcp_metadata(ssrf_config)
    assert path.outcome == "not confirmed" and path.errors == ["instance/name: ReadTimeout"]


# --- XSS framework

def finding():
    return xss_framework.XSSFinding("reflected", "https://a.example", "q", "<x>", "html", "", "https://a.example?q=x",
                                    "P2", "none", "")


def test_a_browser_that_cannot_start_is_not_an_unexecuted_payload(monkeypatch):
    def broken():
        raise RuntimeError("Executable doesn't exist")
    monkeypatch.setattr(xss_framework, "_HAS_PLAYWRIGHT", True)
    monkeypatch.setattr(xss_framework, "sync_playwright", broken, raising=False)
    item = finding()
    assert xss_framework.verify_with_browser(item) is False
    assert item.browser_check.startswith("not measured: RuntimeError")
    monkeypatch.setattr(xss_framework, "_HAS_PLAYWRIGHT", False)
    assert xss_framework.verify_with_browser(item) is False and item.browser_check.startswith("not run")


def test_failed_fuzz_and_render_requests_make_the_run_incomplete(monkeypatch):
    discovery = xss_framework.ParameterDiscovery(Down(), rate_limit=1000)
    stored = xss_framework.StoredTester(Down(), rate_limit=1000)
    for phase in (discovery, stored):
        monkeypatch.setattr(phase, "_pace", lambda *_: None)
    assert discovery._fuzz_params("https://a.example/") == []
    total = len(xss_framework.COMMON_PARAMS_WORDLIST)
    assert discovery.partial_sources == [f"fuzz:{total} of {total} parameter names (timed out)"]
    assert stored._find_render(["https://a.example/view"], "T") == []
    assert stored._submit("https://a.example/save", "q", "v") is False
    assert [item.split()[0] for item in stored.partial_sources] == ["stored:render", "stored:submit"]


# --- browser testers

class Page:
    """A page that loads but never lets a form be submitted."""
    def __init__(self, sent: int = 0):
        self.sent = sent

    def on(self, *_): ...
    def close(self): ...
    def fill(self, *_a, **_k): ...
    def wait_for_selector(self, *_a, **_k): ...
    def wait_for_timeout(self, *_): ...
    def wait_for_load_state(self, *_a, **_k): ...
    def wait_for_function(self, *_a, **_k): ...
    def goto(self, *_a, **_k): return SimpleNamespace(status=200)
    def content(self): return "<html></html>"
    def query_selector(self, *_): return None
    def press(self, *_a, **_k): raise RuntimeError("detached")

    def evaluate(self, script, *_):
        if "postMessage" in script:
            self.sent -= 1
            if self.sent < 0:
                raise RuntimeError("navigated away")
        return None


FORM = {"selector": "input[name='q']", "name": "q"}


@pytest.mark.parametrize("module, extra", [(xss_browser_tester, (None, False)), (xss_browser_hunter, (False,))])
def test_a_form_that_was_never_submitted_is_an_error_not_a_miss(module, extra, monkeypatch):
    monkeypatch.setattr(module, "make_page", lambda _context: (Page(), []))
    result = module.test_form_input(None, "https://a.example", FORM, "<x>", "basic", *extra)
    assert "never submitted" in result.error and not result.executed


@pytest.mark.parametrize("sent, field", [(0, "error"), (2, "notes")])
def test_messages_that_could_not_be_sent_are_reported(sent, field, monkeypatch):
    monkeypatch.setattr(xss_browser_tester, "make_page", lambda _context: (Page(sent), []))
    result = xss_browser_tester.test_postmessage(None, "https://a.example", "<x>", "basic", None, False)
    assert f"{4 - sent} of 4 messages could not be sent" in getattr(result, field)


def test_a_form_with_no_matching_field_is_not_a_successful_post(monkeypatch):
    browser = browser_block_fix.BrowserBlockFix.__new__(browser_block_fix.BrowserBlockFix)
    browser._context = None
    browser._page = SimpleNamespace(goto=lambda *_a, **_k: None, click=Down().get)
    monkeypatch.setattr(browser, "_url", lambda path: path, raising=False)
    reply = browser.browser_post("https://a.example/login", data={"user": "a", "pass": "b"})
    assert reply["success"] is False and "user, pass" in json.dumps(reply)


# --- collectors

def test_unread_scripts_are_named(capsys):
    html = '<script src="https://a.example/app.js"></script>'
    collector = next(cls for cls in vars(dom).values() if isinstance(cls, type) and hasattr(cls, "collect_sinks"))
    collector = collector.__new__(collector)
    collector.session, collector.target_url = Down(), "https://a.example/"
    assert collector.collect_sinks(SimpleNamespace(text=html)) == []
    assert "app.js (ReadTimeout)" in capsys.readouterr().out

    scanner = next(cls for cls in vars(postmessage).values() if isinstance(cls, type) and hasattr(cls, "_collect_js"))
    scanner = scanner.__new__(scanner)
    scanner.session, scanner.limiter = Down(), None
    assert not any(scanner._collect_js("https://a.example", html))
    assert "1 of 1 script(s) could not be read" in capsys.readouterr().out


@pytest.mark.parametrize("tool", [
    "import sys; sys.exit(3)", "pass",  # an error exit, and a tool that prints nothing
])
def test_a_failed_filter_keeps_the_whole_list(tool, tmp_path, monkeypatch, capsys):
    script = tmp_path / "anew"
    script.write_text(f"#!{sys.executable}\n{tool}\n")
    script.chmod(0o755)
    monkeypatch.setattr(subdomain_agent, "_which", lambda _name: str(script))
    assert subdomain_agent.dedup_with_anew({"b.example", "a.example"}) == ["a.example", "b.example"]
    assert subdomain_agent.normalize_with_uro(["https://a.example/1"]) == ["https://a.example/1"]
    assert capsys.readouterr().out.count("keeping the unfiltered list") == 2


# --- saved state

def test_damaged_collaboration_state_is_kept(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    folder = tmp_path / "Shared/bounty_recon/demo/ghost/collaboration"
    folder.mkdir(parents=True)
    (folder / "state.json").write_text("{half")
    assert retard_collaboration._load_state("demo")["areas_explored"] == []
    assert [path.read_text() for path in folder.glob("state.damaged-*.json")] == ["{half"]
    assert "old copy kept at" in capsys.readouterr().err


def test_an_unreadable_control_card_is_a_warning_and_a_missing_one_is_not(tmp_path):
    builder = SimpleNamespace(root=tmp_path, warnings=[])
    read = surface_build.__dict__
    owner = next(cls for cls in read.values() if isinstance(cls, type) and hasattr(cls, "_control_raw_value"))
    (tmp_path / "card").mkdir()
    assert owner._control_raw_value(builder, "card/index.md") is None and builder.warnings == []
    (tmp_path / "card/control.json").write_text("{half")
    assert owner._control_raw_value(builder, "card/index.md") is None
    assert "control card not readable" in builder.warnings[0]
