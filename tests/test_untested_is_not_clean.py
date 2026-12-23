"""A request, page or file that failed is named, so it can't be read as 'tested and clean'."""
import asyncio
import sqlite3
import sys
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "agents"))

from agents import (  # noqa: E402
    app_mapper, autonomous_recon, deep_mode_agent, google_dorker, recon_store, scope_inventory,
    xss_browser_tester, xss_framework,
)
from agents.xss_bypasses import (  # noqa: E402
    attribute_injection, dangling_markup, encoding, file_upload, polyglot, postmessage, script_context,
)
from agents.xss_types import dom, mutation, webhook  # noqa: E402

URL = "https://app.example/search"


class Session:
    """Every request times out, or answers with one fixed page."""
    def __init__(self, reply=None):
        self.reply = reply

    def get(self, url, **_kwargs):
        if self.reply is None:
            raise httpx.ReadTimeout("timed out")
        return self.reply
    post = get


def page(text="<p>nothing here</p>", status=200):
    return httpx.Response(status, text=text, request=httpx.Request("GET", URL))


def scanners():
    from agents.untested import UntestedLog
    for module in (attribute_injection, dangling_markup, encoding, polyglot, script_context):
        yield next(value for value in vars(module).values() if isinstance(value, type)
                   and issubclass(value, UntestedLog) and value is not UntestedLog)


@pytest.mark.parametrize("scanner", list(scanners()), ids=lambda cls: cls.__name__)
def test_a_payload_that_got_no_answer_is_listed(scanner, capsys):
    down = scanner(session=Session())
    assert down.scan(URL, "q") == []
    assert down.untested and all("ReadTimeout" in entry for entry in down.untested)
    assert "not tested" in capsys.readouterr().err
    up = scanner(session=Session(page()))
    up.scan(URL, "q")
    assert up.untested == []


def test_uploads_pages_and_webhooks_that_failed_are_listed(capsys):
    upload = file_upload.FileUploadXSS(session=Session())
    assert upload.scan(URL) == [] and len(upload.untested) >= 3
    for scanner in (dom.DOMXSS(URL, session=Session()), mutation.MutationXSS(URL, session=Session())):
        assert scanner.scan() == [] and len(scanner.untested) == 1
    hook = webhook.WebhookXSS(URL, session=Session())
    hook._pace_payload = lambda: None
    endpoint = webhook.WebhookEndpoint(url=URL, method="POST", service="generic", payload_format="json", fields={"text": ""})
    assert hook._inject(endpoint, "<x>") is False and hook.untested
    assert "ReadTimeout" in capsys.readouterr().err


def test_without_a_missing_page_baseline_no_path_is_called_a_webhook():
    class OnlyHome(Session):
        def get(self, url, **_kwargs):
            if "xss-webhook-probe" in url:
                raise httpx.ReadTimeout("timed out")
            return page("<html>app</html>")
    hook = webhook.WebhookXSS(URL, session=OnlyHome())
    hook._pace = lambda: None
    assert hook.discover_endpoints() == []
    assert "baseline" in hook.untested[0]


def test_screener_and_stored_check_mark_the_run_partial():
    screener = xss_framework.XSSScreener(Session(), rate_limit=1000)
    assert screener.screen(URL, []) == []
    assert any("baseline page" in source for source in screener.partial_sources)
    stored = xss_framework.StoredTester(Session(), rate_limit=1000)
    assert stored._check_execution(URL, "<x>", "T")["reflected"] is False
    assert any("payload check" in source and URL in source for source in stored.partial_sources)


@pytest.mark.parametrize("with_result", [True, False])
def test_a_page_that_did_not_load_is_an_error(with_result):
    class Page:
        def goto(self, *_args, **_kwargs):
            raise RuntimeError("net::ERR_CONNECTION_REFUSED")
    if not with_result:
        with pytest.raises(RuntimeError):
            xss_browser_tester.navigate_spa(Page(), URL)
        return
    result = xss_browser_tester.TestResult(payload="x", category="c", vector="url_param", param="q", test_url=URL)
    assert xss_browser_tester.navigate_spa(Page(), URL, result=result) == 0
    assert "did not load" in result.error and "ERR_CONNECTION_REFUSED" in result.error


@pytest.mark.parametrize("reply, status", [(httpx.ReadTimeout("x"), "error:ReadTimeout"), (httpx.Response(202), "HTTP 202")])
def test_a_search_that_did_not_run_is_a_provider_error(reply, status, monkeypatch):
    def get(*_args, **_kwargs):
        if isinstance(reply, Exception):
            raise reply
        return reply
    for name in ("BRAVE_API_KEY", "WEB_SEARCH_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(httpx, "get", get)
    dorker = google_dorker.GoogleDorker.__new__(google_dorker.GoogleDorker)
    dorker.provider_errors, dorker.limiter = [], None
    assert dorker._search_google("site:app.example") == []
    assert [(row["provider"], row["status"]) for row in dorker.provider_errors] == [("duckduckgo", status)]


def test_a_recon_tool_that_cannot_run_makes_discovery_partial(monkeypatch):
    result = SimpleNamespace(discovery_status="complete", errors=[])
    monkeypatch.setattr(autonomous_recon, "_g_result", result)
    assert autonomous_recon._run_cmd(["no-such-tool-here"]) == ""
    assert result.discovery_status == "partial" and "no-such-tool-here" in result.errors[0]


def test_a_model_that_gave_no_answer_is_named(monkeypatch, capsys):
    class Client:
        async def __aenter__(self):
            raise httpx.ConnectError("down")

        async def __aexit__(self, *_args):
            return False
    monkeypatch.setattr(deep_mode_agent.httpx, "AsyncClient", lambda **_kwargs: Client())
    agent = SimpleNamespace(api_key="k", model="m", base_url="https://model.example")
    cls = next(value for value in vars(deep_mode_agent).values() if hasattr(value, "_query_model"))
    assert asyncio.run(cls._query_model(agent, "hi")) == ""
    assert "ConnectError" in capsys.readouterr().err


def test_an_unreadable_promoted_spec_is_named(tmp_path, capsys):
    spec = tmp_path / "broken.md"
    spec.write_text("not a promoted spec")
    assert app_mapper._assignment_identities_for_status(spec) == []
    assert app_mapper._promoted_handoff_from_spec(tmp_path, tmp_path, spec, source="test") is None
    assert capsys.readouterr().err.count(str(spec)) == 2


def test_a_new_program_has_no_imports_but_a_damaged_index_is_an_error(monkeypatch):
    def fails_with(message, kind=sqlite3.OperationalError):
        @contextmanager
        def conn(_program):
            raise kind(message)
            yield
        monkeypatch.setattr(recon_store.url_ingest, "get_conn", conn)
    fails_with("no such table: imports")
    assert recon_store._latest_import_id("new") == 0
    for message, kind in (("database is locked", sqlite3.OperationalError),
                          ("database disk image is malformed", sqlite3.DatabaseError)):
        fails_with(message, kind)
        with pytest.raises(sqlite3.DatabaseError, match=message):
            recon_store._latest_import_id("damaged")


def test_a_saved_scope_page_that_cannot_be_parsed_is_named(tmp_path, monkeypatch, capsys):
    (tmp_path / "raw").mkdir()
    saved = tmp_path / "raw" / "intigriti-page.html"
    saved.write_text("<html>")

    def broken(*_args):
        raise ValueError("no program data")
    monkeypatch.setattr(scope_inventory, "_puller", lambda: SimpleNamespace(parse_intigriti_public_program=broken))
    assert scope_inventory._reparse_saved_page(tmp_path) == []
    err = capsys.readouterr().err
    assert str(saved) in err and "exclusions are not in the inventory" in err
