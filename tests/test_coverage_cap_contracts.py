"""Discovery coverage is bounded by pace, never by an item count.

Synthetic and offline. BBH scripts may pace requests, and may accept an
explicit budget, but they must not carry a built-in cap that silently drops
in-scope work. These cases pin the shapes that regressed before: a JS list
truncated to the first N files, a scope list clipped to 20 domains, and a
budget that stopped a run without recording what was left.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

import program_config
from agents import apk_analyzer, google_dorker, rate_limiter
from agents import xss_framework, xss_hunter
from agents.xss_framework import DOMTester, ParameterDiscovery
from agents.xss_hunter import XSSHunter
from agents.xss_types import webhook

SCRIPT_COUNT = 40


@pytest.fixture(autouse=True)
def _storage_stays_out_of_the_real_shared_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared" / "web_bounty"))


class _Response:
    status_code = 200
    headers: dict[str, str] = {}

    def __init__(self, text: str = "") -> None:
        self.text = text

    def raise_for_status(self) -> None:
        return None

    def json(self):
        return json.loads(self.text)


class _RecordingSession:
    """Serves one HTML page listing SCRIPT_COUNT scripts, then empty JS."""

    def __init__(self, page_html: str) -> None:
        self.page_html = page_html
        self.requested: list[str] = []

    def get(self, url: str, **kwargs):
        self.requested.append(url)
        if url.endswith(".js"):
            return _Response("var x = 1;")
        return _Response(self.page_html)


def _page_with_scripts(base: str) -> str:
    tags = "".join(f'<script src="{base}/s{index}.js"></script>' for index in range(SCRIPT_COUNT))
    return f"<html><head>{tags}</head><body>ok</body></html>"


def test_rate_limiter_default_pace_is_the_published_ceiling() -> None:
    assert rate_limiter.DEFAULT_TARGET_RPS == 15.0
    limiter = rate_limiter.create_http_limiter()
    assert limiter._rps == rate_limiter.DEFAULT_TARGET_RPS


def test_rate_policy_shares_the_ceiling_and_starts_fragile_flows_slow() -> None:
    skill = " ".join(
        (Path(__file__).resolve().parents[1] / "skills/bounty-tools/SKILL.md").read_text(encoding="utf-8").split()
    )
    assert "Program policy wins: use the published program rate limit, lower or higher than `15 rps`" in skill
    assert "`15 rps` is the default maximum live HTTP budget for the host or app area—a bound to adapt below, not a target." in skill
    assert "default ceiling: published `program_rate_limit` if any, else `15 rps`" in skill
    assert "shared by every live agent/process on it; three concurrent agents split it (~5 rps each)" in skill
    assert "never 15 each" in skill
    assert "stable read-only or payload-probe loops may use the ceiling, signed in or not" in skill
    assert "state-changing or fragile flows start at `1-3 rps`, and from there you can raise the rate as you see fit, up to the ceiling" in skill
    assert "authenticated, state-changing" not in skill
    assert "slow below it on app pressure" in skill


def test_js_parameter_discovery_reads_every_discovered_script() -> None:
    base = "https://target.invalid"
    session = _RecordingSession(_page_with_scripts(base))
    # A high pace keeps the test fast; the point is that nothing is skipped.
    discovery = ParameterDiscovery(session, rate_limit=1000.0)
    discovery._extract_from_js(f"{base}/app")
    fetched = [url for url in session.requested if url.endswith(".js")]
    assert len(fetched) == SCRIPT_COUNT


def test_hunter_collects_every_script_url() -> None:
    base = "https://target.invalid"
    hunter = XSSHunter(f"{base}/app", {"q": "1"}, rate_limit=1000.0)
    urls = hunter._extract_script_urls(_page_with_scripts(base))
    assert len(urls) == SCRIPT_COUNT


def test_hunter_paces_every_request_it_makes(monkeypatch) -> None:
    """The hunter used to store --rate-limit and never act on it."""
    hunter = XSSHunter("https://target.invalid/app", {"q": "1"}, rate_limit=4.0)
    assert hunter._request_delay == pytest.approx(0.25)

    waits: list[str] = []
    monkeypatch.setattr(hunter, "_limiter", None)  # exercise the sleep fallback
    monkeypatch.setattr(xss_hunter.time, "sleep", lambda seconds: waits.append(seconds))
    hunter.session = _RecordingSession("<html></html>")
    hunter._make_request({"q": "probe"})
    assert waits == [pytest.approx(0.25)], "no pace applied to the main request path"

    waits.clear()
    base = "https://target.invalid"
    hunter.session = _RecordingSession(_page_with_scripts(base))
    hunter._collect_sinks(_Response(_page_with_scripts(base)))
    assert len(waits) == SCRIPT_COUNT, "JS collection must pace every fetch"


def test_hunter_pacing_prefers_the_rate_limiter() -> None:
    """A loop without a cap must pace through rate_limiter, which backs off on 429."""
    hunter = XSSHunter("https://target.invalid/app", {"q": "1"}, rate_limit=4.0)
    assert isinstance(hunter._limiter, rate_limiter.RateLimiter)


def test_js_discovery_and_dom_analysis_pace_every_fetch(monkeypatch) -> None:
    base = "https://target.invalid"
    waits: list[float] = []
    monkeypatch.setattr(xss_framework.time, "sleep", lambda seconds: waits.append(seconds))

    discovery = ParameterDiscovery(_RecordingSession(_page_with_scripts(base)), rate_limit=4.0)
    monkeypatch.setattr(discovery, "_limiter", None)  # exercise the sleep fallback
    discovery._extract_from_js(f"{base}/app")
    # The landing page counts: it is the response most likely to carry the
    # first Retry-After, so it must be paced and observed like the rest.
    assert len(waits) == SCRIPT_COUNT + 1, "JS parameter discovery must pace every fetch"

    waits.clear()
    dom = DOMTester(_RecordingSession(_page_with_scripts(base)), rate_limit=4.0)
    monkeypatch.setattr(dom, "_limiter", None)
    dom.analyze(f"{base}/app")
    assert len(waits) == SCRIPT_COUNT + 1, "DOM analysis must pace every fetch"


def test_payload_phases_default_to_the_host_ceiling() -> None:
    """Stable payload loops use the host ceiling; fragile flows pass a lower rate.

    Reading the app and stable payload-probe phases default to 15 rps. Pass a
    lower payload_rate for state-changing or fragile flows, not for being signed in.
    """
    assert rate_limiter.DEFAULT_PAYLOAD_RPS == rate_limiter.DEFAULT_TARGET_RPS
    framework = xss_framework.XSSFramework(
        "https://target.invalid/app", program="adhoc", skip_scope=True
    )
    assert framework.rate_limit == rate_limiter.DEFAULT_TARGET_RPS
    assert framework.payload_rate == rate_limiter.DEFAULT_PAYLOAD_RPS
    payload_delay = pytest.approx(1.0 / rate_limiter.DEFAULT_PAYLOAD_RPS)
    assert framework.screener._delay == payload_delay
    assert framework.reflected_tester._delay == payload_delay
    assert framework.stored_tester._delay == payload_delay
    # Read-only phases keep the faster host pace.
    assert framework.discovery.rate_limit == rate_limiter.DEFAULT_TARGET_RPS
    assert framework.dom_tester._delay == pytest.approx(1.0 / rate_limiter.DEFAULT_TARGET_RPS)


def test_explicit_payload_rate_overrides_the_default() -> None:
    framework = xss_framework.XSSFramework(
        "https://target.invalid/app", program="adhoc", skip_scope=True,
        rate_limit=10.0, payload_rate=1.0,
    )
    assert framework.payload_rate == 1.0
    assert framework.reflected_tester._delay == pytest.approx(1.0)


def test_every_default_pace_fallback_matches_the_canonical_value() -> None:
    """Modules keep a literal fallback for standalone imports; pin them together."""
    repo = Path(__file__).resolve().parents[1]
    assignment = re.compile(
        r"^(DEFAULT_TARGET_RPS|DEFAULT_PAYLOAD_RPS)\s*=\s*([0-9]+(?:\.[0-9]+)?)\s*(?:#.*)?$"
    )
    literals: dict[str, float] = {}
    for path in sorted(repo.rglob("*.py")):
        if ".venv" in path.parts or "__pycache__" in path.parts:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            match = assignment.match(line.strip())
            if match:
                # Keyed by line, so a second literal in the same file counts too.
                literals[f"{path.relative_to(repo)}:{number}:{match.group(1)}"] = float(match.group(2))
    canonical = {
        "DEFAULT_TARGET_RPS": rate_limiter.DEFAULT_TARGET_RPS,
        "DEFAULT_PAYLOAD_RPS": rate_limiter.DEFAULT_PAYLOAD_RPS,
    }
    mismatched = {
        where: value
        for where, value in literals.items()
        if value != canonical[where.rsplit(":", 1)[1]]
    }
    assert not mismatched, f"fallback pace drifted from agents/rate_limiter.py: {mismatched}"
    # The sweep must actually be finding the fallbacks, not matching nothing.
    assert len(literals) >= 8, f"only found {len(literals)} pace literals: {sorted(literals)}"


class _SpanLogger:
    """Collects the RESULT span so a scan's own coverage claim can be read."""

    def __init__(self) -> None:
        self.spans: list[dict] = []

    def log_span(self, **kwargs) -> None:
        self.spans.append(kwargs)

    def result_params(self) -> dict:
        return [s for s in self.spans if s.get("level") == "RESULT"][-1]["params"]


def _write_smali(root: Path, count: int) -> None:
    smali = root / "smali"
    smali.mkdir(parents=True)
    for index in range(count):
        (smali / f"C{index}.smali").write_text(
            "invoke-virtual {v0, v1}, Landroid/webkit/WebView;->addJavascriptInterface(...)V\n",
            encoding="utf-8",
        )


def test_smali_scan_defaults_to_every_file(tmp_path: Path) -> None:
    import inspect

    # A 500-file default used to stop the scan here with no record of the rest.
    assert inspect.signature(apk_analyzer.scan_smali).parameters["max_files"].default == 0

    _write_smali(tmp_path, 12)
    apk_analyzer.FINDINGS.clear()
    logger = _SpanLogger()
    apk_analyzer.scan_smali(tmp_path, logger=logger)
    params = logger.result_params()
    assert params["files_total"] == 12
    assert params["files_scanned"] == 12
    assert params["files_unscanned"] == 0
    assert params["truncated"] is False
    assert len(apk_analyzer.FINDINGS) == 12


def test_smali_budget_reports_the_files_it_skipped(tmp_path: Path) -> None:
    _write_smali(tmp_path, 12)
    apk_analyzer.FINDINGS.clear()
    logger = _SpanLogger()
    apk_analyzer.scan_smali(tmp_path, logger=logger, max_files=4)
    params = logger.result_params()
    assert params["files_scanned"] == 4
    assert params["files_total"] == 12
    assert params["files_unscanned"] == 8
    assert params["truncated"] is True


def test_dork_sweep_runs_every_dork_by_default(tmp_path: Path, monkeypatch) -> None:
    dorker = google_dorker.GoogleDorker("demo", ["example.invalid"], results_dir=str(tmp_path))
    dorker.scope = None
    dorker.limiter = None
    monkeypatch.setattr(dorker, "_search_google", lambda query: [])
    stats = dorker.run(delay=0)
    planned = sum(len(info["dorks"]) for info in google_dorker.DORK_CATEGORIES.values())
    assert stats["planned_searches"] == planned
    assert stats["total_searches"] == planned
    assert stats["stopped_early"] is False
    assert stats["dorks_unrun"] == 0


def test_dork_budget_reports_what_it_skipped(tmp_path: Path, monkeypatch) -> None:
    dorker = google_dorker.GoogleDorker("demo", ["example.invalid"], results_dir=str(tmp_path))
    dorker.scope = None
    dorker.limiter = None
    monkeypatch.setattr(dorker, "_search_google", lambda query: [])
    stats = dorker.run(max_dorks=3, delay=0)
    assert stats["total_searches"] == 3
    assert stats["stopped_early"] is True
    assert stats["dorks_unrun"] == stats["planned_searches"] - 3


def test_program_config_keeps_every_parsed_scope_domain(tmp_path: Path, monkeypatch) -> None:
    program_dir = tmp_path / "web_bounty" / "demo" / "web"
    scope_dir = program_dir / "scope"
    scope_dir.mkdir(parents=True)
    domains = [f"host{index}.example.com" for index in range(35)]
    (scope_dir / "scope.md").write_text(
        "# Scope\n" + "\n".join(f"- `{domain}`" for domain in domains),
        encoding="utf-8",
    )
    monkeypatch.setattr(program_config, "BASE_DIR", tmp_path / "web_bounty")
    monkeypatch.setattr(program_config, "SCOPES_DIR", tmp_path / "scopes")

    cfg = program_config.ProgramConfig.load("demo")

    # A 20-domain cap used to hide in-scope hosts from every consumer.
    assert len(cfg.scope_domains) == len(domains)
    assert cfg.rate_limit_rps == rate_limiter.DEFAULT_TARGET_RPS


# ---------------------------------------------------------------------------
# The fixes themselves, not just the absence of caps. A review's mutation pass
# showed each of these reverts silently: the behaviour is right but undefended.
# ---------------------------------------------------------------------------


class _CdxSession:
    """Scripted Wayback CDX: a page count, then one row list per page."""

    def __init__(self, pages: object, rows_per_page: dict[int, list[str]],
                 fail_pages: tuple[int, ...] = ()) -> None:
        self.pages = pages
        self.rows_per_page = rows_per_page
        self.fail_pages = fail_pages
        self.calls: list[dict] = []

    def get(self, url: str, params: dict | None = None, **kwargs):
        params = params or {}
        self.calls.append(params)
        if params.get("showNumPages"):
            if self.pages is None:
                raise RuntimeError("pagination unavailable")
            return _Response(str(self.pages))
        if "page" in params:
            page = int(params["page"])
            if page in self.fail_pages:
                raise RuntimeError(f"page {page} failed")
            rows = self.rows_per_page.get(page, [])
        else:  # the bounded fallback request
            rows = self.rows_per_page.get("fallback", [])
        return _Response(json.dumps([["original"]] + [[row] for row in rows]))


def _discovery_with(session) -> ParameterDiscovery:
    discovery = ParameterDiscovery(session, rate_limit=1000.0)
    discovery._archive_limiter = None
    return discovery


def test_wayback_reads_every_page_the_archive_reports() -> None:
    session = _CdxSession(3, {
        0: ["https://target.invalid/a?one=1"],
        1: ["https://target.invalid/b?two=2"],
        2: ["https://target.invalid/c?three=3"],
    })
    discovery = _discovery_with(session)
    found = discovery._fetch_wayback("https://target.invalid/app")
    assert sorted(param.name for param in found) == ["one", "three", "two"]
    assert [call.get("page") for call in session.calls if "page" in call] == ["0", "1", "2"]
    assert discovery.partial_sources == []


def test_wayback_reports_a_failed_page_instead_of_a_thin_result() -> None:
    session = _CdxSession(3, {
        0: ["https://target.invalid/a?one=1"],
        2: ["https://target.invalid/c?three=3"],
    }, fail_pages=(1,))
    discovery = _discovery_with(session)
    found = discovery._fetch_wayback("https://target.invalid/app")
    assert sorted(param.name for param in found) == ["one", "three"]
    assert discovery.partial_sources == ["wayback:page-1"]


@pytest.mark.parametrize(
    ("pages", "reason"),
    [(None, "wayback:pagination-unavailable"), (0, "wayback:zero-pages")],
)
def test_wayback_without_a_usable_page_count_is_bounded_and_says_so(pages, reason) -> None:
    """Zero pages is not evidence of an empty archive."""
    session = _CdxSession(pages, {"fallback": ["https://target.invalid/a?one=1"]})
    discovery = _discovery_with(session)
    found = discovery._fetch_wayback("https://target.invalid/app")
    assert [param.name for param in found] == ["one"]
    assert discovery.partial_sources == [reason]
    fallback = [call for call in session.calls if "limit" in call]
    assert fallback and fallback[0]["limit"] == str(xss_framework.WAYBACK_FALLBACK_ROWS)


def test_partial_discovery_reaches_the_saved_report(tmp_path, monkeypatch) -> None:
    framework = xss_framework.XSSFramework(
        "https://target.invalid/app", program="adhoc", skip_scope=True
    )
    framework.discovery.partial_sources.append("wayback:page-7")
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    framework._save_report()
    saved = sorted(tmp_path.rglob("xss_framework_*.json"))
    assert saved, "no report written"
    assert json.loads(saved[0].read_text())["partial_sources"] == ["wayback:page-7"]


class _BraveSession:
    """Stands in for the httpx module: Brave API pages, plus a scrape counter."""

    def __init__(self, pages: list[tuple[int, list[str]]],
                 raise_on_offset: int | None = None) -> None:
        self.pages = pages
        self.offsets: list[int] = []
        self.scraped: list[str] = []
        self.raise_on_offset = raise_on_offset

    def get(self, url: str, headers=None, params=None, timeout=None):
        if "duckduckgo" in url or "google" in url:
            self.scraped.append(url)
            return _BraveResponse(200, [])
        offset = int((params or {}).get("offset", 0))
        self.offsets.append(offset)
        if offset == self.raise_on_offset:
            raise OSError("connection reset by peer")
        status, urls = self.pages[offset] if offset < len(self.pages) else (200, [])
        return _BraveResponse(status, urls)


class _BraveResponse:
    def __init__(self, status: int, urls: list[str]) -> None:
        self.status_code = status
        self.headers: dict[str, str] = {}
        self._urls = urls
        self.text = ""

    def json(self) -> dict:
        return {"web": {"results": [{"url": url, "title": "t", "description": "d"}
                                    for url in self._urls]}}


def _dorker_with_brave(monkeypatch, session) -> google_dorker.GoogleDorker:
    """A dorker whose only wiring is the Brave path under test."""
    dorker = google_dorker.GoogleDorker.__new__(google_dorker.GoogleDorker)
    dorker.limiter = None
    dorker._brave = _NoPace()
    dorker.provider_errors = []
    dorker.scope = None
    # `_search_google` imports httpx inside the function, so the fake has to be
    # the module the import resolves to.
    monkeypatch.setitem(sys.modules, "httpx", session)
    monkeypatch.setenv("BRAVE_API_KEY", "test-key")
    return dorker


class _NoPace:
    def wait(self) -> None:
        return None

    def adapt_to_response(self, response) -> None:
        return None


def test_brave_empty_result_does_not_fall_through_to_html_scraping(monkeypatch) -> None:
    """A 200 with no hits means "no hits", not "scrape DuckDuckGo instead"."""
    session = _BraveSession([(200, [])])
    dorker = _dorker_with_brave(monkeypatch, session)
    assert dorker._search_google("site:target.invalid") == []
    assert session.scraped == [], "a successful empty page must not trigger a scrape"
    assert dorker.provider_errors == []


def test_brave_mixed_page_refusal_is_reported_as_partial(monkeypatch) -> None:
    """A quota refusal mid-pagination leaves a truncated set; say so."""
    full_page = [f"https://target.invalid/{index}" for index in range(google_dorker.BRAVE_PAGE_SIZE)]
    session = _BraveSession([(200, full_page), (429, [])])
    dorker = _dorker_with_brave(monkeypatch, session)
    results = dorker._search_google("site:target.invalid")
    assert len(results) == google_dorker.BRAVE_PAGE_SIZE
    assert session.scraped == []
    assert dorker.provider_errors, "a refused page must be recorded"
    assert dorker.provider_errors[0]["status"] == 429
    assert dorker.provider_errors[0]["partial"] is True


def test_brave_total_refusal_falls_back_and_records_why(monkeypatch) -> None:
    session = _BraveSession([(401, [])])
    dorker = _dorker_with_brave(monkeypatch, session)
    dorker._search_google("site:target.invalid")
    assert dorker.provider_errors[0]["status"] == 401
    assert dorker.provider_errors[0]["partial"] is False
    assert session.scraped, "a provider that never answered should fall back"


def test_smali_webview_pattern_has_no_unbounded_dotall_gap() -> None:
    """An unbounded `.*` here was quadratic: ~8s on one 400KB file."""
    gapped = [
        entry[0] for entry in apk_analyzer.SMALI_PATTERNS
        if "setJavaScriptEnabled" in entry[0] and "addJavascriptInterface" in entry[0]
    ]
    assert gapped, "the paired WebView rule is gone"
    for pattern in gapped:
        assert ".*" not in pattern, f"unbounded gap restored: {pattern}"
        assert ".{0," in pattern


def test_smali_pattern_matches_a_near_pair_and_not_a_distant_one() -> None:
    pattern = next(
        entry[0] for entry in apk_analyzer.SMALI_PATTERNS
        if "setJavaScriptEnabled" in entry[0] and "addJavascriptInterface" in entry[0]
    )
    compiled = re.compile(pattern, re.DOTALL)
    near = "setJavaScriptEnabled(Z)V" + ("x" * 100) + "addJavascriptInterface"
    far = "setJavaScriptEnabled(Z)V" + ("x" * 5000) + "addJavascriptInterface"
    assert compiled.search(near), "a pair inside one method must still match"
    assert not compiled.search(far), "the bound is what keeps the scan linear"


class _WebhookProbe:
    headers = {"content-type": "text/html"}

    def __init__(self, status: int, text: str) -> None:
        self.status_code = status
        self.text = text

    def raise_for_status(self) -> None:
        return None


class _CatchAllSession:
    """A host that answers 200 with the same SPA shell for every path."""

    SHELL = "<html><body>" + ("app " * 50) + "</body></html>"

    def __init__(self) -> None:
        self.requested: list[str] = []

    def get(self, url: str, **kwargs):
        self.requested.append(url)
        return _WebhookProbe(200, self.SHELL)

    def post(self, url: str, **kwargs):
        self.requested.append(f"POST {url}")
        return _WebhookProbe(200, "")


def test_webhook_discovery_does_not_trust_a_catch_all_host(capsys) -> None:
    """Removing the endpoint cap must not mean payloads at every SPA route."""
    session = _CatchAllSession()
    tester = webhook.WebhookXSS("https://target.invalid", session=session, rate_limit=1000.0)
    endpoints = tester.discover_endpoints()
    assert endpoints == [], "an SPA catch-all is not a set of webhook endpoints"
    assert tester.suppressed_paths == len(webhook.WEBHOOK_PATH_HINTS)
    assert "catch-all" in capsys.readouterr().out
    assert not [url for url in session.requested if url.startswith("POST")]


def test_webhook_paces_every_payload_request() -> None:
    """Pacing once per (inject, trace) pair ran at twice the configured rate."""
    session = _CatchAllSession()
    tester = webhook.WebhookXSS("https://target.invalid", session=session, rate_limit=1000.0)
    paces: list[str] = []
    tester._pace_payload = lambda: paces.append("payload")
    endpoint = webhook.WebhookEndpoint(
        url="https://target.invalid/api/webhook",
        method="POST",
        payload_format="json",
        service="generic",
        fields={"text": "string"},
        notification_url="https://target.invalid/feed",
    )
    tester._inject(endpoint, "<script>1</script>")
    tester._trace_delivery(endpoint, "<script>1</script>")
    assert len(paces) == 2, "each payload-bearing request paces for itself"


def test_webhook_payload_pace_defaults_to_the_host_ceiling() -> None:
    tester = webhook.WebhookXSS("https://target.invalid", session=_CatchAllSession())
    assert tester.rate_limit == rate_limiter.DEFAULT_TARGET_RPS
    assert tester.payload_rate == rate_limiter.DEFAULT_PAYLOAD_RPS


class _RecordingLimiter:
    """Stands in for RateLimiter to prove pace and 429 adaptation are wired."""

    def __init__(self) -> None:
        self.waits: list[str] = []
        self.observed: list[int] = []

    def wait(self) -> None:
        self.waits.append("")

    def wait_for_host(self, host: str) -> None:
        self.waits.append(host)

    def adapt_to_response(self, response) -> None:
        self.observed.append(getattr(response, "status_code", 0))


def test_hunter_default_pace_is_the_host_ceiling() -> None:
    """Every request this tool sends carries a payload; the default is the host ceiling."""
    hunter = XSSHunter("https://target.invalid/app", {"q": "1"})
    assert hunter.rate_limit == rate_limiter.DEFAULT_PAYLOAD_RPS
    parser_default = {
        action.dest: action.default for action in xss_hunter.build_parser()._actions
    }["rate_limit"]
    assert parser_default == rate_limiter.DEFAULT_PAYLOAD_RPS


def test_payload_phase_class_defaults_are_the_host_ceiling() -> None:
    """These classes are constructed directly too, not only via XSSFramework."""
    payload_delay = pytest.approx(1.0 / rate_limiter.DEFAULT_PAYLOAD_RPS)
    session = _RecordingSession("<html></html>")
    assert xss_framework.XSSScreener(session)._delay == payload_delay
    assert xss_framework.ReflectedTester(session)._delay == payload_delay
    assert xss_framework.StoredTester(session)._delay == payload_delay
    # Read-only phases keep the host ceiling.
    read_delay = pytest.approx(1.0 / rate_limiter.DEFAULT_TARGET_RPS)
    assert ParameterDiscovery(session)._delay == read_delay
    assert DOMTester(session)._delay == read_delay


class _ThrottledResponse:
    status_code = 429
    headers = {"Retry-After": "2"}
    text = ""
    url = "https://target.invalid/app"

    def raise_for_status(self) -> None:
        return None


def test_a_throttled_response_reaches_the_limiter(monkeypatch) -> None:
    """Pace without adaptation hammers through a 429 at a steady rate."""
    hunter = XSSHunter("https://target.invalid/app", {"q": "1"})
    limiter = _RecordingLimiter()
    hunter._limiter = limiter

    class _ThrottlingSession:
        def get(self, url: str, **kwargs):
            return _ThrottledResponse()

    hunter.session = _ThrottlingSession()
    hunter._make_request({"q": "probe"})
    assert limiter.waits, "the request was not paced"
    assert limiter.observed == [429], "a 429 must reach the limiter's backoff"


def test_discovery_and_payload_phases_report_throttling(monkeypatch) -> None:
    session = _RecordingSession(_page_with_scripts("https://target.invalid"))
    discovery = ParameterDiscovery(session)
    discovery._limiter = _RecordingLimiter()
    discovery._extract_from_js("https://target.invalid/app")
    # One landing page plus every script, each paced and each observed.
    assert len(discovery._limiter.waits) == SCRIPT_COUNT + 1
    assert len(discovery._limiter.observed) == SCRIPT_COUNT + 1

    reflected = xss_framework.ReflectedTester(session)
    reflected._limiter = _RecordingLimiter()
    reflected._send("https://target.invalid/app", "q", "<script>1</script>")
    assert len(reflected._limiter.waits) == 1
    assert reflected._limiter.observed == [200]

    # Counts, not truthiness: a missing pace at one request site of a phase
    # with several of them would otherwise pass.
    params = [
        xss_framework.DiscoveredParam(name=f"p{index}", source="test",
                                      url=f"https://target.invalid/app?p{index}=1", priority=5)
        for index in range(4)
    ]
    screener = xss_framework.XSSScreener(session)
    screener._limiter = _RecordingLimiter()
    screener.screen("https://target.invalid/app", params)
    # One baseline fetch plus one probe per parameter.
    assert len(screener._limiter.waits) == len(params) + 1
    assert len(screener._limiter.observed) == len(params) + 1

    stored = xss_framework.StoredTester(session)
    stored._limiter = _RecordingLimiter()
    render_urls = ["https://target.invalid/feed", "https://target.invalid/wall"]
    stored._find_render(render_urls, "TOKEN")
    assert len(stored._limiter.waits) == len(render_urls)
    assert len(stored._limiter.observed) == len(render_urls)


def test_adaptive_bypass_paces_and_observes_every_probe(monkeypatch) -> None:
    """This loop runs only once a WAF has already blocked something."""
    framework = xss_framework.XSSFramework(
        "https://target.invalid/app", program="adhoc", skip_scope=True
    )
    limiter = _RecordingLimiter()
    framework._limiter = limiter

    blocked = _Response("<html>Access Denied: request blocked</html>")
    blocked.status_code = 403

    class _BlockingSession:
        def get(self, url: str, **kwargs):
            return blocked

    framework.session = _BlockingSession()
    monkeypatch.setattr(framework, "_record_bypass_probe", lambda *a, **k: None)
    candidate = xss_framework.ScreenResult(
        param="q", url="https://target.invalid/app?q=1", reflected=True,
        context="html_body", location="", near_sink=True, priority="HIGH",
    )
    framework._adaptive_bypass(candidate)
    baselines = len(xss_framework.REFLECTED_PAYLOADS["standard"])
    assert len(limiter.waits) >= baselines, "every baseline probe must pace"
    assert len(limiter.observed) == len(limiter.waits), "a block must reach the backoff"


def test_brave_transport_error_keeps_its_pages_and_records_the_gap(monkeypatch) -> None:
    """A reset on page 1 used to discard page 0 and scrape with no record."""
    full_page = [f"https://target.invalid/{index}" for index in range(google_dorker.BRAVE_PAGE_SIZE)]
    session = _BraveSession([(200, full_page)], raise_on_offset=1)
    dorker = _dorker_with_brave(monkeypatch, session)
    results = dorker._search_google("site:target.invalid")
    assert len(results) == google_dorker.BRAVE_PAGE_SIZE, "collected pages must survive"
    assert session.scraped == []
    assert dorker.provider_errors, "a transport failure must be recorded"
    assert dorker.provider_errors[0]["partial"] is True
    assert str(dorker.provider_errors[0]["status"]).startswith("error:")


def test_subdomain_js_sweep_reads_every_file_and_observes_throttling(tmp_path, monkeypatch) -> None:
    """The JS list is the discovery surface: read all of it, but back off."""
    from agents import subdomain_agent as sa

    program = "pacetest"
    js_dir = tmp_path / program / "ghost" / "recon"
    js_dir.mkdir(parents=True)
    urls = [f"https://a{index}.target.invalid/app.js" for index in range(25)]
    (js_dir / "js_files.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
    monkeypatch.setattr(sa, "RECON_BASE", tmp_path)
    # is_safe_url resolves each host; the point here is coverage and pace, and
    # a resolver call per fake host makes the case slow rather than stricter.
    monkeypatch.setattr(sa, "is_safe_url", lambda url: True)

    agent = sa.SubdomainCollector.__new__(sa.SubdomainCollector)
    agent.target = "target.invalid"
    agent.program = program
    agent.verbose = False
    agent.log = lambda *a, **k: None
    agent.is_in_scope = lambda url: True
    agent.target_limiter = _RecordingLimiter()

    fetched: list[str] = []

    class _Session:
        def get(self, url: str, **kwargs):
            fetched.append(url)
            return _Response("x = 'https://found.target.invalid/'")

    agent.session = _Session()
    subs = agent.from_js_files()

    assert len(fetched) == len(urls), "every collected JS file must be read"
    assert "found.target.invalid" in subs
    assert len(agent.target_limiter.waits) == len(urls)
    assert len(agent.target_limiter.observed) == len(urls), "a 429 must reach the backoff"
