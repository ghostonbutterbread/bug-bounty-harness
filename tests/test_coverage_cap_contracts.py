"""Discovery coverage is bounded by pace, never by an item count.

Synthetic and offline. BBH scripts may pace requests, and may accept an
explicit budget, but they must not carry a built-in cap that silently drops
in-scope work. These cases pin the shapes that regressed before: a JS list
truncated to the first N files, a scope list clipped to 20 domains, and a
budget that stopped a run without recording what was left.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import program_config
from agents import apk_analyzer, google_dorker, rate_limiter
from agents import xss_framework, xss_hunter
from agents.xss_framework import DOMTester, ParameterDiscovery
from agents.xss_hunter import XSSHunter

SCRIPT_COUNT = 40


class _Response:
    status_code = 200

    def __init__(self, text: str = "") -> None:
        self.text = text

    def raise_for_status(self) -> None:
        return None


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
    assert len(waits) == SCRIPT_COUNT, "JS parameter discovery must pace every fetch"

    waits.clear()
    dom = DOMTester(_RecordingSession(_page_with_scripts(base)), rate_limit=4.0)
    monkeypatch.setattr(dom, "_limiter", None)
    dom.analyze(f"{base}/app")
    assert len(waits) == SCRIPT_COUNT, "DOM analysis must pace every fetch"


def test_payload_phases_stay_at_the_fragile_flow_pace() -> None:
    """`bounty-tools` keeps authenticated/fragile flows at 1-3 rps.

    Reading the app runs at the host ceiling; payload-bearing phases must not
    inherit it just because the cap came off the discovery loops.
    """
    assert rate_limiter.DEFAULT_PAYLOAD_RPS == 3.0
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
    literals: dict[str, float] = {}
    for path in sorted(repo.rglob("*.py")):
        if ".venv" in path.parts or "__pycache__" in path.parts:
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            for name in ("DEFAULT_TARGET_RPS", "DEFAULT_PAYLOAD_RPS"):
                if stripped.startswith(f"{name} = "):
                    literals.setdefault(f"{path.relative_to(repo)}:{name}", float(stripped.split("=")[1]))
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
