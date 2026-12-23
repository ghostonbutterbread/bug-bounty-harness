"""Offline signal tests: reflected text is not proof of execution."""

import json

import httpx
import pytest

from agents.context_detector import ContextType
from agents.xss_hunter import XSSHunter


def test_escaped_html_payload_is_not_executable_candidate() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = "<img src=x onerror=alert(1)>"
    baseline = httpx.Response(200, text="<p>baseline</p>", request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text="<p>&lt;img src=x onerror=alert(1)&gt;</p>", request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.reflected
        assert result.context == ContextType.HTML_BODY
        assert not result.likely_executable
        assert not hunter._is_finding(result)
    finally:
        hunter.close()


def test_absent_payload_cannot_be_executable_candidate() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = "<img src=x onerror=alert(1)>"
    baseline = httpx.Response(200, text="<p>baseline</p>", request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text="<p>nothing</p>", request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert not result.reflected
        assert not result.likely_executable
    finally:
        hunter.close()


def test_escaped_tag_in_attribute_is_not_executable_candidate() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = "<img src=x onerror=alert(1)>"
    baseline = httpx.Response(200, text="<input value='baseline'>", request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text="<input value='&lt;img src=x onerror=alert(1)&gt;'>", request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.HTML_ATTRIBUTE
        assert not result.likely_executable
    finally:
        hunter.close()


def test_raw_tag_inside_html_comment_is_not_a_finding() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = "<img src=x onerror=alert(1)>"
    baseline = httpx.Response(200, text="<!-- baseline -->", request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f"<!-- {payload} -->", request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.HTML_COMMENT
        assert result.reflected
        assert not result.likely_executable
        assert not hunter._is_finding(result)
    finally:
        hunter.close()


def test_comment_opener_in_script_string_is_not_html_comment() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = "alert(1)"
    baseline = httpx.Response(200, text='<script>const v = "baseline";</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = "<!-- {payload} -->";</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.JS_STRING
    finally:
        hunter.close()


def test_script_tag_inside_html_comment_remains_comment() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    baseline = httpx.Response(200, text="<!-- baseline -->", request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text="<!-- <script>alert(1)</script> -->", request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", "alert(1)", baseline)
        assert result.context == ContextType.HTML_COMMENT
        assert not result.likely_executable
    finally:
        hunter.close()


def test_js_string_code_token_remains_data_not_finding() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = "alert(1)"
    baseline = httpx.Response(200, text='<script>const v = "baseline";</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = "{payload}";</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.JS_STRING
        assert result.reflected
        assert not result.likely_executable
        assert not hunter._is_finding(result)
    finally:
        hunter.close()


def test_js_string_matching_quote_breakout_remains_candidate_not_browser_proof() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = '";alert(1)//'
    baseline = httpx.Response(200, text='<script>const v = "baseline";</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = "{payload}";</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.JS_STRING
        assert result.likely_executable
        assert hunter._is_finding(result)
        assert hunter._build_finding(result).type == "reflected"
    finally:
        hunter.close()


def test_escaped_quote_in_js_string_does_not_break_out() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = '\\";alert(1)//'
    baseline = httpx.Response(200, text='<script>const v = "baseline";</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = "{payload}";</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.reflected
        assert not result.likely_executable
    finally:
        hunter.close()


def test_js_template_escaped_interpolation_remains_data() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = r'\${alert(1)}'
    baseline = httpx.Response(200, text='<script>const v = `baseline`;</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = `{payload}`;</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.JS_TEMPLATE
        assert not result.likely_executable
    finally:
        hunter.close()


def test_js_template_interpolation_is_distinct_candidate() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = '${alert(1)}'
    baseline = httpx.Response(200, text='<script>const v = `baseline`;</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = `{payload}`;</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.JS_TEMPLATE
        assert result.likely_executable
        assert hunter._is_finding(result)
    finally:
        hunter.close()


def test_line_comment_quote_does_not_hide_template_candidate() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = '${alert(1)}'
    baseline = httpx.Response(200, text="<script>// '\nconst v = `baseline`;</script>", request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f"<script>// '\nconst v = `{payload}`;</script>", request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.JS_TEMPLATE
        assert result.likely_executable
        assert hunter._is_finding(result)
    finally:
        hunter.close()

def test_line_comment_quote_keeps_ordinary_string_interpolation_inert() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = '${alert(1)}'
    baseline = httpx.Response(200, text="<script>// '\nconst v = \"baseline\";</script>", request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f"<script>// '\nconst v = \"{payload}\";</script>", request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.JS_STRING
        assert not result.likely_executable
    finally:
        hunter.close()

def test_template_syntax_inside_ordinary_js_string_remains_data() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = '${alert(1)}'
    baseline = httpx.Response(200, text='<script>const v = "baseline";</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = "{payload}";</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.context == ContextType.JS_STRING
        assert not result.likely_executable
    finally:
        hunter.close()


def test_script_tag_breakout_is_separate_candidate() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = '</ScRiPt><svg onload=alert(1)>'
    baseline = httpx.Response(200, text='<script>const v = "baseline";</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = "{payload}";</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.reflected
        assert result.likely_executable
        assert hunter._is_finding(result)
    finally:
        hunter.close()


def test_other_quote_inside_js_string_does_not_break_out() -> None:
    hunter = XSSHunter("https://example.test/search?q=baseline")
    payload = "';alert(1)//"
    baseline = httpx.Response(200, text='<script>const v = "baseline";</script>', request=httpx.Request("GET", hunter.target_url))
    response = httpx.Response(200, text=f'<script>const v = "{payload}";</script>', request=httpx.Request("GET", hunter.target_url))
    hunter._make_request = lambda params: response
    try:
        result = hunter._submit_payload_for_param("q", payload, baseline)
        assert result.reflected
        assert not result.likely_executable
    finally:
        hunter.close()


def _scan(tmp_path, monkeypatch, handler):
    """Run the CLI against an in-memory server; returns (exit code, saved report)."""
    import agents.xss_hunter as module

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(module, "RateLimiter", None)
    monkeypatch.setattr(module, "SubagentLogger", None)
    monkeypatch.setattr(module.time, "sleep", lambda _: None)
    real = httpx.Client
    monkeypatch.setattr(module.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setattr("sys.argv", ["xss_hunter.py", "--target", "https://example.test/search?q=hello",
                                     "--output", str(tmp_path / "out.json")])
    rc = module.main()
    reports = list((tmp_path / "Shared").rglob("xss_scan_*.json"))
    return rc, json.loads(reports[0].read_text()) if reports else None


def test_one_refused_payload_does_not_end_the_scan(tmp_path, monkeypatch) -> None:
    def handler(request):
        value = request.url.params.get("q", "")
        if "<script" in value:
            return httpx.Response(403, text="denied")
        if "<svg" in value:
            raise httpx.ReadTimeout("slow", request=request)
        return httpx.Response(200, text=f"<html><body><p>{value}</p></body></html>")

    rc, report = _scan(tmp_path, monkeypatch, handler)
    assert rc == 0 and report["findings"]
    assert report["status"].startswith("incomplete") and report["refused_by_status"]["403"] >= 1
    assert any(e["stage"] == "payload" and "<svg" in e["payload"] for e in report["errors"])
    assert json.loads((tmp_path / "out.json").read_text())


def test_payload_echoed_by_an_error_page_is_still_a_candidate(tmp_path, monkeypatch) -> None:
    def handler(request):
        value = request.url.params.get("q", "")
        return httpx.Response(200 if value == "hello" else 400, text=f"<html><body><p>{value}</p></body></html>")

    rc, report = _scan(tmp_path, monkeypatch, handler)
    assert rc == 0 and report["findings"] and report["status"] == "complete"


def test_scan_where_every_payload_is_refused_is_not_measured(tmp_path, monkeypatch, capsys) -> None:
    def handler(request):
        plain = request.url.params.get("q", "") == "hello"
        return httpx.Response(200 if plain else 403, text="hello" if plain else "denied")

    rc, report = _scan(tmp_path, monkeypatch, handler)
    assert rc == 2 and report["status"] == "not measured"
    assert "not measured" in capsys.readouterr().out


def test_findings_so_far_are_saved_when_the_scan_breaks(tmp_path, monkeypatch) -> None:
    from agents import xss_hunter as module

    monkeypatch.setenv("HOME", str(tmp_path))
    hunter = XSSHunter("https://example.test/search?q=hello")
    ok = httpx.Response(200, text="<p>x</p>", request=httpx.Request("GET", hunter.target_url))
    monkeypatch.setattr(hunter, "_make_request", lambda params: ok)

    def broken_scan():
        hunter.findings.append(module.XSSFinding("reflected", "u", "q", "p", "html_body", "s", "poc", "P2", "e"))
        raise RuntimeError("boom")
    monkeypatch.setattr(hunter, "_standard_scan", broken_scan)
    with pytest.raises(RuntimeError):
        hunter.scan()
    (report,) = (tmp_path / "Shared").rglob("xss_scan_*.json")
    assert len(json.loads(report.read_text())["findings"]) == 1
