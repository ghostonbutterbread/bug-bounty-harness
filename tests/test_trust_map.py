"""trust_map.py: parsers, HAR analysis, and a guarded live run against a local server only."""
from __future__ import annotations

import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from agents import gadget_chain

SCRIPT = Path(__file__).resolve().parents[1] / "skills" / "trust-map" / "scripts" / "trust_map.py"
spec = importlib.util.spec_from_file_location("trust_map", SCRIPT)
tm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tm)


@pytest.fixture
def scope_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(tm.ScopeValidator, "SCOPES_BASE", tmp_path / "scopes")
    monkeypatch.setattr(tm.ScopeValidator, "LEGACY_RECON_BASE", tmp_path / "legacy")
    d = tmp_path / "scopes" / "synthetic"
    d.mkdir(parents=True)
    return d


# ── parsers ──────────────────────────────────────────────────────────────────

def test_selftest_passes(capsys):
    assert tm.selftest() == 0


def test_strict_policy_and_script_src_attr():
    csp = tm.analyze_csp(["default-src 'self'; script-src 'nonce-r4nd' 'strict-dynamic'; script-src-attr 'none'"], [], [])
    pol = csp["enforced"][0]
    assert csp["verdict"] == "strict"
    assert pol["script_directive"] == "script-src" and pol["script_src_attr"] == ["'none'"]
    assert pol["flags"]["missing_base_uri"] and not pol["flags"]["missing_object_src"]


def test_script_src_elem_takes_precedence_and_default_src_fallback():
    d = tm.parse_csp("default-src https:; script-src-elem 'self' cdn.jsdelivr.net")
    assert tm.effective_script_sources(d) == ("script-src-elem", ["'self'", "cdn.jsdelivr.net"])
    assert tm.effective_script_sources(tm.parse_csp("default-src 'self'"))[0] == "default-src"
    assert tm.effective_script_sources(tm.parse_csp("frame-ancestors 'none'")) == (None, None)


def test_repeated_directive_is_ignored():
    assert tm.parse_csp("script-src 'self'; script-src *")["script-src"] == ["'self'"]


def test_host_classes_and_paths():
    csp = tm.analyze_csp(["script-src 'self' https://bucket.s3.amazonaws.com/js/ ajax.googleapis.com *.app.example.net"], [], [])
    hosts = {h["host"]: h for h in csp["script_hosts"]}
    assert hosts["bucket.s3.amazonaws.com"]["classes"] == ["attacker_hostable"]
    assert hosts["bucket.s3.amazonaws.com"]["paths"] == ["/js/"]
    assert "gadget_library_cdn" in hosts["ajax.googleapis.com"]["classes"]
    assert "jsonp_candidate" in hosts["ajax.googleapis.com"]["classes"]
    assert hosts["*.app.example.net"]["classes"] == ["other"]


def test_wildcard_source_covering_a_hostable_suffix():
    assert tm.classify_host("*.amazonaws.com") == ["attacker_hostable"]
    assert tm.patterns_intersect("*.example.com", "a.example.com")
    assert not tm.patterns_intersect("*.example.com", "example.com")


def test_wildcard_and_unclassified_hosts_are_surfaced_for_review():
    csp = tm.analyze_csp(["script-src 'self' *.vendor.example https://plain.other.example"], [], [])
    hosts = {h["host"]: h for h in csp["script_hosts"]}
    assert hosts["*.vendor.example"]["wildcard"] is True
    assert hosts["*.vendor.example"]["needs_review"] is True
    assert "wildcard" in " ".join(hosts["*.vendor.example"]["review_reasons"]).lower()
    assert hosts["plain.other.example"]["wildcard"] is False
    assert hosts["plain.other.example"]["needs_review"] is True
    assert "unclassified" in " ".join(hosts["plain.other.example"]["review_reasons"]).lower()


def test_trust_map_md_surfaces_wildcard_and_unclassified_hosts_for_review():
    page = tm.page_record(
        "https://www.example.com/", "https://www.example.com/", 200, [],
        tm._header_dict([("Content-Security-Policy",
                          "script-src 'self' *.vendor.example https://plain.other.example")]),
        [], b"", "live")
    origins = [tm.summarize("https://www.example.com", [page], True)]
    assert origins[0]["summary"]["script_hosts_needing_review"] == [
        "*.vendor.example", "plain.other.example"]
    doc, _ = tm.build_doc("synthetic", origins, [], [])
    md = tm.render_md(doc)
    assert "*.vendor.example" in md and "plain.other.example" in md
    assert "Script hosts needing review" in md
    assert "wildcard host-source" in md and "unclassified host" in md
    persisted = json.loads(json.dumps(doc))
    host = next(h for h in persisted["origins"][0]["summary"]["script_hosts"]
                if h["host"] == "*.vendor.example")
    assert host["wildcard"] is True and host["needs_review"] is True


def test_multipage_summary_review_host_is_order_independent():
    def page(url, allowed):
        headers = [("Content-Security-Policy", "script-src *.vendor.example")]
        if not allowed:
            headers.append(("Content-Security-Policy", "script-src 'self'"))
        return tm.page_record(url, url, 200, [], tm._header_dict(headers), [], b"", "live")

    disallowed = page("https://www.example.com/a", False)
    allowed = page("https://www.example.com/b", True)
    for pages in ([disallowed, allowed], [allowed, disallowed]):
        origin = tm.summarize("https://www.example.com", pages, True)
        assert origin["summary"]["script_hosts_needing_review"] == ["*.vendor.example"]
        doc, _ = tm.build_doc("synthetic", [origin], [], [])
        assert "*.vendor.example" in tm.render_md(doc)


def test_scoped_unclassified_host_needs_review(scope_dir):
    (scope_dir / "in-scope.txt").write_text("*.example.com\n")
    validator = tm.ScopeValidator("synthetic", strict=False)
    csp = tm.analyze_csp(["script-src static.example.com"], [], [], validator=validator)
    host = csp["script_hosts"][0]
    assert "program_scope" in host["classes"]
    assert host["needs_review"] is True


def test_strict_dynamic_ignores_host_allowlist():
    csp = tm.analyze_csp(["script-src 'nonce-a' 'strict-dynamic' cdn.jsdelivr.net"], [], [])
    assert csp["verdict"] == "strict"
    assert not csp["script_hosts"][0]["allowed_by_all_enforced"]


def test_scheme_source_is_weak():
    assert tm.analyze_csp(["script-src 'self' https:"], [], [])["verdict"] == "weak: scheme or wildcard allowed"


def test_header_with_two_policies_is_cumulative():
    csp = tm.analyze_csp(["script-src 'unsafe-inline' www.googletagmanager.com, script-src 'self'"], [], [])
    assert len(csp["enforced"]) == 2
    assert not csp["inline_allowed"]
    gtm = csp["script_hosts"][0]
    assert gtm["classes"] == ["gtm"] and not gtm["allowed_by_all_enforced"]


def test_no_policy_and_report_only():
    assert tm.analyze_csp([], [], [])["verdict"] == "none"
    ro = tm.analyze_csp([], ["script-src 'self'"], [])
    assert ro["verdict"] == "report-only" and ro["report_only_only"] and not ro["enforced"]


def test_meta_csp_is_enforced_but_not_for_framing():
    html = b"<html><head><meta http-equiv='Content-Security-Policy' content=\"script-src 'self'; frame-ancestors 'none'\"></head>"
    meta = tm.meta_csp_from_html(html)
    assert meta == ["script-src 'self'; frame-ancestors 'none'"]
    csp = tm.analyze_csp([], [], meta)
    assert csp["verdict"] == "host-allowlist"
    assert tm.framing({}, csp) == {"x_frame_options": None, "frame_ancestors": None}


def test_program_scope_label(scope_dir):
    (scope_dir / "in-scope.txt").write_text("*.example.com\n")
    v = tm.ScopeValidator("synthetic", strict=False)
    assert "program_scope" in tm.classify_host("static.example.com", v)
    assert "program_scope" in tm.classify_host("*.example.com", v)
    assert tm.classify_host("cdn.other.net", v) == ["other"]


def test_cookie_parse_keeps_no_value():
    c = tm.parse_set_cookie("sess=TOPSECRET; Domain=.Example.com; Path=/; Secure; HttpOnly; SameSite=None")
    assert c == {"name": "sess", "domain": "example.com", "path": "/", "secure": True, "httponly": True,
                 "samesite": "None", "script_readable": False, "shared_with": "example.com and all subdomains"}


def test_registrable_heuristic():
    assert tm.registrable("a.b.example.com") == "example.com"
    assert tm.registrable("shop.example.co.uk") == "example.co.uk"
    assert tm.registrable("127.0.0.1") is None and tm.registrable("localhost") is None


@pytest.mark.parametrize("rows,expected", [
    ({"null": {"origin_sent": "null", "acao": "null"}}, ["allows_null"]),
    ({"unrelated": {"origin_sent": "https://x.invalid", "acao": "*"}}, ["wildcard"]),
    ({"sibling": {"origin_sent": "https://p.example.com", "acao": "https://p.example.com"},
      "unrelated": {"origin_sent": "https://x.invalid", "acao": None}}, ["allows_sibling"]),
    ({"unrelated": {"origin_sent": "https://x.invalid", "acao": "https://x.invalid"}}, ["reflects_any"]),
    ({"unrelated": {"origin_sent": "https://x.invalid"}}, ["none"]),
    ({"unrelated": {"origin_sent": "https://x.invalid", "error": "ConnectionError"},
      "null": {"origin_sent": "null", "error": "ConnectionError"}}, ["not measured"]),
    ({"unrelated": {"origin_sent": "https://x.invalid", "acao": None},
      "sibling": {"origin_sent": "https://p.example.com", "error": "ReadTimeout"}}, ["none", "sibling not measured"]),
])
def test_cors_classes(rows, expected):
    assert tm.classify_cors(rows) == expected


def test_gadget_candidates_use_valid_vocabulary():
    page = tm.page_record("https://www.example.com/", "https://www.example.com/", 200, [],
                          tm._header_dict([("Content-Security-Policy", "script-src 'self' www.googletagmanager.com")]),
                          [], b"", "live")
    origins = [tm.summarize("https://www.example.com", [page], True)]
    cors = [{"target": "https://api.example.com/v1/me", "classes": ["allows_sibling_with_credentials"],
             "sibling_registrable": "example.com",
             "variants": {"sibling": {"origin_sent": "https://trustmap-probe.example.com"}}}]
    notes = []
    gadgets = tm.gadget_candidates("synthetic", origins, cors, notes)
    assert not notes
    assert [(g["needs"], g["gives"]) for g in gadgets] == [
        ("html-injection@www.example.com", "xss@www.example.com"),
        ("xss@*.example.com", "cross-account-read@api.example.com")]
    for g in gadgets:
        gadget_chain.parse_needs(g["needs"]) and gadget_chain.parse_gives(g["gives"])
        assert g["command"].startswith("bbh agents/map_store.py write --program synthetic --surface xss")


# ── from-har ─────────────────────────────────────────────────────────────────

def _har(entries):
    return {"log": {"version": "1.2", "entries": entries}}


def test_from_har(tmp_path, scope_dir):
    (scope_dir / "in-scope.txt").write_text("*.example.com\n")
    har = tmp_path / "cap.har"
    har.write_text(json.dumps(_har([
        {"startedDateTime": "2026-12-10T10:00:00Z", "_resourceType": "document",
         "request": {"url": "https://app.example.com/", "headers": []},
         "response": {"status": 200, "headers": [
             {"name": "Content-Security-Policy", "value": "script-src 'self' cdn.jsdelivr.net; object-src 'none'"},
             {"name": "Set-Cookie", "value": "sid=HARSESSIONVALUE; Domain=.example.com; HttpOnly"},
             {"name": "Set-Cookie", "value": "ui=HARPREF; Path=/"},
             {"name": "X-Frame-Options", "value": "DENY"}],
             "content": {"mimeType": "text/html", "text": "<html></html>"}}},
        {"startedDateTime": "2026-12-10T10:00:01Z", "_resourceType": "xhr",
         "request": {"url": "https://api.example.com/v1/me", "headers": [{"name": "Origin", "value": "https://app.example.com"}]},
         "response": {"status": 200, "headers": [
             {"name": "Access-Control-Allow-Origin", "value": "https://app.example.com"},
             {"name": "Access-Control-Allow-Credentials", "value": "true"}],
             "content": {"mimeType": "application/json"}}},
        {"startedDateTime": "2026-12-10T10:00:02Z", "_resourceType": "document",
         "request": {"url": "https://elsewhere.test/", "headers": []},
         "response": {"status": 200, "headers": [], "content": {"mimeType": "text/html"}}},
    ])))
    out = tmp_path / "out"
    assert tm.main(["from-har", "--program", "synthetic", "--har", str(har), "--out", str(out)]) == 0
    doc = json.loads((out / "trust_map.json").read_text())
    by_origin = {o["origin"]: o for o in doc["origins"]}
    app = by_origin["https://app.example.com"]
    assert app["in_scope"] is True and by_origin["https://elsewhere.test"]["in_scope"] == "out of scope"
    assert app["summary"]["weakest_csp_verdict"] == "weak: attacker-hostable host allowed"
    assert app["pages"][0]["source"] == "har:cap.har"
    assert {c["name"] for c in app["summary"]["cookies"]} == {"sid", "ui"}
    assert doc["cors"][0]["classes"] == ["allows_sibling_with_credentials"]
    assert doc["coverage"]["exhaustive"] is False
    gadgets = [json.loads(l) for l in (out / "gadget_candidates.jsonl").read_text().splitlines()]
    assert {g["gives"] for g in gadgets} == {"xss@app.example.com", "cross-account-read@api.example.com"}
    blob = "".join(p.read_text() for p in out.iterdir())
    assert "HARSESSIONVALUE" not in blob and "HARPREF" not in blob
    assert "Not measured by this script" in (out / "trust_map.md").read_text()


def test_a_recording_without_the_page_is_not_measured(tmp_path, scope_dir, capsys):
    har = tmp_path / "s.har"
    har.write_text(json.dumps(_har([_doc_entry("https://app.example.com/settings", "", status=302),
                                    _doc_entry("https://app.example.com/login?next=x", "script-src 'none'")])))
    ask = ["from-har", "--program", "synthetic", "--har", str(har), "--page"]
    assert tm.main([*ask, "https://app.example.com/settings", "--out", str(tmp_path / "none")]) == 1
    said = capsys.readouterr().err
    assert "NOT MEASURED" in said and "/settings (a redirect)" in said and "/login" in said and "next=x" not in said
    assert tm.main([*ask, "https://app.example.com/login", "--out", str(tmp_path / "one")]) == 0
    doc = json.loads((tmp_path / "one" / "trust_map.json").read_text())
    assert [p["url"] for o in doc["origins"] for p in o["pages"]] == ["https://app.example.com/login?next=x"]


def test_out_dir_must_be_empty(tmp_path, scope_dir):
    har = tmp_path / "cap.har"
    har.write_text(json.dumps(_har([])))
    out = tmp_path / "out"
    out.mkdir()
    (out / "old.txt").write_text("x")
    with pytest.raises(SystemExit):
        tm.main(["from-har", "--program", "synthetic", "--har", str(har), "--out", str(out)])
    assert tm.main(["from-har", "--program", "synthetic", "--har", str(har), "--out", str(out), "--force"]) == 1
    doc = json.loads((out / "trust_map.json").read_text())
    assert doc["status"].startswith("NOT MEASURED")  # an empty capture is not a clean map


def _doc_entry(url, csp, status=200):
    headers = [{"name": "Content-Security-Policy", "value": csp}] if csp else []
    return {"startedDateTime": "2026-12-10T10:00:00Z", "_resourceType": "document",
            "request": {"url": url, "headers": []},
            "response": {"status": status, "headers": headers, "content": {"mimeType": "text/html"}}}


def test_har_pages_are_not_capped_unless_asked(tmp_path, scope_dir):
    entries = [_doc_entry(f"https://app.example.com/p{i}", "script-src 'self'") for i in range(14)]
    entries.append(_doc_entry("https://app.example.com/legacy", "script-src 'unsafe-inline'"))
    har = tmp_path / "cap.har"
    har.write_text(json.dumps(_har(entries)))
    base = ["from-har", "--program", "synthetic", "--har", str(har), "--out"]
    assert tm.main([*base, str(tmp_path / "all")]) == 0
    doc = json.loads((tmp_path / "all/trust_map.json").read_text())
    assert len(doc["origins"][0]["pages"]) == 15 and not doc["skipped"]
    assert doc["origins"][0]["summary"]["weakest_csp_verdict"] == "weak: inline allowed"
    assert tm.main([*base, str(tmp_path / "cut"), "--max-pages-per-origin", "10"]) == 3
    doc = json.loads((tmp_path / "cut/trust_map.json").read_text())
    assert len(doc["skipped"]) == 5 and doc["skipped"][-1]["url"].endswith("/legacy")
    assert doc["status"].startswith("INCOMPLETE")


def test_error_page_does_not_set_the_weakest_policy(tmp_path, scope_dir):
    har = tmp_path / "cap.har"
    har.write_text(json.dumps(_har([
        _doc_entry("https://app.example.com/", "script-src 'self'"),
        _doc_entry("https://app.example.com/gone", "", status=404)])))
    out = tmp_path / "out"
    assert tm.main(["from-har", "--program", "synthetic", "--har", str(har), "--out", str(out)]) == 0
    summary = json.loads((out / "trust_map.json").read_text())["origins"][0]["summary"]
    assert summary["weakest_csp_verdict"] == "host-allowlist"
    assert summary["csp_verdict_on_error_pages"]["https://app.example.com/gone"].startswith("HTTP 404")
    assert "https://app.example.com/gone: HTTP 404" in (out / "trust_map.md").read_text()


# ── measure against a local server ───────────────────────────────────────────

class _Handler(BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        _Handler.seen.append((self.path, self.headers.get("Cookie"), self.headers.get("Origin")))
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/home")
            self.end_headers()
            return
        if self.path == "/home":
            body = b"<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"object-src 'none'\"></head></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")
            self.send_header("Content-Security-Policy-Report-Only", "script-src 'none'")
            self.send_header("Set-Cookie", "sid=SERVERSESSIONVALUE; Path=/; HttpOnly")
            self.send_header("Set-Cookie", "pref=SERVERPREFVALUE; SameSite=None; Secure")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/api":
            origin = self.headers.get("Origin") or ""
            self.send_response(200)
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        if self.path == "/away":
            self.send_response(302)
            self.send_header("Location", "https://outside.invalid/")
            self.end_headers()
            return
        self.send_response(404)
        self.end_headers()


@pytest.fixture
def server():
    _Handler.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_measure_local(tmp_path, scope_dir, server, monkeypatch):
    (scope_dir / "in-scope.txt").write_text("127.0.0.1\n")
    import requests
    requested = []
    real_get = requests.Session.get
    def spy(self, url, *a, **kw):
        requested.append(url)
        return real_get(self, url, *a, **kw)
    monkeypatch.setattr(requests.Session, "get", spy)
    cookie = tmp_path / "cookie.txt"
    cookie.write_text("owned=COOKIEFILESECRET\n")
    out = tmp_path / "out"
    rc = tm.main(["measure", "--program", "synthetic", "--origin", server + "/", "--origin", "https://evil.example/",
                  "--origin", server + "/away", "--max-pages-per-origin", "2",
                  "--cors-target", server + "/api", "--sibling-origin", "https://probe.example.test",
                  "--cookie-file", str(cookie), "--cookie-scope", "127.0.0.1", "--out", str(out)])
    assert rc == 0
    assert not any("evil.example" in u or "outside.invalid" in u for u in requested)
    doc = json.loads((out / "trust_map.json").read_text())
    skipped = {s["url"] for s in doc["skipped"]}
    assert {"https://evil.example/", "https://outside.invalid/"} <= skipped
    origin = doc["origins"][0]
    home = origin["pages"][0]
    assert [r["status"] for r in home["redirects"]] == [302] and home["final_url"].endswith("/home")
    assert home["csp"]["verdict"] == "weak: inline allowed"
    assert len(home["csp"]["enforced"]) == 2 and len(home["csp"]["report_only"]) == 1  # header + meta
    assert {c["name"]: c["httponly"] for c in home["cookies"]} == {"sid": True, "pref": False}
    assert "**Redirected.**" in (out / "trust_map.md").read_text() and f"- {server}/ sent us to {server}/home" in (out / "trust_map.md").read_text()
    assert origin["pages"][1]["error"] == "redirect leaves scope"
    cors = doc["cors"][0]
    assert set(cors["classes"]) == {"reflects_any_with_credentials", "allows_sibling_with_credentials", "allows_null"}
    gadgets = [json.loads(l) for l in (out / "gadget_candidates.jsonl").read_text().splitlines()]
    assert {(g["needs"], g["gives"]) for g in gadgets} == {
        ("html-injection@127.0.0.1", "xss@127.0.0.1"),
        ("xss@*.example.test", "cross-account-read@127.0.0.1"),
        ("one-click", "cross-account-read@127.0.0.1")}
    assert all(c == "owned=COOKIEFILESECRET" for _, c, _ in _Handler.seen)
    blob = "".join(p.read_text() for p in out.iterdir())
    for secret in ("COOKIEFILESECRET", "SERVERSESSIONVALUE", "SERVERPREFVALUE"):
        assert secret not in blob


def test_measure_says_when_nothing_or_only_part_was_measured(tmp_path, scope_dir, server, capsys):
    (scope_dir / "in-scope.txt").write_text("127.0.0.1\n")
    closed = "http://127.0.0.1:9/api"
    assert tm.main(["measure", "--program", "synthetic", "--origin", closed, "--cors-target", closed,
                    "--out", str(tmp_path / "none")]) == 1
    assert "status: NOT MEASURED" in capsys.readouterr().out
    doc = json.loads((tmp_path / "none/trust_map.json").read_text())
    assert doc["cors"][0]["classes"] == ["not measured"]
    assert tm.main(["measure", "--program", "synthetic", "--origin", server + "/home", "--origin", server + "/404",
                    "--out", str(tmp_path / "part")]) == 3
    assert "1 of 2 page(s) answered 2xx" in capsys.readouterr().out
    pages = json.loads((tmp_path / "part/trust_map.json").read_text())["origins"][0]["pages"]
    assert len(pages) == 2  # both given URLs were requested


def test_measure_refuses_without_scope(tmp_path, scope_dir, capsys):
    rc = tm.main(["measure", "--program", "synthetic", "--origin", "http://127.0.0.1:9/", "--out", str(tmp_path / "o")])
    assert rc == 2 and "pullscope" in capsys.readouterr().err


@pytest.mark.parametrize("extra", [[], ["--cors-self"]])
def test_a_run_that_only_refused_hosts_measured_nothing(tmp_path, scope_dir, capsys, extra):
    (scope_dir / "in-scope.txt").write_text("*.example.com\n")
    rc = tm.main(["measure", "--program", "synthetic", "--origin", "http://127.0.0.1:9/", *extra,
                  "--out", str(tmp_path / "o")])
    assert rc == 1
    doc = json.loads((tmp_path / "o/trust_map.json").read_text())
    assert doc["status"].startswith("NOT MEASURED") and "out of scope" in doc["skipped"][0]["reason"]


def test_cookie_file_needs_scope(tmp_path, scope_dir, capsys):
    (scope_dir / "in-scope.txt").write_text("127.0.0.1\n")
    cookie = tmp_path / "c.txt"
    cookie.write_text("a=b")
    rc = tm.main(["measure", "--program", "synthetic", "--origin", "http://127.0.0.1:9/",
                  "--cookie-file", str(cookie), "--out", str(tmp_path / "o")])
    assert rc == 2 and "--cookie-scope" in capsys.readouterr().err
