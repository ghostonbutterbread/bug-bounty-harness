"""domtaint: the selftest covers location and iframe flows, and a run that traced nothing says so."""
from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "skills" / "xss" / "scripts" / "domtaint.py"


@pytest.fixture(scope="module", autouse=True)
def chromium():
    sync_api = pytest.importorskip("playwright.sync_api")
    try:
        with sync_api.sync_playwright() as p:
            p.chromium.launch(headless=True, args=["--no-sandbox"]).close()
    except Exception as exc:
        pytest.skip(f"chromium unavailable: {exc}")


def _run(*args, **env):
    return subprocess.run([sys.executable, "-P", str(SCRIPT), *args], capture_output=True, text=True, timeout=180,
                          env={**os.environ, **env})


def test_selftest_requires_location_and_iframe_flows():
    result = _run("selftest")
    assert result.returncode == 0, result.stderr
    for case in ("location.href", "location.assign", "location.replace", "location.assign(javascript:)",
                 "location.replace(#fragment)", "same-origin iframe innerHTML",
                 "decoy: constant navigation", "decoy: history.replaceState", "decoy: constant fragment"):
        assert f"OK  {case}: " in result.stderr


def test_scan_reports_a_hit_on_a_page_that_navigates_away(tmp_path):
    page = tmp_path / "redirect.html"
    page.write_text("<script>var n = new URLSearchParams(location.search).get('next');"
                    "if (n) location.href = 'gone.html?u=' + n</script>")
    (tmp_path / "gone.html").write_text("<p>gone</p>")
    out = tmp_path / "out.json"
    result = _run("scan", "--url", page.as_uri(), "--wait", "0.5", "--out", str(out))
    assert json.loads(out.read_text())["by_sink"] == {"location navigation": 1}, result.stderr


def test_scan_that_traced_nothing_is_not_a_clean_zero(tmp_path):
    out = tmp_path / "out.json"
    result = _run("scan", "--url", "http://127.0.0.1:9/", "--wait", "0", "--out", str(out))
    assert result.returncode == 1
    assert "NOT MEASURED - no page was traced" in result.stderr
    assert json.loads(out.read_text())["status"].startswith("NOT MEASURED")


@pytest.fixture
def site(tmp_path):
    """A local server that Chromium reaches as any *.localhost name; the saved scope holds only app.localhost."""
    scope = tmp_path / "shared/scopes/acme"
    scope.mkdir(parents=True)
    (scope / "in-scope.txt").write_text("app.localhost\n")
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            host = self.headers["Host"].split(":")[0]
            if host.endswith(".localhost"):  # other programs on this machine may poke at a new port
                seen.append(host + self.path.split("?")[0])
            self.send_response(302 if self.path.startswith("/leave") else 200)
            if self.path.startswith("/leave"):
                self.send_header("Location", f"http://away.localhost:{self.server.server_port}/")
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<p id=a></p><script>a.innerHTML = location.hash</script>")

        def log_message(self, *_args): ...
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


    def scan(*args):
        seen.clear()
        out = tmp_path / "out.json"
        result = _run("scan", *(arg.format(port=server.server_port) for arg in args), "--wait", "0.3",
                      "--out", str(out), HARNESS_SHARED_BASE=str(tmp_path / "shared"))
        return result, seen, json.loads(out.read_text()) if out.exists() else None
    yield scan
    server.shutdown()


APP, OTHER = "http://app.localhost:{port}/", "http://other.localhost:{port}/"


def test_a_url_that_is_not_on_this_machine_needs_a_program_with_a_saved_scope(site):
    result, seen, report = site("--url", APP)
    assert (result.returncode, seen, report) == (2, [], None) and "give --program" in result.stderr
    result, seen, report = site("--program", "unknown", "--url", APP)
    assert (result.returncode, seen, report) == (2, [], None) and "no saved scope" in result.stderr


def test_urls_outside_the_saved_scope_are_counted_and_never_opened(site):
    result, seen, report = site("--program", "acme", "--url", APP, "--url", OTHER)
    assert result.returncode == 0 and set(seen) - {"app.localhost/favicon.ico"} == {"app.localhost/"}
    assert report["status"] == "complete; 1 URLs out of scope, not opened" and len(report["out_of_scope"]) == 1
    result, seen, _report = site("--program", "acme", "--url", OTHER)
    assert result.returncode == 1 and seen == [] and "NOT MEASURED" in result.stderr


def test_a_page_that_leaves_the_scope_is_not_traced(site):
    result, _seen, report = site("--program", "acme", "--url", APP + "leave")
    assert result.returncode == 1 and report["pages_blocked"] == 4
    assert {row["blocked"] for row in report["traced"]} == {"left-scope:away.localhost"} and not report["by_sink"]


def test_urls_left_out_by_the_limit_make_the_run_incomplete(site):
    result, _seen, report = site("--program", "acme", "--url", APP, "--url", APP + "two", "--limit", "1")
    assert result.returncode == 3 and report["status"].startswith("INCOMPLETE; --limit left out 1")


def test_every_navigation_waits_for_the_program_pace(tmp_path):
    page = tmp_path / "page.html"
    page.write_text("<p>page</p>")
    code = ("import runpy, sys; sys.argv = sys.argv[1:]; import agents.rate_limiter as limits; waits = [];\n"
            "class Limiter:\n"
            "    def wait_for_host(self, host): waits.append(host)\n"
            "    def adapt_to_response(self, resp): waits.append(resp.status_code)\n"
            "limits.create_http_limiter = lambda program: Limiter()\n"
            "try: runpy.run_path(sys.argv[0], run_name='__main__')\n"
            "finally: print(waits)")
    result = subprocess.run([sys.executable, "-c", code, str(SCRIPT), "scan", "--url", page.as_uri(), "--wait", "0"],
                            capture_output=True, text=True, timeout=180, cwd=SCRIPT.parents[3])
    assert result.stdout.strip() == str(["", 200] * 4), result.stderr
