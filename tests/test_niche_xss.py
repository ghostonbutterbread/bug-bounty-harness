"""niche_xss: it finds the known bugs, stays quiet on safe pages, leaves the target alone, and never passes off a failed run as a clean one."""
from __future__ import annotations

import asyncio
import http.server
import json
import os
import signal
import subprocess
import sys
import threading
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

import pytest

from agents.niche_xss import capture, lab, report
from agents.niche_xss.cards import CARDS
from agents.niche_xss.hunt import Hunt
from agents.niche_xss.replay import Replayer

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "xss" / "scripts" / "niche_xss.py"


@pytest.fixture(scope="module")
def chromium():
    sync_api = pytest.importorskip("playwright.sync_api")
    try:
        with sync_api.sync_playwright() as p:
            p.chromium.launch(headless=True, args=["--no-sandbox"]).close()
    except Exception as exc:
        pytest.skip(f"chromium unavailable: {exc}")


@pytest.fixture
def cli(tmp_path):
    """Run the command with its private folder and the Shared tree both inside tmp_path."""
    env = {**os.environ, "XDG_STATE_HOME": str(tmp_path / "state"), "HARNESS_SHARED_BASE": str(tmp_path / "shared")}

    def run(*args, start=False):
        argv = [sys.executable, "-P", str(SCRIPT), *map(str, args)]
        if start:
            return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        return subprocess.run(argv, capture_output=True, text=True, timeout=240, env=env)
    return run


@contextmanager
def site(pages):
    """Serve {path: (body, headers)}. ``seen`` holds (host, path, headers) for every request."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            seen.append((self.headers["Host"].split(":")[0], path, dict(self.headers)))
            body, headers = pages.get(path, ("", {}))
            data = body.replace("{port}", str(self.server.server_port)).encode()
            self.send_response(200 if path in pages else 404)
            for name, value in {"Content-Type": "text/html", **headers}.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_args): ...
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port, seen
    finally:
        server.shutdown()


JS = {"Content-Type": "text/javascript"}
SIMPLE = ("<div id=out></div><script>var m=/name=([^&]*)/.exec(location.search);"
          "if(m)out.innerHTML='Hi '+decodeURIComponent(m[1])</script>")


def signals_in(folder: Path) -> list[dict]:
    return json.loads((folder / "signals.json").read_text())["signals"]


# --- does it find things, and only things that are there

def test_selftest_finds_the_known_bugs_and_stays_quiet_on_the_safe_pages(chromium, cli):
    pages = ["/field", "/param-regex", "/proto-chain", "/clobber", "/message",
             "/safe-param", "/safe-proto", "/safe-message", "/clean-ok"]
    result = cli("selftest", *pages)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"SELFTEST PASS: {len(pages)} of {len(pages)} lab pages" in result.stdout


def test_selftest_fails_when_a_known_bug_is_missed(chromium, monkeypatch, capsys):
    """The answer key has teeth: ask for a bug that isn't on the page and the selftest says so."""
    import argparse
    import runpy
    monkeypatch.setitem(lab.EXPECT, "/safe-param", ("", "url-value", "runs"))
    tool = runpy.run_path(str(SCRIPT))
    assert asyncio.run(tool["selftest"](argparse.Namespace(page=["/safe-param"]))) == 1
    assert "SELFTEST FAIL: 0 of 1" in capsys.readouterr().out


def test_every_result_it_can_report_has_a_card():
    assert {card for _q, card, _s in lab.EXPECT.values() if card} <= set(CARDS)
    for name in CARDS:
        assert CARDS[name].name in report.explain(None, name)


# --- the target gets one page load and nothing else

def test_the_target_sees_one_page_load_and_none_of_the_probing(chromium):
    async def run():
        with lab.serve() as (base, server):
            rec = await capture.live(base + "/field", settle=0.2)
            loaded = list(server.seen)
            async with Replayer(rec, pages=4, settle=0.15) as rp:
                found = await Hunt(rec, rp, say=lambda _s: None).run()
            return loaded, list(server.seen), found, rp
    loaded, after, found, _rp = asyncio.run(run())
    assert any(s.status == "runs" for s in found)
    assert after == loaded and sum(p == "/field" for p in loaded) == 1
    assert not [p for p in after if "zq" in p]


def test_a_page_that_reloads_itself_forever_does_not_hammer_the_site(chromium, cli, tmp_path):
    with site({"/": ("<p>hi</p><script>location.reload()</script>", {})}) as (port, seen):
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/", "--out", tmp_path / "out")
    ours = [path for _h, path, h in seen if "Chrome" in {k.lower(): v for k, v in h.items()}.get("user-agent", "")]
    assert Counter(ours)["/"] == capture.MOST_LOADS
    assert result.returncode == 3 and "kept reloading itself" in result.stdout, result.stdout + result.stderr


# --- the program's scope, pace and tag

@pytest.fixture
def program(tmp_path):
    folder = tmp_path / "shared/scopes/acme"
    folder.mkdir(parents=True)
    (folder / "in-scope.txt").write_text("app.localhost\n")
    return folder


def test_a_live_page_needs_a_program_and_has_to_be_in_its_scope(cli, program):
    with site({"/": (SIMPLE, {})}) as (port, seen):
        result = cli("hunt", "--url", f"http://app.localhost:{port}/")
        assert result.returncode == 2 and "give --program" in result.stderr
        result = cli("hunt", "--program", "unknown", "--url", f"http://app.localhost:{port}/")
        assert result.returncode == 1 and "no saved scope" in result.stderr
        result = cli("hunt", "--program", "acme", "--url", f"http://other.localhost:{port}/")
        assert result.returncode == 1 and "out of scope" in result.stderr
    assert not [host for host, _p, _h in seen if host.endswith(".localhost")]


def test_the_page_is_not_loaded_without_the_tag_the_program_asks_for(cli, program):
    (program / "testing-policy.md").write_text("Researchers must send the header X-Bug-Bounty: <handle> with all requests.\n")
    with site({"/": (SIMPLE, {})}) as (port, seen):
        result = cli("hunt", "--program", "acme", "--url", f"http://app.localhost:{port}/")
    assert result.returncode == 1 and "wants our traffic labelled" in result.stderr and "X-Bug-Bounty" in result.stderr
    assert not [host for host, _p, _h in seen if host.endswith(".localhost")]


def test_the_tag_goes_on_every_in_scope_request_and_nowhere_else(chromium, cli, program, tmp_path):
    page = ("<script src='/a.js'></script><script src='http://cdn.localhost:{port}/b.js'></script>"
            "<script>setTimeout(()=>fetch('/late'),300)</script>")
    with site({"/": (page, {}), "/a.js": ("1", JS), "/b.js": ("1", JS), "/late": ("{}", {})}) as (port, seen):
        result = cli("hunt", "--program", "acme", "--url", f"http://app.localhost:{port}/", "--header", "X-Bug-Bounty: tester",
                     "--agent-suffix", "h1:tester", "--out", tmp_path / "out")
    assert result.returncode in (0, 3), result.stderr
    ours = [(path, h) for host, path, h in seen if host == "app.localhost" and path != "/favicon.ico"]
    theirs = [h for host, _p, h in seen if host == "cdn.localhost"]
    assert {"/", "/a.js", "/late"} <= {path for path, _ in ours} and theirs
    for path, headers in ours:
        low = {k.lower(): v for k, v in headers.items()}
        assert low.get("x-bug-bounty") == "tester" and low["user-agent"].endswith("h1:tester"), path
    for headers in theirs:
        low = {k.lower(): v for k, v in headers.items()}
        assert "x-bug-bounty" not in low and "tester" not in low["user-agent"]


# --- a run that didn't test anything says so

def test_a_missing_or_wrong_capture_is_not_a_clean_page(cli, tmp_path):
    result = cli("hunt", "--har", tmp_path / "nope.har", "--url", "https://app.example/")
    assert result.returncode == 1 and "NOT TESTED" in result.stderr
    broken = tmp_path / "broken.har"
    broken.write_text("{not json")
    result = cli("hunt", "--har", broken, "--url", "https://app.example/")
    assert result.returncode == 1 and "NOT TESTED" in result.stderr
    empty = tmp_path / "empty.har"
    empty.write_text(json.dumps({"log": {"entries": []}}))
    result = cli("hunt", "--har", empty, "--url", "https://app.example/")
    assert result.returncode == 1 and "NOT TESTED" in result.stderr and not result.stdout


def test_a_bot_check_is_not_tested_as_if_it_were_the_app(chromium, cli):
    wall = "<html><head><title>Client Challenge</title></head><body><script src='/_fs-ch-1T1wmsGaOgGaSxcX/script.js'></script></body></html>"
    with site({"/": (wall, {})}) as (port, _seen):
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/")
    assert result.returncode == 1 and "NOT TESTED" in result.stderr and not result.stdout, result.stdout + result.stderr


def test_stopping_it_early_keeps_what_it_proved_and_names_what_it_skipped(chromium, cli, tmp_path):
    with lab.serve() as (base, _server):
        job = cli("hunt", "--url", base + "/proto-chain", "--out", tmp_path / "out", start=True)
        try:
            deadline = time.time() + 90
            while not (tmp_path / "out/signals.json").exists() and job.poll() is None and time.time() < deadline:
                time.sleep(0.02)
            job.send_signal(signal.SIGTERM)
            out, err = job.communicate(timeout=60)
        finally:
            job.kill()
    assert job.returncode == 3 and "stopped early" in err, out + err
    assert json.loads((tmp_path / "out/signals.json").read_text())["coverage"]["stages_not_run"]
    assert "the run was cut short; never tested:" in out


# --- the loop: try a payload, say what happened, and the next run remembers

def test_a_lead_can_be_tried_explained_saved_and_remembered(chromium, cli, program, tmp_path):
    with site({"/": (SIMPLE, {})}) as (port, _seen):
        url = f"http://app.localhost:{port}/"
        first = cli("hunt", "--program", "acme", "--url", url)
        assert first.returncode in (0, 3), first.stderr
        folder = next((tmp_path / "shared").rglob("xss/niche/*/signals.json")).parent
        lead = next(s for s in signals_in(folder) if s["status"] == "runs")
        assert lead["id"] in first.stdout and "name" in lead["source"]

        ran = cli("try", lead["id"], "--from", folder, "--payload", "<img src=x onerror=alert(1)>")
        assert ran.returncode == 0 and ran.stdout.startswith("RAN")
        inert = cli("try", lead["id"], "--from", folder, "--payload", "<script>alert(1)</script>")
        assert inert.stdout.startswith("DID NOT RUN") and "innerHTML never runs <script>" in inert.stdout
        assert CARDS[lead["niche"]].name in cli("explain", lead["id"], "--from", folder).stdout
        assert "map_store.py" in cli("gadget", lead["id"], "--from", folder, "--program", "acme").stdout

        said = cli("verdict", lead["id"], "failed", "--from", folder, "--program", "acme", "--why", "the edge strips the bracket")
        assert said.returncode == 0, said.stderr
        again = cli("hunt", "--program", "acme", "--url", url)
        assert "the edge strips the bracket" in again.stdout, again.stdout + again.stderr
    wrong = cli("try", "00000000", "--from", folder, "--payload", "alert(1)")
    assert wrong.returncode == 2 and lead["id"] in wrong.stderr


def test_the_same_script_file_on_another_page_brings_its_lead_along(chromium, cli):
    widget = ("var o=window.settings||{};if(o.banner){var d=document.createElement('div');d.innerHTML=o.banner;document.body.appendChild(d)}"
              "var m=/tip=([^&]*)/.exec(location.search);if(m){var t=document.createElement('p');t.innerHTML=decodeURIComponent(m[1]);document.body.appendChild(t)}")
    pages = {"/one": ("<body><script src='/widget.js'></script></body>", {}), "/widget.js": (widget, JS),
             "/two": ("<body><h1>two</h1><script src='/widget.js'></script></body>", {})}
    with site(pages) as (port, _seen):
        assert cli("hunt", "--url", f"http://127.0.0.1:{port}/one").returncode in (0, 3)
        second = cli("hunt", "--url", f"http://127.0.0.1:{port}/two")
    assert "widget.js is the same file that gave us" in second.stdout, second.stdout + second.stderr


def test_the_recording_is_private(chromium, cli, tmp_path):
    with site({"/": (SIMPLE, {})}) as (port, _seen):
        cli("hunt", "--url", f"http://127.0.0.1:{port}/", "--out", tmp_path / "out")
    kept = list((tmp_path / "state/niche_xss/recordings").glob("*.har"))
    assert len(kept) == 1 and kept[0].stat().st_mode & 0o077 == 0


# --- messages the server pushes

def _har(*entries) -> dict:
    page = {"request": {"method": "GET", "url": "https://app.example/"},
            "response": {"status": 200, "headers": [{"name": "content-type", "value": "text/html; charset=utf-8"}],
                         "content": {"text": "<p>hi</p>", "size": 9, "mimeType": "text/html"}}}
    return {"log": {"entries": [page, *entries]}}


def test_pushed_messages_are_read_from_a_har_and_survive_saving(tmp_path):
    socket = {"request": {"method": "GET", "url": "wss://app.example/ws?t=1"}, "response": {"status": 101},
              "_webSocketMessages": [{"type": "send", "opcode": 1, "data": "2"}, {"type": "receive", "opcode": 1, "data": '42["event",{"name":"Sam"}]'},
                                     {"type": "receive", "opcode": 1, "data": "3"}, {"type": "receive", "opcode": 2, "data": "AAEC"}]}
    events = {"request": {"method": "GET", "url": "https://app.example/events"},
              "response": {"status": 200, "headers": [{"name": "content-type", "value": "text/event-stream"}],
                           "content": {"text": ": ping\n\nevent: note\ndata: {\"text\":\ndata: \"done\"}\n\ndata: bye\n\n"}}}
    path = tmp_path / "a.har"
    path.write_text(json.dumps(_har(socket, events)))
    rec = capture.from_har(path, None)
    capture.save(rec, tmp_path / "b.har")
    for read in (rec, capture.from_har(tmp_path / "b.har", None)):
        heard = {e.method: e.json() for e in read.entries if e.method in capture.PUSHED}
        assert heard["WS"] == [{"event": "message", "pre": "42", "data": ["event", {"name": "Sam"}], "post": ""},
                               {"event": "message", "pre": "", "data": "3", "post": ""}]
        assert heard["SSE"] == [{"event": "note", "pre": "", "data": {"text": "done"}, "post": ""},
                                {"event": "message", "pre": "", "data": "bye", "post": ""}]


def test_live_messages_are_recorded_and_attacked(chromium, cli):
    result = cli("selftest", "/live", "/live-events", "/safe-live")
    assert result.returncode == 0, result.stdout + result.stderr


# --- pollution that crashes the page before the good part

def test_an_option_that_crashes_the_page_first_is_named_with_the_line_that_stops_it(chromium, cli, tmp_path):
    out = tmp_path / "out"
    with lab.serve() as (base, _server):
        result = cli("hunt", "--url", base + "/proto-crash", "--out", out)
    assert "CRASHES FIRST" in result.stdout and "STOP  Cannot convert undefined or null to object, at el (" in result.stdout, result.stdout
    assert {"badge"} <= {row["name"] for row in json.loads((out / "signals.json").read_text())["coverage"]["unset_options_read"]}
    way_in = next(s for s in signals_in(out) if s["niche"] == "proto-writer")
    unnamed = cli("try", way_in["id"], "--from", out, "--payload", "x")
    assert unnamed.returncode == 1 and "--name" in unnamed.stderr and "badge" in unnamed.stderr
    named = cli("try", way_in["id"], "--from", out, "--name", "badge", "--payload", "<img src=x onerror=alert(1)>")
    assert named.stdout.startswith("DID NOT RUN") and "page error: Cannot convert" in named.stdout
    # A page on this machine has no program, and its verdict is still remembered.
    assert cli("verdict", way_in["id"], "failed", "--from", out, "--why", "crashes in el()").returncode == 0
    assert "crashes in el()" in (out / "verdicts.jsonl").read_text()


def test_polluting_a_name_the_browser_reads_does_not_stop_our_own_clicks(chromium):
    async def run():
        with lab.serve() as (base, _server):
            rec = await capture.live(base + "/return-click", settle=0.2)
            async with Replayer(rec, pages=1, settle=0.15) as rp:
                from agents.niche_xss.replay import Plan
                return await rp.run(Plan(click=True, pollute=[(n, "zqo1x") for n in ("view", "detail", "bubbles", "screenX")]))
    got = asyncio.run(run())
    assert not got.failed and got.final["clicks"]["pressed"] > 0
