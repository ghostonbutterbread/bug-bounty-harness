"""niche_xss: it finds the known bugs, stays quiet on safe pages, leaves the target alone, and never passes off a failed run as a clean one."""
from __future__ import annotations

import asyncio
import http.server
import json
import os
import runpy
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest

from agents.niche_xss import attack_page, capture, lab, private, report
from agents.niche_xss.cards import CARDS
from agents.niche_xss.hunt import Hunt
from agents.niche_xss.replay import Plan, Replayer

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
    """Serve {path: (body, headers)}; a location header makes it a redirect. ``seen`` holds (host, path, headers) for every request."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?")[0]
            seen.append((self.headers["Host"].split(":")[0], path, {**self.headers, "method": self.command}))
            body, headers = pages.get(path, ("", {}))
            data = body.replace("{port}", str(self.server.server_port)).encode()
            self.send_response(404 if path not in pages else 302 if "Location" in headers else 200)
            for name, value in {"Content-Type": "text/html", **headers}.items():
                self.send_header(name, value.replace("{port}", str(self.server.server_port)))
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_OPTIONS = do_DELETE = do_POST = do_GET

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
    page = ("<script src='/a.js'></script><script src='http://cdn.localhost:{port}/b.js'></script><img src=/away>"
            "<script>setTimeout(()=>fetch('/late'),300);window.open('/popup');new WebSocket('ws://app.localhost:{port}/socket');new WebSocket('ws://cdn.localhost:{port}/theirs');"
            "navigator.serviceWorker&&navigator.serviceWorker.register('/sw.js').catch(()=>{});new Worker('/worker.js');new SharedWorker('/shared.js')</script>"
            "<script>setTimeout(()=>fetch('http://cdn.localhost:{port}/simple'),600)</script>")
    with site({"/": (page, {}), "/a.js": ("1", JS), "/b.js": ("1", JS), "/late": ("{}", {}), "/away": ("", {"Location": "http://cdn.localhost:{port}/landed"}), "/landed": ("", {}),
               "/popup": ("<script>fetch('/from-popup')</script>", {}), "/from-popup": ("1", {}), "/shared.js": ("fetch('/from-shared')", JS), "/from-shared": ("1", {}),
               "/worker.js": ("fetch('/from-worker');setTimeout(()=>{try{new WebSocket('ws://app.localhost:{port}/worker-socket')}catch(e){}},100)", JS), "/from-worker": ("1", {}),
               "/simple": ("1", {"Access-Control-Allow-Origin": "*"}),
               "/sw.js": ("self.addEventListener('install',e=>e.waitUntil(fetch('/from-sw')))", JS)}) as (port, seen):
        result = cli("hunt", "--program", "acme", "--url", f"http://app.localhost:{port}/", "--header", "X-Bug-Bounty: tester",
                     "--agent-suffix", "h1:tester", "--out", tmp_path / "out")
    assert result.returncode in (0, 3), result.stderr
    ours = [(path, h) for host, path, h in seen if host == "app.localhost" and path != "/favicon.ico"]
    theirs = [h for host, _p, h in seen if host == "cdn.localhost"]
    assert {"/", "/a.js", "/late", "/away", "/socket", "/worker.js", "/from-worker"} <= {path for path, _ in ours}
    assert {"/b.js", "/landed", "/theirs"} <= {path for host, path, _h in seen if host == "cdn.localhost"}
    assert [h["method"] for _host, path, h in seen if path == "/simple"] == ["GET"]        # the tag didn't turn it into a checked call
    for path, headers in ours:
        low = {k.lower(): v for k, v in headers.items()}
        assert low.get("x-bug-bounty") == "tester" and low["user-agent"].endswith("h1:tester"), path
    for headers in theirs:
        low = {k.lower(): v for k, v in headers.items()}
        assert "x-bug-bounty" not in low and "tester" not in low["user-agent"]


def test_labelling_a_socket_never_tells_other_sites_or_breaks_the_calls_to_them(chromium, cli, program, tmp_path):
    """The socket never connects, so the label stays switched on for the whole page for about three seconds."""
    page = ("<script>new WebSocket('ws://app.localhost:1/never');const o='http://cdn.localhost:{port}',say=(n,p)=>p.then(r=>r.text()).then(()=>fetch('/ok-'+n),()=>fetch('/no-'+n));"
            "setTimeout(()=>{const J={method:'POST',headers:{'content-type':'application/json'},body:'{}'};"
            "say('simple',fetch(o+'/simple'));say('json',fetch(o+'/json',J));say('delete',fetch(o+'/delete',{method:'DELETE'}));say('refused',fetch(o+'/refused',J))},500)</script>")
    anyone = {"Access-Control-Allow-Origin": "*"}
    with site({"/": (page, {}), "/simple": ("1", anyone), "/json": ("1", {**anyone, "Access-Control-Allow-Headers": "content-type"}),
               "/delete": ("1", {**anyone, "Access-Control-Allow-Methods": "DELETE"}), "/refused": ("1", anyone)}) as (port, seen):
        result = cli("hunt", "--program", "acme", "--url", f"http://app.localhost:{port}/", "--header", "X-Bug-Bounty: tester", "--out", tmp_path / "out")
    assert result.returncode in (0, 3), result.stderr
    theirs = [(h["method"], path) for host, path, h in seen if host == "cdn.localhost"]
    assert sorted(theirs) == [("DELETE", "/delete"), ("GET", "/simple"), ("OPTIONS", "/delete"), ("OPTIONS", "/json"), ("OPTIONS", "/refused"), ("POST", "/json")]
    assert not [h for host, _p, h in seen if host == "cdn.localhost" and "bug-bounty" in str(h).lower()]
    assert {path for host, path, _h in seen if host == "app.localhost"} >= {"/ok-simple", "/ok-json", "/ok-delete", "/no-refused"}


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
                return await rp.run(Plan(click=True, pollute=[(n, "zqo1x") for n in ("view", "detail", "bubbles", "screenX")]))
    got = asyncio.run(run())
    assert not got.failed and got.final["clicks"]["pressed"] > 0


# --- the recording asks for no more than a browser would, and leaves nothing open

def test_a_request_the_browser_would_hold_back_is_held_back(chromium):
    page = "<script>fetch('http://api.localhost:{port}/item/7',{method:'DELETE'}).catch(()=>{})</script>"
    with site({"/": (page, {}), "/item/7": ("", {})}) as (port, seen):
        asyncio.run(capture.live(f"http://app.localhost:{port}/", settle=0.5))
    assert [h["method"] for host, _p, h in seen if host == "api.localhost"] == ["OPTIONS"]


def test_a_request_that_cannot_be_checked_is_not_sent_and_is_reported(chromium):
    def scope(url):
        if "/odd" in url:
            raise ValueError("no answer about this one")
        return True
    with site({"/": ("<script>fetch('/odd');fetch('/fine')</script>", {}), "/odd": ("1", {}), "/fine": ("1", {})}) as (port, seen):
        rec = asyncio.run(capture.live(f"http://app.localhost:{port}/", settle=0.3, in_scope=scope, headers={"X-Bug-Bounty": "tester"}))
    paths = [path for _h, path, _ in seen]
    assert "/fine" in paths and "/odd" not in paths and any("/odd was not sent" in gap for gap in rec.gaps)


def test_a_frame_that_reloads_itself_is_stopped_too(chromium):
    with site({"/": ("<p>hi</p><iframe src=/spin></iframe>", {}), "/spin": ("<script>setTimeout(()=>location.reload(),10)</script>", {})}) as (port, seen):
        rec = asyncio.run(capture.live(f"http://app.localhost:{port}/", settle=1.5))
    assert sum(path == "/spin" for _h, path, _ in seen) <= capture.MOST_LOADS and any("frame" in gap for gap in rec.gaps)


def test_stopping_it_mid_recording_closes_the_tab_it_opened_in_your_browser(chromium, cli, tmp_path):
    from playwright.sync_api import sync_playwright
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        address = f"http://127.0.0.1:{spare.getsockname()[1]}"

    def tabs():
        with urllib.request.urlopen(address + "/json") as answer:
            return sum(t["type"] == "page" for t in json.load(answer))
    with sync_playwright() as p, site({"/": ("<script>window.open('/popup');setInterval(()=>fetch('/poll'),200)</script>", {}), "/popup": ("hi", {}), "/poll": ("1", {})}) as (port, seen):
        browser = p.chromium.launch(args=["--no-sandbox", f"--remote-debugging-port={address.rsplit(':', 1)[1]}"])
        before, url = tabs(), f"http://127.0.0.1:{port}/"
        refused = cli("hunt", "--url", url, "--cdp", address, "--proxy", "http://127.0.0.1:1")
        assert refused.returncode == 1 and "--proxy can't" in refused.stderr and not seen
        job = cli("hunt", "--url", url, "--cdp", address, start=True)
        for _ in range(200):
            if any(path == "/poll" for _h, path, _ in seen):
                break
            time.sleep(0.1)
        job.send_signal(signal.SIGTERM)
        _out, err = job.communicate(timeout=60)
        assert job.returncode == 1 and "stopped while the page was loading" in err
        time.sleep(0.5)
        assert any(path == "/popup" for _h, path, _ in seen) and tabs() == before
        browser.close()


def test_a_replay_sends_no_webrtc_packets(chromium, tmp_path):
    ear = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ear.bind(("127.0.0.1", 0))
    ear.settimeout(1)
    call = f"var p=new RTCPeerConnection({{iceServers:[{{urls:'stun:127.0.0.1:{ear.getsockname()[1]}'}}]}});p.createDataChannel('x');p.createOffer().then(o=>p.setLocalDescription(o));document.title='alive'"
    rec = capture.Recording("https://app.example/", [capture.Entry("GET", "https://app.example/", 200, {"content-type": "text/html"}, f"<p>x</p><script>{call}</script><i></i>".encode())])

    async def run():
        async with Replayer(rec) as rp:
            return await rp.run(Plan())
    assert not asyncio.run(run()).of("error")
    with pytest.raises(TimeoutError):
        ear.recvfrom(100)
    ear.close()


@pytest.mark.parametrize("rule, given, suffix, asks", [
    ("* \u201cX-HackerOne-Research: [H1 username]\u201d", [], "", True),
    ("Send `X-Bugcrowd-Username: me` on **every** request.", [], "", True),
    ("Send `X-Bugcrowd-Username: me` on **every** request.", ["X-Bugcrowd-Username"], "", False),
    ("Identify all testing traffic by appending your email address to the User-Agent header", [], "", True),
    ("Identify all testing traffic by appending your email address to the User-Agent header", [], "me", False),
    ("Identify all testing traffic by appending your email address to the User-Agent header", ["User-Agent"], "", False),
    ("3. No mandatory identifying User-Agent or request header", [], "", False),
    ("XSS where local access is required (i.e. User-Agent Header injection) will not be accepted.", [], "", False),
], ids=["template", "send", "sent", "append", "appended", "whole-agent", "none-needed", "unrelated"])
def test_it_knows_when_a_program_wants_our_traffic_labelled(tmp_path, rule, given, suffix, asks):
    (tmp_path / "testing-policy.md").write_text(rule + "\n")
    found = runpy.run_path(str(SCRIPT))["missing_identity"](tmp_path, dict.fromkeys(given, "me"), suffix)
    assert bool(found) is asks


# --- what the capture lacked is said, and what it had is read right

def test_landing_on_another_page_is_reported(chromium, cli, tmp_path):
    with site({"/settings": ("", {"Location": "/login"}), "/login": ("<h1>Sign in</h1><form><input name=u></form>", {})}) as (port, _seen):
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/settings", "--out", tmp_path / "out")
    assert result.returncode == 3 and "/settings, but the page that loaded is" in result.stdout


def test_a_har_with_redirects_missing_bodies_or_a_byte_order_mark_is_read_right(tmp_path):
    page = "https://app.example/"

    def script(name, status, content, **headers):
        return {"request": {"method": "GET", "url": page + name}, "response": {"status": status, "headers": [{"name": k, "value": v} for k, v in headers.items()], "content": content}}
    har = _har(script("lib@2.js", 200, {"text": "go()", "size": 4, "mimeType": "text/javascript"}), script("gone.js", 200, {"size": -1, "mimeType": "text/javascript"}),
               script("lib.js", 302, {"size": 0}, Location="/lib@2.js"))
    path = tmp_path / "a.har"
    path.write_text(json.dumps(har), encoding="utf-8-sig")
    rec = capture.from_har(path, page)
    assert rec.missing_bodies == 1 and next(e for e in rec.entries if e.url == page + "lib.js").text == "go()"
    har["log"]["entries"][0]["response"]["content"] = {"size": 90, "mimeType": "text/html"}
    path.write_text(json.dumps(har))
    with pytest.raises(capture.CaptureError, match="without its body"):
        capture.from_har(path, page)


def test_old_encodings_and_guarded_json_are_understood():
    def entry(body, kind):
        return capture.Entry("GET", "https://app.example/x", 200, {"content-type": kind}, body)
    assert entry("var a=`\u3042`".encode("shift_jis"), "text/javascript; charset=Shift_JIS").text == "var a=`\u3042`"
    assert entry("\u3042".encode(), "text/html; charset=Shift_JIS").text == "\u3042"       # Chrome already converted it
    for guard in (")]}'\n", "while(1);", "for (;;);", ""):
        got = entry((guard + '{"a": 1}').encode(), "application/json")
        assert got.json() == {"a": 1} and got.guard == guard


# --- account data stays out of shared folders

def test_the_report_carries_no_account_data_and_the_private_copy_has_it_all(chromium, cli, program, tmp_path):
    api = json.dumps({"name": "Sam Lee", "email": "victim@private.example", "session": "SECRETSESSION", "bio": "\U0001F600" * 60})
    page = ("<div id=out></div><script>fetch('/api/me?access_token=SECRETAPI').then(r=>r.json()).then(d=>{out.innerHTML='<b data-e=\"'+d.email+'\" data-s=\"'+d.session+'\">'+d.name+'</b><i>'+d.bio+'</i>'"
            "+(new URLSearchParams(location.search).get('tab')||'')})</script>")
    out = tmp_path / "out"
    with site({"/": (page, {}), "/api/me": (api, {"Content-Type": "application/json"})}) as (port, _seen):
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/?token=SECRETURL&tab=1", "--out", out)
    assert result.returncode == 0, result.stderr
    shared = result.stdout + (out / "signals.json").read_text() + (out / "report.md").read_text()
    assert "RUNS" in shared and not [s for s in ("SECRETURL", "SECRETAPI", "SECRETSESSION", "victim@private.example", "Sam Lee") if s in shared]
    full = Path(json.loads((out / "signals.json").read_text())["full"])
    assert "SECRETSESSION" in full.read_text() and full.stat().st_mode & 0o077 == 0
    link = next(s for s in signals_in(out) if s["source"] == "?tab=")
    assert "token=REDACTED" in link["poc"]
    assert cli("try", link["id"], "--from", out, "--payload", "<img src=x onerror=alert(1)>").stdout.startswith("RAN")
    saved = cli("gadget", link["id"], "--from", out, "--program", "acme", "--save")
    assert saved.returncode == 0, saved.stderr
    assert not [p for p in (tmp_path / "shared").rglob("*") if "SECRET" in str(p) or p.is_file() and b"SECRET" in p.read_bytes()]


def test_cutting_private_data_twice_changes_nothing_and_keeps_our_own_text():
    for url in ("https://a.example/r/8f3a9c1b2d4e5f60718293a4b5c6d7e8?code=abc&tab=zqq1x%3Cimg%3E#/v?sid=1", "https://a.example/js/main.8f3a9c1b2d4e5f60718293a4b5c6d7e8.js"):
        once = private.text(url)
        assert private.text(once) == once
    assert private.link("https://a.example/?code=abc&tab=zqq1x%3Cimg%3E") == "https://a.example/?code=REDACTED&tab=zqq1x%3Cimg%3E"
    assert private.around('<b title="Sam">Sam zqa1x<zqi id=zqa1x></b>Lee') == '…<b title="…">…zqa1x<zqi id=zqa1x></b>…'
    began = time.time()
    private.text("a" * 300_000 + " " + "x=" * 50_000)
    assert time.time() - began < 2


def test_the_newest_verdict_wins_whatever_its_run_is_called(chromium, cli, program, tmp_path):
    out = tmp_path / "out"
    with site({"/": (SIMPLE, {})}) as (port, _seen):
        url = f"http://app.localhost:{port}/"
        assert cli("hunt", "--program", "acme", "--url", url, "--out", out).returncode == 0
        found = signals_in(out)[0]["id"]
        cli("verdict", found, "failed", "--from", out, "--program", "acme", "--why", "old try", "--run-id", "zz-run")
        time.sleep(1.1)
        cli("verdict", found, "worked", "--from", out, "--program", "acme", "--why", "it fired", "--run-id", "aa-run")
        cli("hunt", "--program", "acme", "--url", url, "--out", out)
    assert "worked: it fired" in next(s for s in signals_in(out) if s["id"] == found)["evidence"]["before"]


# --- the ideas checked against DOM Invader's own test pages

def test_it_works_out_what_a_message_has_to_look_like(chromium, cli):
    """A fixed start and end, base64, a query string, JSON inside JSON, a list where a text was expected, a late handler."""
    pages = ["/message-prefix", "/message-base64", "/message-query", "/message-packed", "/message-list", "/message-late", "/message-sampled",
             "/safe-message-list", "/message-gone"]
    result = cli("selftest", *pages)
    assert result.returncode == 0, result.stdout + result.stderr


def test_who_can_really_send_the_message_is_worked_out_from_the_headers(chromium, cli):
    result = cli("selftest", "/message-null", "/message-null-framed", "/message-null-cut", "/message-null-storage", "/message-shut", "/message-opened", "/eval-referrer")
    assert result.returncode == 0, result.stdout + result.stderr


def test_pollution_also_supplies_missing_globals_and_missing_properties_of_the_page(chromium, cli, tmp_path):
    result = cli("selftest", "/proto-global", "/proto-document", "/proto-element", "/safe-global")
    assert result.returncode == 0, result.stdout + result.stderr
    page = "<div id=out></div><script>if(window.bannerMarkup)out.innerHTML=bannerMarkup</script>"
    with site({"/": (page, {})}) as (port, _seen):
        cli("hunt", "--url", f"http://127.0.0.1:{port}/", "--out", tmp_path / "out")
    found = [s for s in signals_in(tmp_path / "out") if s["status"] == "runs"]
    assert [s["niche"] for s in found] == ["clobber"] and "pollution" in found[0]["evidence"]["also"]       # nothing pollutes here, so one lead, not two


def test_places_scanners_miss_and_their_safe_twins(chromium, cli):
    pages = ["/news", "/safe-news", "/echo?promo=summerdeal", "/safe-echo?promo=summerdeal", "/proto-nested", "/define", "/clobber-base", "/markup-first",
             "/outer", "/leak", "/safe-leak", "/safe-leak-frame", "/leak-reply"]
    result = cli("selftest", *pages)
    assert result.returncode == 0, result.stdout + result.stderr


def test_code_that_uses_its_own_variables_and_script_built_piece_by_piece(chromium, cli):
    """Direct eval keeps its scope, script text set through a node counts, and a frame is a page of its own."""
    result = cli("selftest", "/eval-scope", "/eval-direct", "/timer-text", "/script-text", "/attr-node", "/cookie-set", "/safe-cookie", "/safe-referrer", "/outer-link")
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_locked_prototype_is_not_reported_as_pollution(chromium, cli, tmp_path):
    """Object.seal stops new names. The hunt stays quiet about them and says which line locks the page."""
    result = cli("selftest", "/sealed", "/sealed-list")
    assert result.returncode == 0, result.stdout + result.stderr
    out = tmp_path / "out"
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", base + "/sealed", "--out", out)
    assert done.returncode == 0, done.stdout + done.stderr
    assert not [s for s in signals_in(out) if s["niche"] == "proto-writer"]
    assert "Object.seal(Object.prototype)" in (out / "report.md").read_text()


def test_a_steered_answer_says_which_fields_would_run_script(chromium, cli, tmp_path):
    out = tmp_path / "out"
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", base + "/steer", "--out", out)
    assert done.returncode == 0, done.stdout + done.stderr
    [lead] = [s for s in signals_in(out) if s["niche"] == "path-traversal"]
    assert {"`next`", "`body`"} <= set(lead["evidence"]["answer"])


def test_a_name_that_breaks_the_page_by_existing_is_left_out(chromium, cli):
    """A trap makes "json" in options true. The hunt has to find that word and carry on without it."""
    result = cli("selftest", "/in-check")
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_page_whose_code_uses_no_names_of_its_own_is_still_hunted(chromium, cli, tmp_path):
    """Nothing to trap and an error on load: the search for the word at fault has no words to split."""
    page = "<script>if(location.hash)eval(unescape(location.hash.slice(1)))</script>"
    with site({"/": (page, {})}) as (port, _seen):
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/#zqa+", "--out", tmp_path / "out")
    assert any(s["status"] == "runs" for s in signals_in(tmp_path / "out")), result.stdout + result.stderr
    assert "which name did that" not in result.stdout


def test_code_that_starts_seconds_after_load_is_tested_too(chromium, cli):
    result = cli("selftest", "/late-start", "/timer-text")
    assert result.returncode == 0, result.stdout + result.stderr


def test_one_value_that_switches_off_another_does_not_hide_it(chromium, cli):
    result = cli("selftest", "/masked-param", "/masked-gadget", "/in-quiet")
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_port_skips_the_checks_on_ordinary_messages(chromium, cli, tmp_path):
    result = cli("selftest", "/port-taken", "/port-handed", "/broadcast", "/leak-port", "/leak-port-handed",
                 "/safe-port-checked", "/safe-port-self", "/safe-port-partner", "/safe-leak-port")
    assert result.returncode == 0, result.stdout + result.stderr
    with lab.serve() as (base, _server):
        for page, how in (("/port-taken", "a port you send along"), ("/port-handed", "a port this page gives away")):
            out = tmp_path / page[1:]
            shown = cli("hunt", "--url", base + page, "--out", out).stdout
            assert "OVER  " + how in shown, shown
            hit = next(s for s in signals_in(out) if s["niche"] == "message" and s["status"] == "runs")
            tried = cli("try", hit["id"], "--from", out, "--payload", "<img src=x onerror=alert(1)>")      # the port has to be passed again
            assert tried.stdout.startswith("RAN"), tried.stdout + tried.stderr


def test_code_in_a_worker_and_a_real_click(chromium, cli):
    result = cli("selftest", "/worker-echo", "/worker-eval", "/worker-import", "/worker-blob", "/safe-worker", "/real-click", "/real-message")
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_link_that_picks_the_server_is_seen_when_the_request_never_leaves(chromium, cli):
    result = cli("selftest", "/fetch-bare-host", "/fetch-api-host", "/safe-fetch-host", "/socket-host", "/beacon")
    assert result.returncode == 0, result.stdout + result.stderr


def test_escaped_for_text_is_not_escaped_for_every_place(chromium, cli):
    """An address, a handler, a srcdoc or a bare attribute needs something else than text does."""
    result = cli("selftest", "/escaped-href?q=tea", "/escaped-onclick?q=tea", "/escaped-srcdoc?q=tea", "/escaped-hidden?q=tea", "/escaped-stored-link",
                 "/href-blocklist?q=tea", "/safe-escaped?q=tea", "/safe-onclick?q=tea", "/safe-href?q=tea")
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_page_whose_own_code_its_policy_stops_is_not_called_clean(chromium, cli, tmp_path):
    page = "<div id=o></div><script>var q=new URLSearchParams(location.search).get('q');if(q)document.getElementById('o').innerHTML=q</script>"
    with site({"/": (page, {"Content-Security-Policy": "script-src 'self'"})}) as (port, _seen):
        plain = cli("hunt", "--url", f"http://127.0.0.1:{port}/?q=tea", "--out", tmp_path / "plain")
        off = cli("hunt", "--url", f"http://127.0.0.1:{port}/?q=tea", "--no-csp", "--out", tmp_path / "off")
    assert plain.returncode == 3 and "own CSP stops some of its own scripts" in plain.stdout
    assert [s["status"] for s in signals_in(tmp_path / "off") if s["niche"] == "url-value"] == ["csp"]
    assert "script runs with the page's CSP switched off" in off.stdout and "Run it again without --no-csp" in off.stdout


def test_it_plays_the_app_around_the_page(chromium, cli):
    """A page inside an app talks to native code through an object no browser has. Ours has it."""
    result = cli("selftest", "/in-app", "/in-app-ios", "/in-app-android", "/in-app-only", "/app-link", "/safe-app")
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_report_says_whether_it_fires_by_itself(chromium, cli, tmp_path):
    page = ("<div id=o></div><a id=a>Go</a><script>var p=new URLSearchParams(location.search);if(p.get('back'))a.href=p.get('back');"
            "if(p.get('note'))o.innerHTML=p.get('note')</script>")
    with site({"/": (page, {})}) as (port, _seen):
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/?back=tea&note=cup", "--out", tmp_path / "out")
    fires = {s["source"]: s["evidence"].get("fires") for s in signals_in(tmp_path / "out") if s["status"] == "runs"}
    assert fires["?note="] == "load" and fires["?back="].startswith("click on"), fires
    assert "no click on it needed" in result.stdout and "WHEN  after a click on" in result.stdout, result.stdout


def test_a_lead_from_inside_an_app_can_be_retried(chromium, cli, tmp_path):
    page = "<script>var n=new URLSearchParams(location.search).get('next');if(n&&window.ReactNativeWebView)ReactNativeWebView.postMessage(JSON.stringify({open:n}))</script>"
    with site({"/": (page, {})}) as (port, _seen):
        cli("hunt", "--url", f"http://127.0.0.1:{port}/?next=tea", "--out", tmp_path / "out")
    lead = next(s["id"] for s in signals_in(tmp_path / "out") if s["niche"] == "app-bridge")
    tried = cli("try", lead, "--from", tmp_path / "out", "--payload", "myapp://admin")
    assert "at ReactNativeWebView.postMessage(): {\"open\":\"myapp://admin\"}" in tried.stdout, tried.stdout + tried.stderr


def test_a_function_the_tester_names_is_a_sink(chromium, cli, tmp_path):
    """Defined at once, inside an object no window property shows, or by a script that loads later."""
    late = "window.Renderer={render:function(v){}};"
    page = ("<script>function showPanel(v){} function tooSoon(v){} let inner={draw:function(v){}};"
            "var q=new URLSearchParams(location.search).get('tab');if(q){tooSoon(q);onload=function(){inner.draw({html:q})};addEventListener('load',function(){showPanel(q)});"
            "setTimeout(function(){var s=document.createElement('script');s.src='/late.js';s.onload=function(){Renderer.render(1,q)};document.head.append(s)},50)}</script>")
    with site({"/": (page, {}), "/late.js": (late, JS)}) as (port, _seen):
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/?tab=home", "--out", tmp_path / "out",
                     "--sink", "showPanel", "--sink", "inner.draw", "--sink", "window.Renderer.render()", "--sink", "nothere", "--sink", "tooSoon")
    titles = " / ".join(s["title"] for s in signals_in(tmp_path / "out"))
    for name in ("showPanel() argument 1", "inner.draw() argument 1", "Renderer.render() argument 2"):
        assert f"is passed to {name}" in titles, titles + result.stdout + result.stderr
    late = next(s["id"] for s in signals_in(tmp_path / "out") if "Renderer" in s["title"])
    tried = cli("try", late, "--from", tmp_path / "out", "--payload", "<b>mine</b>")
    assert "at Renderer.render() argument 2: <b>mine</b>" in tried.stdout, tried.stdout + tried.stderr
    assert "never had a function called nothere," in result.stdout and "nothing of ours reached tooSoon." in result.stdout


def test_a_message_that_needs_a_secret_can_be_retried_but_the_secret_stays_out_of_the_report(chromium, cli, tmp_path):
    token = "a81f0c44d2e94b7fae10c3"
    inner = f"<script>onload=function(){{top.postMessage({{session_token:'{token}',html:'Dear Sam'}},'*')}}</script>"
    page = ("<div id=out></div><iframe src=/inner></iframe><script>addEventListener('message',function(e){"
            f"if(e.data&&e.data.session_token==='{token[:11]}'+'{token[11:]}')out.innerHTML=e.data.html}})</script>")
    with site({"/": (page, {}), "/inner": (inner, {})}) as (port, _seen):
        out = tmp_path / "out"
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/", "--out", out)
    found = next(s for s in signals_in(out) if s["niche"] == "message")
    assert found["status"] == "runs", result.stdout + result.stderr
    assert any(s["niche"] == "message-leak" and "session_token" in s["title"] for s in signals_in(out))
    shown = result.stdout + "".join(p.read_text() for p in out.iterdir())
    assert token not in shown and "Dear Sam" not in shown
    again = cli("try", found["id"], "--from", out, "--payload", "<img src=x onerror=alert(1)>")
    assert again.stdout.startswith("RAN"), again.stdout + again.stderr


def test_the_attack_page_it_writes_works_from_another_site_in_a_plain_browser(chromium, cli, tmp_path):
    """No replay and no recorder here: the lab as the live site, our page on a second one."""
    from playwright.sync_api import sync_playwright
    pages = {"/message": "", "/message-null": "Open", "/message-null-framed": "", "/message-opened": "Open", "/message-frame": "", "/message-sampled": "", "/name": "", "/eval-referrer": ""}
    with lab.serve() as (base, _server):
        def prepare(page):
            out = tmp_path / page[1:]
            shown = cli("hunt", "--url", base + page, "--out", out).stdout
            hit = next(s for s in signals_in(out) if s["status"] == "runs" and s["source"].startswith(attack_page.SOURCES))
            assert f"PAGE  " in shown and f"page {hit['id']} --from" in shown, shown
            made = cli("page", hit["id"], "--from", out)
            assert made.returncode == 0 and "Host it" in made.stderr, made.stderr
            return made.stdout
        with ThreadPoolExecutor(3) as pool:
            made = dict(zip(pages, pool.map(prepare, pages)))
        assert "sandbox=" in made["/message-null-framed"] and "sandbox=" not in made["/message"]
        with site({page: (html, {}) for page, html in made.items()}) as (port, _seen), sync_playwright() as p:
            browser = p.chromium.launch(args=["--no-sandbox"])
            for page, button in pages.items():
                context, said = browser.new_context(), []
                context.on("dialog", lambda d: (said.append(d.page.url), d.dismiss()))      # an alert, in whichever window it was
                tab = context.new_page()
                tab.goto(f"http://attacker.localhost:{port}{page}", wait_until="commit")
                if button:
                    (tab.frame_locator("iframe") if "sandbox=" in made[page] else tab).get_by_text(button).click()
                for _ in range(80):
                    if said:
                        break
                    tab.wait_for_timeout(100)
                assert said, f"{page} did nothing:\n{made[page]}"
                context.close()
            browser.close()


def test_there_is_no_attack_page_where_nothing_can_reach_the_window(chromium, cli, tmp_path):
    with lab.serve() as (base, _server):
        shown = cli("hunt", "--url", base + "/message-shut", "--out", tmp_path / "out").stdout
    hit = next(s for s in signals_in(tmp_path / "out") if s["niche"] == "message")
    assert "forbid framing and cut it off" in hit["evidence"]["origin"] and "PAGE  " not in shown, shown
    made = cli("page", hit["id"], "--from", tmp_path / "out", "--payload", "<img src=x onerror=alert(1)>")
    assert made.returncode == 1 and not made.stdout and "nothing can send it a message" in made.stderr, made.stdout + made.stderr


def test_a_value_the_server_printed_is_reported_as_a_guess(chromium, cli, tmp_path):
    with lab.serve() as (base, _server):
        result = cli("hunt", "--url", base + "/echo?promo=summerdeal", "--out", tmp_path / "out")
        short = cli("hunt", "--url", base + "/echo?promo=abc", "--out", tmp_path / "out2")
    assert "GUESS the server printed the value of promo" in result.stdout, result.stdout + result.stderr
    assert "/echo?promo=" in next(s["poc"] for s in signals_in(tmp_path / "out") if s["status"] == "runs")
    assert "too short to follow" in short.stdout


def test_a_page_that_hides_a_parameter_in_its_own_link_is_asked_about(chromium, cli, tmp_path):
    with site({"/shop/": ("<a href='index.html?coupon=welcome10'>Try it</a><a href='/other?x=1'>No</a><p>hi</p>", {})}) as (port, _seen):
        result = cli("hunt", "--url", f"http://127.0.0.1:{port}/shop/", "--out", tmp_path / "out")
    assert "links to itself" in result.stdout and "coupon=" in result.stdout and "other?x" not in result.stdout


def test_our_recorder_stopping_in_a_frame_is_a_failed_replay_not_a_quiet_one(chromium, monkeypatch):
    from agents.niche_xss import replay
    monkeypatch.setattr(replay, "RECORDER", "((C) => { if (window !== window.top) throw new Error('no luck'); })(__NX_CONFIG__);" + replay.RECORDER)

    async def run():
        with site({"/": ("<p>x</p><iframe src=/in></iframe>", {}), "/in": ("<p>y</p>", {})}) as (port, _seen):
            rec = await capture.live(f"http://127.0.0.1:{port}/", settle=0.2)
        async with Replayer(rec, settle=0.15) as rp:
            return await rp.run(Plan())
    assert "our recorder stopped in" in (asyncio.run(run()).failed or "")


def test_a_page_that_runs_eval_over_and_over_is_reported_not_read_forever(chromium, monkeypatch):
    from agents.niche_xss import replay, report
    from agents.niche_xss.hunt import Hunt
    monkeypatch.setattr(replay, "EVALS_READ", 5)

    async def run():
        with site({"/": ("<script>var x='';for(var i=0;i<20;i++)eval('x+='+i)</script>", {})}) as (port, _seen):
            rec = await capture.live(f"http://127.0.0.1:{port}/", settle=0.2)
        async with Replayer(rec, settle=0.15) as rp:
            hunt = Hunt(rec, rp, say=lambda _s: None)
            await hunt.learn()
            return hunt.coverage()
    assert any("runs eval over and over" in p for p in report.problems(asyncio.run(run())))


def test_a_policy_in_a_meta_tag_counts_too():
    from agents.niche_xss.capture import Entry
    from agents.niche_xss.passive import policy
    page = Entry("GET", "https://a.example/", 200, {"content-type": "text/html", "content-security-policy": "img-src 'self'"},
                 body=b"<meta http-equiv=Content-Security-Policy content=\"script-src 'self'\"><p>x</p>")
    assert policy(page)["script-src"] == ["'self'"] and policy(page)["img-src"] == ["'self'"]


def test_xml_fields_can_be_read_and_replaced_without_breaking_the_rest():
    from agents.niche_xss.replay import xml_fields
    feed = '<?xml version="1.0"?><!DOCTYPE rss><rss v="2"><item id="7"><title>A &amp; b</title><t><![CDATA[<b>x</b>]]></t><empty/></item></rss>'
    same, found = xml_fields(feed)
    assert same == feed
    assert found == [("rss@v", "2"), ("rss/item@id", "7"), ("rss/item/title", "A & b"), ("rss/item/t", "<b>x</b>")]
    changed, _ = xml_fields(feed, lambda path, value: "<i>&" if path == "rss/item/t" else None)
    assert "<t>&lt;i&gt;&amp;</t>" in changed and "<title>A &amp; b</title>" in changed


@pytest.mark.parametrize("said, names", [
    ('{"kind":"ready","access_token":"a81f0c44d2e94b7fae10c3"}', ["access_token"]), ('{"user":{"email":"sam@corp.example"}}', ["email"]),
    ('{"kind":"ready","status_code":"success"}', []), ('{"type":"resize","height":"300"}', []),
    ("message from https://a.example/?secret=supersecret", ["secret"]), ("eyJhbGciOiJI.eyJzdWIiOiIx.sig", ["a token"]), ("hello", [])])
def test_only_private_looking_values_count_as_a_leak(said, names):
    assert private.names_in(said) == names


def test_a_copied_message_keeps_our_part_and_the_words_that_steer_the_code():
    row = {"copied": True, "shape": '{"action":"setHTML","name":"Sam Lee","token":"supersecret","html":"zqm4x<zqi>"}',
           "spec": {"leaf": {"token": "supersecret", "html": "zqm4x<zqi>"}, "raw": ""}}
    once = private.clean(row)
    assert json.loads(once["shape"]) == {"action": "setHTML", "name": private.GONE, "token": private.GONE, "html": "zqm4x<zqi>"}
    assert once["spec"]["leaf"] == {"token": private.GONE, "html": "zqm4x<zqi>"} and private.clean(once) == once


def test_the_sites_own_wording_is_one_entry_with_every_string_in_it(chromium, cli, tmp_path):
    """Thirty strings from a language file reach the same line of code: one entry, every string tried, ranked last."""
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", base + "/wording", "--out", tmp_path / "out")
        assert done.returncode in (0, 3), done.stderr
        data = json.loads((tmp_path / "out/signals.json").read_text())
        found = [s for s in data["signals"] if s["status"] == "runs"]
        assert [(s["niche"], s["title"]) for s in found] == [("wording", "the site's own wording is written as HTML")]
        assert len(found[0]["evidence"]["strings"]) == 30 and "30 strings end up like this, and we saw no gap" in done.stdout
        shown = cli("explain", found[0]["id"], "--from", tmp_path / "out").stdout
        assert "showing 20 of 30" in shown and "language file" in shown
        ran = cli("try", found[0]["id"], "--from", tmp_path / "out", "--payload", "<img src=x onerror=alert(1)>")
        assert ran.returncode == 0 and ran.stdout.startswith("RAN"), ran.stderr


def test_a_string_that_ends_differently_is_never_hidden_by_the_others(chromium, cli, tmp_path):
    """Same page, same line of code: nine strings lose their on...=, three don't."""
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", base + "/wording-mixed", "--out", tmp_path / "out")
        assert done.returncode in (0, 3), done.stderr
    found = {s["status"]: s for s in json.loads((tmp_path / "out/signals.json").read_text())["signals"]}
    ran, stopped = found["runs"], found["raw"]
    assert [name[-6:] for name in ran["evidence"]["strings"]] == ["line10", "line09", "line11"], "the one with a gap comes first"
    assert "Hi {{name}}, welcome" in ran["evidence"]["also"] and len(stopped["evidence"]["strings"]) == 9
    assert ran["id"] != stopped["id"]


@pytest.mark.parametrize("page, ends", [
    # The first string's payload stops the script, so the second one isn't drawn when both are asked at once.
    ("wording-throws", {"welcome": "runs", "currency": "cleaned"}),
    # The tip ends its own attribute, which puts the greeting's payload in the open. By itself the greeting can't run.
    ("wording-breaks", {"about": "runs", "tip": "runs", "greeting": "raw"}),
    # The payload that gets through needs focus, and a page has one.
    ("wording-focus", {"about": "runs", "tip": "runs", "greeting": "runs"}),
])
def test_a_string_is_never_judged_by_what_its_neighbours_did(chromium, cli, tmp_path, page, ends):
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", f"{base}/{page}", "--out", tmp_path / "out")
        assert done.returncode in (0, 3), done.stderr
    found = {name.rpartition(" -> ")[2]: s["status"] for s in json.loads((tmp_path / "out/signals.json").read_text())["signals"]
             if "strings" in s["evidence"] and s["status"] != "saved" for name in s["evidence"]["strings"]}
    assert found == ends


def test_an_error_the_page_catches_does_not_hide_a_string(chromium, cli, tmp_path):
    """The whole language file is saved in the browser, so every string "arrived" somewhere, and the code that draws this one never ran."""
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", base + "/wording-caught", "--out", tmp_path / "out")
        assert done.returncode in (0, 3), done.stderr
    found = {(s["niche"], s["status"]): s for s in json.loads((tmp_path / "out/signals.json").read_text())["signals"]}
    assert found["wrong-escape", "runs"]["evidence"]["strings"][0].endswith("welcome")


def test_each_string_gets_the_answer_of_its_own_cleaner(chromium, cli, tmp_path):
    """One line of code draws both. The looser cleaner lets an id through, and that is what another lead on the page needs."""
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", base + "/wording-cleaners", "--out", tmp_path / "out")
        assert done.returncode in (0, 3), done.stderr
    found = json.loads((tmp_path / "out/signals.json").read_text())["signals"]
    loose, strict = ([s for s in found if s["niche"] == "wording" and s["source"].endswith(name)][0] for name in ("loose", "strict"))
    assert {"id", "name", "href"} <= set(loose["evidence"]["survives"]["a"]) and not strict["evidence"]["survives"] and loose["id"] != strict["id"]
    [clobber] = [s for s in found if s["niche"] == "clobber"]
    assert [line.split(":")[0] for line in clobber["combines"]] == [loose["id"]]


def test_the_one_string_that_is_escaped_for_the_wrong_place_is_found(chromium, cli, tmp_path):
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", base + "/wording-escaped", "--out", tmp_path / "out")
        assert done.returncode in (0, 3), done.stderr
    found = {(s["niche"], s["status"]): s for s in json.loads((tmp_path / "out/signals.json").read_text())["signals"]}
    assert found["wrong-escape", "runs"]["source"].endswith("line06") and found["wrong-escape", "runs"]["evidence"]["payload"]


def test_a_link_that_picks_the_language_file_joins_with_its_wording(chromium, cli, tmp_path):
    with lab.serve() as (base, _server):
        done = cli("hunt", "--url", base + "/wording-picked?lang=en", "--out", tmp_path / "out")
        assert done.returncode in (0, 3), done.stderr
    found = {s["niche"]: s for s in json.loads((tmp_path / "out/signals.json").read_text())["signals"]}
    assert found["wording"]["id"] in found["path-traversal"]["combines"][0]


@pytest.mark.parametrize("key, path, wording", [
    ("page state #0", "props.pageProps._nextI18Next.initialI18nStore.en.common.title", True),
    ("GET https://app.example/locales/en/common.json", "title", True),
    ("GET https://app.example/static/locales/pt-BR.json", "title", True),
    ("GET https://app.example/api/reviews", "translations[].text", False),
    ("GET https://app.example/api/i18n", "items[].text", False),
    ("GET https://app.example/api/locale/en/reviews.json", "items[].text", False),
    ("GET https://app.example/api/i18n/en/listings/123.json", "title", False),
    ("GET https://app.example/i18n/en/listings/123.json", "title", False),
    ("GET https://app.example/locale/users/me.json", "name", False),
    ("GET https://app.example/locale/all/reviews.json", "items[].text", False),
    ("GET https://app.example/i18n/en/profile-7.json", "name", False),
    ("GET https://app.example/locales/en/common.9f8e7d6c5b.json", "title", True),
    ("GET https://app.example/locales/tenant-42/overrides.json", "title", False),
    ("POST https://app.example/locales/en/common.json", "title", False),
])
def test_only_a_language_file_counts_as_the_sites_own_wording(key, path, wording):
    """Anything else can hold a user's text, so it stays an ordinary field."""
    from agents.niche_xss.hunt import WORDING
    assert bool(WORDING.search(path) or WORDING.search(key)) is wording


@pytest.mark.parametrize("text, gap", [("Hi {{name}}", True), ("Hi {{user.name | capitalize}}", True), ("{count, plural, one {# item} other {# items}}", True), ("Hi %1$s", True),
                                       ("Hi %{name}", True), ("Hi :name, welcome", True), ("Open 9:30 to 17:00", False), ("50% off today", False), ("See https://a.example/b", False)])
def test_a_sentence_with_room_for_a_value(text, gap):
    from agents.niche_xss.hunt import GAP
    assert bool(GAP.search(text)) is gap


def test_a_verdict_outlives_the_next_version_of_a_worker():
    from agents.niche_xss.hunt import Signal
    from agents.script_leads import of_signal
    one, two = (of_signal(Signal("worker", f"worker registered with a query: https://a.example/sw.js?v={v}", "lead", "https://a.example/", "https://a.example/sw.js")) for v in ("12", "13ab"))
    assert (one.id, one.now) == (two.id, two.now)


def test_an_id_survives_a_deploy_and_tells_two_pages_apart():
    from agents.niche_xss.hunt import Signal

    def made(where, source="GET https://app.example/_next/data/aBcDeFgHiJkLmNoPqRsTu/en/x.json -> title"):
        return Signal("api-field", "", "runs", where, source, "innerHTML").id
    page = "https://app.example/index.php"
    assert made(page) == made(page, "GET https://app.example/_next/data/zYxWvUtSrQpOnMlKjIhGf/en/x.json -> title")
    assert made(page + "?page=profile") != made(page + "?page=admin")
    assert made(page + "?q=summerdeal", "?q=") == made(page + "?q=winterdeal", "?q=")
