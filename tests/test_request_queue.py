"""The request queue: pacing across proxies, 429 holds, race mode, and off-scope reminders."""

import asyncio
import http.client
import http.server
import importlib.util
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills/chromium-test/scripts/request_queue.py"
spec = importlib.util.spec_from_file_location("request_queue_under_test", SCRIPT)
rq = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rq
spec.loader.exec_module(rq)

MITMDUMPS = [p for p in ("/usr/bin/mitmdump", str(Path.home() / ".local/share/uv/tools/mitmproxy/bin/mitmdump"))
             if os.access(p, os.X_OK)]


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    return rq.Store(tmp_path, clock)


HOME = [("a.example.com", "/x")]
FIVE = rq.parse_limit("default=5")


# -- limits


def test_default_matches_the_harness_default():
    from agents.rate_limiter import DEFAULT_TARGET_RPS

    assert rq.DEFAULT_RPS == DEFAULT_TARGET_RPS


def test_limit_file_reads_every_setting():
    limit = rq.parse_limit("# note\ndefault=5 # per second\nper=host\nbrowser=3\nrace=no\nkatana=2\n")
    assert (limit.rps, limit.per_host, limit.browser_rps, limit.race, limit.written) == (5, True, 3, False, True)


def test_unreadable_limit_goes_slow_and_says_so(tmp_path):
    (tmp_path / "web").mkdir()
    conf = tmp_path / "web/rate_limit.conf"
    conf.write_text("default=fast\n")
    limit, path = rq.read_limit([conf])
    assert limit.rps == rq.UNREADABLE_RPS and str(conf) in limit.problem and path == conf


def test_limit_one_folder_up_counts(tmp_path):
    (tmp_path / "rate_limit.conf").write_text("default=3\n")
    limit, _ = rq.read_limit([tmp_path / "web/rate_limit.conf", tmp_path / "rate_limit.conf"])
    assert limit.rps == 3


def test_program_config_reads_the_limit_one_folder_up(tmp_path, monkeypatch):
    import program_config

    monkeypatch.setattr(program_config, "BASE_DIR", tmp_path)
    monkeypatch.setattr(program_config, "SCOPES_DIR", tmp_path / "scopes")
    (tmp_path / "shop/web").mkdir(parents=True)
    (tmp_path / "shop/rate_limit.conf").write_text("default=5\n")
    assert program_config.ProgramConfig.load("shop").rate_limit_rps == 5


# -- pace


def test_written_limit_is_shared_and_never_bunches(tmp_path, clock):
    stores = [rq.Store(tmp_path, clock) for _ in range(3)]
    sent = []
    while clock.now < 1_000_010:
        for store in stores:
            if store.take("program:p", FIVE, HOME)[0] is not None:
                sent.append(clock.now)
        clock.now += 0.01
    busiest = max(sum(start <= t < start + 1 for t in sent) for start in sent)
    assert busiest <= 5 and len(sent) >= 45


def test_default_allows_a_page_burst_then_paces(store):
    results = [store.take("host:a", rq.Limit(), HOME)[0] for _ in range(16)]
    assert results == [0] * 15 + [None]


def test_garbled_or_future_state_waits_a_normal_turn(store, clock):
    path = store.path("k")
    path.parent.mkdir(parents=True)
    path.write_text("{broken")
    assert store.take("k", FIVE, HOME) == (0, 0.0)
    path.write_text(json.dumps({"next": clock.now + 99999}))
    assert 0 < store.take("k", FIVE, HOME)[1] <= FIVE.interval + 0.001


def test_state_that_cannot_be_written_still_paces_this_proxy(tmp_path, clock):
    blocked = tmp_path / "file"
    blocked.write_text("")
    store = rq.Store(blocked, clock)
    assert store.take("k", FIVE, HOME)[0] == 0
    assert store.take("k", FIVE, HOME)[0] is None
    assert "only paces itself" in store.degraded


# -- 429


def test_429_holds_that_area_then_sends_one_probe(store, clock):
    hold = store.hold("a.example.com", "/api")
    assert hold["seconds"] == rq.HOLD_SECONDS and hold["where"] == "a.example.com/api"
    api, other = [("a.example.com", "/api")], [("a.example.com", "/home")]
    assert store.take("k", rq.Limit(), api)[0] is None
    assert store.take("k", rq.Limit(), api + other)[0] == 1  # the rest of the site keeps going
    clock.now += rq.HOLD_SECONDS + 0.1
    assert store.take("k", rq.Limit(), api)[0] == 0
    assert store.take("k", rq.Limit(), api)[0] is None  # only one goes first
    store.answered("a.example.com", "/api")
    assert store.take("k", rq.Limit(), api)[0] == 0


def test_requests_already_out_are_not_a_second_strike_but_a_failed_probe_is(store, clock):
    store.hold("h", "/a")
    assert store.hold("h", "/a") is None
    clock.now += rq.HOLD_SECONDS + 1
    assert store.hold("h", "/a")["seconds"] == rq.HOLD_SECONDS * 2


def test_second_area_or_bot_check_holds_the_host(store):
    store.hold("h", "/a")
    assert store.hold("h", "/b")["where"] == "h"
    assert store.hold("g", "/search", whole_host=True)["where"] == "g"
    assert store.held("g", "/anything") > 0


def test_retry_after_is_followed_up_to_a_cap(store, clock):
    assert store.hold("h", "/a", 90)["seconds"] == 90
    assert store.hold("i", "/a", 86400)["seconds"] == rq.RETRY_AFTER_MAX
    assert rq.retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT", time.time()) is None
    assert rq.retry_after_seconds("soon", clock.now) is None


# -- the waiting line


def test_a_request_whose_sender_left_costs_no_turn(store):
    sent = {}

    async def go():
        real_sleep = asyncio.sleep

        async def fast(seconds):
            store.clock.now += seconds
            await real_sleep(0)

        asyncio.sleep = fast
        try:
            line = rq.Line("k", store)

            async def one(name, alive):
                await line.wait(FIVE, "h", "/", lambda: alive)
                sent[name] = store.clock.now

            await asyncio.gather(one("a", True), one("gone", False), one("b", True))
        finally:
            asyncio.sleep = real_sleep

    asyncio.run(go())
    assert sent["b"] - sent["a"] == pytest.approx(FIVE.interval, abs=0.02)


def test_what_the_agent_asked_for_goes_ahead_of_a_pages_own_requests(tmp_path):
    fast = rq.parse_limit("default=200\n")
    sent = []

    async def go():
        line = rq.Line("k", rq.Store(tmp_path))

        async def one(name, chosen):
            await line.wait(fast, "h", "/", lambda: True, chosen)
            sent.append(name)

        tiles = [asyncio.ensure_future(one("tile", False)) for _ in range(20)]
        await asyncio.sleep(0)
        await asyncio.gather(one("page", True), *tiles)

    asyncio.run(go())
    assert "page" in sent[:3] and len(sent) == 21


# -- whose limit applies


def queue_for(shared, conf=None, **lane):
    if conf:
        (shared / "web_bounty/shop/web/rate_limit.conf").write_text(conf)
    args, _ = rq.register_lane("L", **{"program": "shop", "kind": "tools", **lane})
    queue = rq.RequestQueue()
    queue.start(Path(args[-1].partition("=")[2]))
    assert queue.failed is None, queue.failed
    return queue


def test_proxy_without_a_program_uses_the_limit_of_the_program_that_owns_the_host(shared):
    (shared / "scopes/other").mkdir()
    (shared / "scopes/other/in-scope.txt").write_text("www.shop.example.com\n")
    (shared / "web_bounty/other").mkdir()
    (shared / "web_bounty/other/rate_limit.conf").write_text("default=2\n")
    queue = queue_for(shared, "default=5\n", program=None, run_id="d30-says-nothing")
    assert queue.lane["program"] is None
    assert queue._line_for("app.shop.example.com", True, False)[0] == "program:shop"
    key, limit = queue._line_for("www.shop.example.com", True, False)
    assert (key, limit.rps) == ("program:other", 2)  # two programs list it: the lower limit counts
    assert queue._line_for("nobody.example.net", True, False) == ("host:nobody.example.net", rq.Limit())


@pytest.mark.parametrize("typed", ["shop", "Shop", "SHOP"])
def test_program_name_is_matched_to_its_folder(shared, typed):
    queue = queue_for(shared, "default=5\n", program=typed)
    assert queue.lane["program"] == "shop" and queue.limit.rps == 5


def test_browser_budget_follows_the_request_not_the_proxy(shared):
    queue = queue_for(shared, "default=1\nbrowser=10\n")
    chrome = {"sec-fetch-mode": "cors", "user-agent": "Mozilla/5.0"}
    for kind in ("tools", "browser"):
        assert queue._line_for("a.shop.example.com", True, rq.from_a_browser(chrome, kind))[1].rps == 10
        assert queue._line_for("a.shop.example.com", True, rq.from_a_browser({"user-agent": "curl/8"}, kind))[1].rps == 1


def write_policy(shared, text, program="shop"):
    (shared / f"scopes/{program}/program-policy.md").write_text(text)


@pytest.mark.parametrize("text, rate, per_host", [
    ("max. 5 requests /sec ", 5, False),
    ("Limit automated testing to a combined maximum of **two requests per second** across all assets.", 2, False),
    ("Please keep requests limited to one request per second. ", 1, False),
    ("- keep requests to 10 per second or lower to prevent impact.", 10, False),
    ("do not exceed our rate limits of 10,000 requests per hour.", 10000 / 3600, False),
    ("Keep scanners at or below 3 req/s per host", 3, True),
    ("max 5 requests/second\nFor the API keep to a maximum of 2 requests/second", 2, False),
    ("a maximum of 100 requests per second, per unique endpoint", None, None),  # allows more than we ever send
    ("The fact that you can make 50 Requests per minute does not mean we won't block you", None, None),
    ("Out of scope: temporarily exceeding the API requests-per-minute limit", None, None),
    ("Report a second issue per request", None, None),
])
def test_published_limit_is_read_from_the_programs_own_words(shared, text, rate, per_host):
    from program_config import published_limit

    write_policy(shared, "# Policy\n\n" + text)
    found = published_limit("shop", shared / "scopes")
    assert (found is None) if rate is None else (found[0] == pytest.approx(rate) and found[1] is per_host)


def test_published_limit_is_written_down_when_a_proxy_starts(shared, capsys):
    write_policy(shared, "intro\nmax. 2 requests /sec\n")
    (shared / "scopes/shop/testing-policy.md").write_text("Start signed-in work at 1 rps.\n")  # our pace, not their limit
    conf = shared / "web_bounty/shop/web/rate_limit.conf"
    queue = queue_for(shared)
    assert queue.limit.rps == 2 and 'program-policy.md line 2: "max. 2 requests /sec"' in conf.read_text()
    assert rq.main(["limit", "--program", "shop"]) == 0 and "2 a second in total" in capsys.readouterr().out


def test_a_limit_someone_set_is_never_replaced(shared):
    write_policy(shared, "max. 2 requests /sec\n")
    one_up = shared / "web_bounty/shop/rate_limit.conf"
    one_up.write_text("default=4\n")
    assert queue_for(shared).limit.rps == 4
    assert one_up.read_text() == "default=4\n" and not (shared / "web_bounty/shop/web/rate_limit.conf").exists()


def test_recon_sees_a_limit_saved_one_folder_up(shared, monkeypatch):
    from agents.recon import bus

    monkeypatch.setattr(bus, "SHARED_BASE", shared / "web_bounty")
    (shared / "web_bounty/shop/rate_limit.conf").write_text("default=2\n")
    assert bus.published_rps("shop") == 2


def test_pulling_scope_saves_the_limit_and_warns_when_ours_is_higher(shared, capsys):
    from agents import scope_puller

    write_policy(shared, "max. 2 requests /sec\n")
    scope_puller.report_published_limit("shop", shared / "scopes")
    assert "saved from the program's rules" in capsys.readouterr().out
    (shared / "web_bounty/shop/web/rate_limit.conf").write_text("default=9\n")
    scope_puller.report_published_limit("shop", shared / "scopes")
    assert "lower than" in capsys.readouterr().out


def test_a_browser_on_a_proxy_outside_the_queue_is_told(shared):
    assert rq.proxy_note(1).startswith("off: this proxy isn't on the request queue")


# -- scope and notices


@pytest.mark.parametrize("headers, chosen", [
    ({"sec-fetch-dest": "document", "user-agent": "Mozilla/5.0"}, True),
    ({"sec-fetch-dest": "script", "user-agent": "Mozilla/5.0"}, False),
    ({"sec-fetch-dest": "empty", "user-agent": "Mozilla/5.0"}, False),
    ({"user-agent": "Mozilla/5.0", "accept": "*/*"}, False),  # Chrome's own background traffic
    ({"user-agent": "Mozilla/5.0", "accept": "text/html,*/*"}, True),
    ({"user-agent": "curl/8"}, True),
])
def test_only_what_the_agent_opened_earns_a_reminder(headers, chosen):
    assert rq.agent_chose_this(headers) is chosen


@pytest.mark.parametrize("text, expected", [
    ("bunny-xss-flourish-stored-2026", "flourish"),
    ("bunny-d30esc sumsub two-company test", "sumsub-mbb-og"),
    ("cockpit-ai1-visitor", None),
    ("canva and flourish together", None),
])
def test_program_guessed_from_the_run_name(text, expected):
    assert rq.guess_program(text, ["flourish", "sumsub-mbb-og", "canva", "canva-exe"]) == expected


def test_notices_reach_the_owner_twice_and_nobody_else(tmp_path, monkeypatch):
    monkeypatch.setenv(rq.DIR_ENV, str(tmp_path))
    store = rq.Store(tmp_path)
    mine = sorted(rq._my_ancestors())[0]
    store.append(tmp_path / "notices" / f"{mine}.jsonl", {"text": "for me", "agent_id": "a"})
    store.append(tmp_path / "notices" / "999999999-1.jsonl", {"text": "not for me"})
    store.append(tmp_path / "notices" / "lane-x.jsonl", {"text": "by run", "run_id": "run-7"})
    assert rq.pending_notices(["agents/x.py"]) == ["[a] for me"]
    assert not (tmp_path / "notices/999999999-1.jsonl").exists()  # its agent is gone
    assert set(rq.pending_notices(["--run-id", "run-7"])) == {"[a] for me", "[None] by run"}
    assert rq.pending_notices(["agents/x.py"]) == []


def test_bbh_prints_a_notice_and_still_runs_the_command(tmp_path):
    env = {**os.environ, "BBH_QUEUE_DIR": str(tmp_path)}
    me = Path(f"/proc/{os.getpid()}/stat").read_text()
    start = me[me.rindex(")") + 2:].split()[19]
    rq.Store(tmp_path).append(tmp_path / "notices" / f"{os.getpid()}-{start}.jsonl", {"text": "You're off scope", "agent_id": "a"})
    done = subprocess.run([sys.executable, str(ROOT / "scripts/bbh.py"), "agents/rate_limiter.py", "--help"],
                          capture_output=True, text=True, env=env, timeout=60)
    assert done.returncode == 0 and "usage" in done.stdout
    assert "bbh notice: [a] You're off scope" in done.stderr


# -- commands


@pytest.fixture
def shared(tmp_path, monkeypatch):
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "Shared"))
    monkeypatch.setenv(rq.DIR_ENV, str(tmp_path / "queue"))
    (tmp_path / "Shared/web_bounty/shop/web").mkdir(parents=True)
    (tmp_path / "Shared/scopes/shop").mkdir(parents=True)
    (tmp_path / "Shared/scopes/shop/in-scope.txt").write_text("*.shop.example.com\n")
    return tmp_path / "Shared"


def test_limit_command_sets_and_keeps_the_rest_of_the_file(shared, capsys):
    conf = shared / "web_bounty/shop/rate_limit.conf"
    conf.write_text("# why: the program says so\ndefault=9\nkatana=2\n")
    assert rq.main(["limit", "--program", "shop", "--rps", "5", "--race", "no"]) == 0
    assert conf.read_text() == "# why: the program says so\ndefault=5\nkatana=2\nrace=no\n"
    assert "5 a second in total" in capsys.readouterr().out


@pytest.mark.parametrize("command", [
    [str(SCRIPT), "limit", "--program", "shop", "--rps", "4"],
    [str(ROOT / "scripts/bbh.py"), str(SCRIPT.relative_to(ROOT)), "limit", "--program", "shop", "--rps", "4"],
    [str(ROOT / "scripts/safety_incident.py"), "retry", "--dry-run"],
])
def test_commands_run_from_any_folder(command, shared, tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    done = subprocess.run([sys.executable, *command], capture_output=True, text=True, cwd=tmp_path, env=env, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "4 a second in total" in done.stdout or "0 alerts never arrived" in done.stdout


def test_limit_command_refuses_a_misspelled_program(shared, capsys):
    assert rq.main(["limit", "--program", "shpo", "--rps", "5"]) == 2
    assert "check the name" in capsys.readouterr().err


def test_limit_command_refuses_zero(shared, capsys):
    assert rq.main(["limit", "--program", "shop", "--rps", "0"]) == 1
    assert not (shared / "web_bounty/shop/web/rate_limit.conf").exists()


def test_register_failure_leaves_the_proxy_usable_and_says_so(monkeypatch, shared, tmp_path):
    blocked = tmp_path / "blocked"
    blocked.write_text("")
    monkeypatch.setenv(rq.DIR_ENV, str(blocked))
    args, note = rq.register_lane("L", program="shop", kind="tools")
    assert args == [] and "not paced" in note


def test_starting_a_proxy_clears_files_from_old_runs_only(shared, tmp_path):
    lanes = tmp_path / "queue/lanes"
    lanes.mkdir(parents=True)
    old, recent = lanes / "old.json", lanes / "recent.json"
    for path, days in ((old, rq.KEEP_DAYS + 1), (recent, 1)):
        path.write_text("{}")
        os.utime(path, (time.time() - days * 86400,) * 2)
    args, note = rq.register_lane("L", program="shop", kind="tools")
    assert args and note == "on for shop: no limit written down, so 15 a second per host"
    assert not old.exists() and recent.exists()


# -- a real mitmdump


class Site(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
        if (self.headers["Host"] or "").endswith(".com"):  # some desktop tools look at every new local port
            Site.seen.append((time.time(), self.headers["Host"], self.path))
        status = 429 if self.path.startswith("/limited") else 200
        self.send_response(status)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(params=MITMDUMPS, ids=["system", "uv"][:len(MITMDUMPS)])
def proxy(request, shared, tmp_path):
    """Starts proxies on one shared queue; every hostname lands on the local site."""
    Site.seen = []
    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    redirect = tmp_path / "to_site.py"
    redirect.write_text(f"def server_connect(data):\n    data.server.address = ('127.0.0.1', {site.server_port})\n")
    running = []

    def start(lane, kind="tools", program="shop"):
        args, note = rq.register_lane(lane, program=program, kind=kind, agent_id="tester", run_id="run-1")
        assert note.startswith("on"), note
        port, flows = free_port(), tmp_path / f"{lane}.flows"
        log = open(tmp_path / f"{lane}.log", "wb")
        process = subprocess.Popen(
            [request.param, "--listen-host", "127.0.0.1", "--listen-port", str(port), "--set", f"confdir={tmp_path}/conf",
             "--set", "flow_detail=0", *args, "-s", str(redirect), "-w", str(flows)],
            stdout=log, stderr=log, env={**os.environ, "PYTHONNOUSERSITE": "1"})
        running.append(process)
        live = rq.lane_file(rq.state_dir(), lane, "live")
        deadline = time.time() + 40
        while time.time() < deadline:
            with socket.socket() as s:
                if live.exists() and s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            assert process.poll() is None, (tmp_path / f"{lane}.log").read_text()
            time.sleep(0.1)
        status = json.loads(live.read_text())
        assert status["queue"] == "on" and status["scope"] == "ok", status
        return port, flows, process

    yield start
    for process in running:
        process.terminate()
        process.wait(10)
    site.shutdown()


def fetch(port, url, timeout=30, **headers):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    connection.request("GET", url, headers={"Host": url.split("/")[2], **headers})
    response = connection.getresponse()
    response.read()
    return response


def test_two_real_proxies_share_one_limit_and_race_mode_skips_it(proxy, shared, capsys):
    (shared / "web_bounty/shop/web/rate_limit.conf").write_text("default=5\n")
    first, _, _ = proxy("one")
    second, _, _ = proxy("two")
    threads = [threading.Thread(target=fetch, args=(port, f"http://www.shop.example.com/p{i}"))
               for i in range(6) for port in (first, second)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    times = sorted(t for t, _, _ in Site.seen)
    assert len(times) == 12
    assert times[-1] - times[0] >= 11 * 0.2 * 0.9  # one at a time across both, not two lines of six

    page = [threading.Thread(target=fetch, args=(first, f"http://www.shop.example.com/{i}.png"),
                             kwargs={"Sec-Fetch-Dest": "image"}) for i in range(10)]
    copies = [threading.Thread(target=fetch, args=(first, "http://www.shop.example.com/redeem")) for _ in range(6)]
    Site.seen = []
    [t.start() for t in page + copies]
    [t.join() for t in page + copies]
    images = sorted(t for t, _, p in Site.seen if p.endswith(".png"))
    assert len(images) == 10 and images[-1] - images[0] < 1.0  # what a page loads by itself doesn't wait
    assert [r for r in rq._rows(rq.lane_file(rq.state_dir(), "one", "history")) if "it proved nothing" in r["text"]]

    assert rq.main(["race", "--lane", "one", "--seconds", "20", "--reason", "test"]) == 0
    Site.seen = []
    burst = [threading.Thread(target=fetch, args=(first, "http://www.shop.example.com/redeem")) for _ in range(10)]
    [t.start() for t in burst]
    [t.join() for t in burst]
    times = sorted(t for t, _, _ in Site.seen)
    assert len(times) == 10 and times[-1] - times[0] < 1.0

    rq.main(["limit", "--program", "shop", "--race", "no"])
    assert rq.main(["race", "--lane", "two", "--reason", "test"]) == 1
    assert "doesn't allow race" in capsys.readouterr().err


def test_real_proxy_reminds_holds_and_drops_the_abandoned(proxy, shared):
    port, flows, process = proxy("solo")
    away = fetch(port, "http://cdn.other-example.com/jsonp")
    assert away.status == 200 and not [h for h in away.headers if h.lower().startswith("x-bbh")]
    assert fetch(port, "http://www.shop.example.com/").status == 200

    assert fetch(port, "http://www.shop.example.com/limited/a").status == 429
    with pytest.raises((TimeoutError, socket.timeout)):
        fetch(port, "http://www.shop.example.com/limited/b", timeout=1)  # held, then the script gives up
    assert fetch(port, "http://www.shop.example.com/fine").status == 200
    # End the hold early: the request nobody waits for any more must not go out.
    held = rq.Store(rq.state_dir()).path("hold:www.shop.example.com")
    held.write_text("{}")
    time.sleep(2.5)
    assert not [p for _, _, p in Site.seen if p == "/limited/b"]

    summary = rq.lane_summary("solo")
    assert summary == {"off_scope_hosts": ["cdn.other-example.com"], "holds_after_429": 1, "never_sent": 1}
    notices = " ".join(r["text"] for f in (rq.state_dir() / "notices").iterdir() for r in rq._rows(f))
    assert "carry on" in notices and "holding it for 30s" in notices and "never reached the site" in notices
    process.terminate()
    process.wait(10)
    assert b"x-bbh" not in flows.read_bytes()  # the capture is evidence: nothing of ours in it


ANSWER = """
import time
from mitmproxy import http
class Site:
    def request(self, flow):
        open({log!r}, "a").write(flow.request.path + "\\n")
        flow.response = http.Response.make(200, b"ok")
addons = [Site()]
"""


@pytest.mark.parametrize("mitmdump", MITMDUMPS)
def test_requests_a_browser_cancels_use_no_turns(mitmdump, shared, tmp_path):
    """HTTP/2 cancels one request and keeps the connection, so a closed connection isn't the only sign."""
    h2_config, h2_connection, h2_events = (pytest.importorskip(f"h2.{name}") for name in ("config", "connection", "events"))
    (shared / "web_bounty/shop/web/rate_limit.conf").write_text("default=5\n")
    seen, site_port, port = tmp_path / "seen", free_port(), free_port()
    (tmp_path / "answer.py").write_text(ANSWER.format(log=str(seen)))
    (tmp_path / "to_site.py").write_text(f"def server_connect(data):\n    data.server.address = ('127.0.0.1', {site_port})\n")
    queue_args, _ = rq.register_lane("h2", program="shop", kind="browser")
    common = [mitmdump, "--listen-host", "127.0.0.1", "--set", f"confdir={tmp_path}/conf", "--set", "ssl_insecure=true"]
    running = [subprocess.Popen([*common, *extra], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={**os.environ, "PYTHONNOUSERSITE": "1"}) for extra in (
        ["--listen-port", str(site_port), "--mode", "reverse:https://127.0.0.1:1", "--set", "connection_strategy=lazy",
         "-s", str(tmp_path / "answer.py")],
        ["--listen-port", str(port), *queue_args, "-s", str(tmp_path / "to_site.py")])]
    try:
        deadline = time.time() + 40
        for wanted in (site_port, port):
            while socket.socket().connect_ex(("127.0.0.1", wanted)) and time.time() < deadline:
                time.sleep(0.1)
        raw = socket.create_connection(("127.0.0.1", port), 20)
        raw.sendall(b"CONNECT www.shop.example.com:443 HTTP/1.1\r\nHost: www.shop.example.com:443\r\n\r\n")
        assert b" 200 " in raw.recv(4096)
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.set_alpn_protocols(["h2"])
        wire = context.wrap_socket(raw, server_hostname="www.shop.example.com")
        assert wire.selected_alpn_protocol() == "h2"
        client = h2_connection.H2Connection(h2_config.H2Configuration(client_side=True))
        client.initiate_connection()

        def ask(path):
            stream = client.get_next_available_stream_id()
            client.send_headers(stream, [(":method", "GET"), (":path", path), (":scheme", "https"),
                                         (":authority", "www.shop.example.com")], end_stream=True)
            wire.sendall(client.data_to_send())
            return stream

        def wait_for(stream):
            while True:
                done = [e for e in client.receive_data(wire.recv(65536)) if isinstance(e, h2_events.StreamEnded)]
                wire.sendall(client.data_to_send())
                if any(e.stream_id == stream for e in done):
                    return

        wait_for(ask("/first"))
        dropped = [ask(f"/dropped{i}") for i in range(20)]  # four seconds of turns
        time.sleep(0.5)  # a cancel that lands in the same read as its request is lost inside mitmproxy
        for stream in dropped:
            client.reset_stream(stream, 8)
        wire.sendall(client.data_to_send())
        started = time.time()
        wait_for(ask("/after"))
        assert time.time() - started < 1.5
        assert sum(path.startswith("/dropped") for path in seen.read_text().split()) <= 4
        wire.close()
    finally:
        for process in running:
            process.terminate()
            process.wait(10)


@pytest.mark.parametrize("mitmdump", MITMDUMPS)
def test_real_proxy_still_starts_when_the_queue_is_broken(mitmdump, tmp_path):
    shutil.copy(SCRIPT.with_name("request_queue_addon.py"), tmp_path)
    (tmp_path / "request_queue.py").write_text("raise RuntimeError('broken on purpose')\n")
    lane, port = tmp_path / "lane.json", free_port()
    lane.write_text("{}")
    process = subprocess.Popen(
        [mitmdump, "--listen-host", "127.0.0.1", "--listen-port", str(port), "--set", f"confdir={tmp_path}/conf",
         "-s", str(tmp_path / "request_queue_addon.py"), "--set", f"bbh_queue_lane={lane}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={**os.environ, "PYTHONNOUSERSITE": "1"})
    try:
        deadline = time.time() + 40
        up = False
        while not up and time.time() < deadline and process.poll() is None:
            with socket.socket() as s:
                up = s.connect_ex(("127.0.0.1", port)) == 0
            time.sleep(0.1)
        assert up
        assert "broken on purpose" in json.loads((tmp_path / "lane.live").read_text())["queue"]
    finally:
        process.terminate()
        process.wait(10)


def test_a_missing_mitmdump_is_not_a_silent_pass():
    if shutil.which("mitmdump") and not MITMDUMPS:
        pytest.fail("mitmdump is installed somewhere these tests don't look")


# -- a cap per day


@pytest.mark.parametrize("text, cap", [
    ("Limit of 10,000 total requests per day.", 10000),
    ("Rate limit: max 500 requests/day", 500),
    ("Our API serves 2,000,000 requests per day.", None),
    ("You may submit 5 reports per day at most.", None),
])
def test_published_daily_cap_is_read_and_written_down(shared, text, cap):
    from program_config import published_day_cap, save_published_limit

    (shared / "scopes/queuelab").mkdir(parents=True, exist_ok=True)
    (shared / "scopes/queuelab/program-policy.md").write_text(text + "\n")
    found = published_day_cap("queuelab", shared / "scopes")
    assert (found and found[0]) == cap
    path = save_published_limit("queuelab", shared, shared / "scopes")
    assert (path is None) == (cap is None)
    if path:
        assert rq.parse_limit(path.read_text()).per_day == cap and [p.name for p in path.parent.iterdir()] == ["rate_limit.conf"]


def test_pulling_scope_mentions_a_daily_cap_our_file_lacks(shared, capsys):
    from agents.scope_puller import report_published_limit

    (shared / "scopes/shop/program-policy.md").write_text("Limit of 900 total requests per day.\n")
    conf = shared / "web_bounty/shop/web/rate_limit.conf"
    conf.write_text("default=5\n")
    report_published_limit("shop", shared / "scopes")
    assert "allow 900 requests a day" in capsys.readouterr().out
    conf.write_text("day=900\n")
    (shared / "scopes/shop/program-policy.md").write_text("Limit of 900 total requests per day.\nmax. 2 requests /sec\n")
    report_published_limit("shop", shared / "scopes")
    out = capsys.readouterr().out
    assert "state 2 requests a second" in out and "a day" not in out


def test_the_day_starts_over_at_midnight_utc(store, clock):
    assert [store.spend_day("p") for _ in range(3)] == [1, 2, 3]
    assert store.spend_day("p", -1) == 2
    clock.now += 86400
    assert store.spend_day("p") == 1


def test_a_proxy_stops_at_the_daily_cap_even_without_a_readable_scope(tmp_path, monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(rq, "proxy_stream", lambda flow: None)  # no real proxy here

    conf = tmp_path / "rate_limit.conf"
    conf.write_text("day=2\n")
    lane = tmp_path / "lane.json"
    lane.write_text(json.dumps({"lane": "l", "program": "p", "owner": "me", "state_dir": str(tmp_path / "q"), "repo": str(ROOT), "limit_files": [str(conf)]}))
    queue, killed = rq.RequestQueue(), []
    queue.start(lane)
    for i in range(4):
        request = SimpleNamespace(pretty_host="www.p.example", pretty_url=f"https://www.p.example/{i}", path=f"/{i}", method="GET", headers={},
                                  raw_content=b"", timestamp_start=0, timestamp_end=0)
        flow = SimpleNamespace(request=request, response=None, client_conn=SimpleNamespace(connected=True), metadata={}, killable=True,
                               kill=lambda i=i: killed.append(i))
        asyncio.run(queue.request(flow))
    assert queue.failed is None and killed == [2, 3]
    assert "used up" in (tmp_path / "q/notices/me.jsonl").read_text()
