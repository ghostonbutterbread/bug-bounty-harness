"""The request queue: pacing across proxies, 429 holds, race mode, and off-scope reminders."""

import asyncio
import http.client
import http.server
import importlib.util
import json
import os
import shutil
import socket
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
    assert args and note == "on for shop"
    assert not old.exists() and recent.exists()


# -- a real mitmdump


class Site(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):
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
