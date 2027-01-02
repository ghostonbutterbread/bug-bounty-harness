"""Scripts and `bbh curl` take turns in the same queue as the task proxies."""

import importlib.util
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/pace_requests.py"
HOST = "www.pacelab.example"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A saved program, its own queue state, and this checkout's pacing instead of the installed one."""
    scope = tmp_path / "scopes/pacelab"
    scope.mkdir(parents=True)
    (scope / "in-scope.txt").write_text("*.pacelab.example\n")
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path))
    monkeypatch.setenv("BBH_QUEUE_DIR", str(tmp_path / "queue"))
    monkeypatch.delenv("BBH_RACE", raising=False)
    monkeypatch.delenv("BBH_REQUEST_QUEUE", raising=False)
    return tmp_path


def conf(lab, text):
    path = lab / "web_bounty/pacelab/web/rate_limit.conf"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture
def pace(lab):
    spec = importlib.util.spec_from_file_location("pace_requests_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    yield module
    sys.modules.pop("bbh_request_queue_for_scripts", None)


def turn(pace, path="/", host=HOST, proxy=(None, None)):
    """Ask for one turn without sleeping; how long it would have waited first, or 0."""
    return next(pace._ask("GET", host, path, proxy), 0)


@pytest.fixture
def site():
    arrived = []

    class Site(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/":  # some desktop tools look at every new local port
                arrived.append((time.monotonic(), self.path))
            self.send_response(429 if "limited" in self.path else 200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1], arrived
    server.shutdown()
    server.server_close()


LIBRARIES = """
import asyncio, importlib.util, os, socket, sys
real = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: real("127.0.0.1" if "pacelab" in str(host) else host, *a, **k)
del os.environ["BBH_REQUEST_QUEUE"]  # kept the installed copy out; this checkout's is the one under test
spec = importlib.util.spec_from_file_location("bbh_pace_requests", sys.argv[1])
module = importlib.util.module_from_spec(spec); sys.modules[spec.name] = module; spec.loader.exec_module(module)
module.install(); module.install()
import httpx, requests, urllib.request
url = sys.argv[2]
with requests.Session() as s: s.trust_env = False; [s.get(f"{url}/requests{i}") for i in range(3)]
with httpx.Client(trust_env=False) as c: [c.get(f"{url}/httpx{i}") for i in range(3)]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({})); [opener.open(f"{url}/urllib{i}").read() for i in range(3)]
async def main():
    async with httpx.AsyncClient(trust_env=False) as c: await asyncio.gather(*[c.get(f"{url}/async{i}") for i in range(3)])
asyncio.run(main())
"""


def test_every_library_a_script_uses_shares_the_programs_limit(lab, site):
    port, arrived = site
    conf(lab, "default=20\n")
    done = subprocess.run([sys.executable, "-c", LIBRARIES, str(SCRIPT), f"http://{HOST}:{port}"], capture_output=True, text=True,
                          env={**os.environ, "BBH_REQUEST_QUEUE": "off"}, timeout=60)
    assert done.returncode == 0, done.stderr
    assert sorted({p.strip("/0123456789") for _, p in arrived}) == ["async", "httpx", "requests", "urllib"] and len(arrived) == 12
    # 12 turns at 20 a second can't take less than 11 gaps of 50 ms, whichever library sent them
    assert arrived[-1][0] - arrived[0][0] > 11 * 0.05 * 0.95


def test_a_limit_nobody_wrote_down_counts_from_a_scripts_first_request(lab, pace):
    (lab / "scopes/pacelab/program-policy.md").write_text("max. 2 requests /sec\n")
    assert turn(pace) == 0 and turn(pace, "/next") > 0.3
    assert "default=2" in (lab / "web_bounty/pacelab/web/rate_limit.conf").read_text()


def test_our_own_proxy_already_waits_but_someone_elses_does_not(lab, pace, monkeypatch):
    conf(lab, "default=0.1\n")
    turn(pace)
    monkeypatch.setattr(pace._pacer.rq, "proxy_note", lambda port: "on" if port == 9001 else "off: started by hand")
    assert turn(pace, proxy=("127.0.0.1", 9001)) == 0
    assert turn(pace, proxy=("127.0.0.1", 9002)) > 0.5
    assert turn(pace, proxy=("proxy.elsewhere.example", 9001)) > 0.5


def test_local_hosts_never_wait(lab, pace):
    assert all(turn(pace, host=h) == 0 for h in ("127.0.0.1", "localhost") * 30)


def test_a_used_up_day_sends_nothing_and_is_loud(lab, pace, capsys):
    (lab / "scopes/pacelab/program-policy.md").write_text("Limit of 3 total requests per day.\n")
    for i in range(3):
        turn(pace, f"/{i}")
    with pytest.raises(pace.DayCapReached, match="used up"):
        turn(pace, "/4")
    assert isinstance(pace.DayCapReached("x"), OSError)  # libraries report it as a failed request
    assert "allows 3 requests a day" in capsys.readouterr().err


def test_race_mode_skips_the_line_unless_the_program_bars_it(lab, pace, monkeypatch, capsys):
    conf(lab, "default=0.1\n")
    monkeypatch.setenv("BBH_RACE", "double redeem")
    assert all(turn(pace) == 0 for _ in range(20))
    monkeypatch.setattr(pace._pacer.rq, "RACE_MAX", -1)
    assert turn(pace) == 0 and turn(pace) > 0.5 and "race mode ended" in capsys.readouterr().err
    conf(lab, "default=0.1\nrace=no\n")
    pace._pacer.rules.limit_read = 0
    monkeypatch.setenv("BBH_RACE", "another one")
    assert turn(pace) > 0.5 and "doesn't allow race" in capsys.readouterr().err


def test_copies_of_one_request_in_line_say_it_was_no_race(lab, pace, capsys):
    conf(lab, "default=0.1\n")
    waiting = [pace._ask("GET", HOST, "/redeem") for _ in range(6)]
    [next(w, None) for w in waiting]
    assert "it proved nothing" in capsys.readouterr().err


def test_a_429_holds_that_part_of_the_site(lab, pace, capsys):
    turn(pace, "/api/a")
    pace._note(HOST, "/api/a", 429, "9")
    assert turn(pace, "/api/b") > 0.5 and turn(pace, "/other") == 0
    assert "answered 429" in capsys.readouterr().err


def test_a_script_that_stops_waiting_is_told_and_gets_its_day_back(lab, pace, capsys):
    conf(lab, "default=0.1\nday=50\n")
    turn(pace, "/a")
    waiting = pace._ask("GET", HOST, "/b")
    next(waiting)
    waiting.close()
    assert "never reached the site" in capsys.readouterr().err
    assert pace._pacer.rules.store.spend_day("pacelab") == 2


def test_idle_hosts_leave_no_files_behind(lab, pace):
    for host in ("one.elsewhere.example", "two.elsewhere.example"):
        turn(pace, host=host)
    first = next((lab / "queue/state").glob("host_one*"))
    os.utime(first, (time.time() - 900,) * 2)
    pace._pacer.tidied = -1e9
    turn(pace)
    assert [p.name.split(".")[0] for p in (lab / "queue/state").glob("host_*.elsewhere*")] == ["host_two"]


def test_requests_waits_before_it_picks_a_connection(lab, pace, site, monkeypatch):
    """A site closes idle connections, so one must not be held through a long wait."""
    import urllib3.connectionpool as real

    port, arrived = site
    order = []

    class Pool(real.HTTPConnectionPool):
        def _get_conn(self, timeout=None):
            order.append("connection")
            return super()._get_conn(timeout)

    monkeypatch.setattr(pace, "take_turn", lambda method, host, path, proxy: order.append((method, host, path, proxy)))
    monkeypatch.setattr(Pool, "urlopen", real.HTTPConnectionPool.__dict__["urlopen"], raising=False)
    pace._hook_urllib3(type("module", (), {"HTTPConnectionPool": Pool}))
    with Pool("127.0.0.1", port) as pool:
        assert pool.request("GET", "/x").status == 200
    assert order[0] == ("GET", "127.0.0.1", "/x", (None, None)) and order[1] == "connection" and len(arrived) == 1


def test_a_library_that_sends_another_way_still_imports(lab):
    code = f"""
import importlib.util, os, sys
del os.environ["BBH_REQUEST_QUEUE"]
spec = importlib.util.spec_from_file_location("p", {str(SCRIPT)!r}); p = importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
p._HOOKS["urllib3.connectionpool"] = lambda module: module.NoSuchPool
p.install()
import urllib3.connectionpool; print("imported")
"""
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env={**os.environ, "BBH_REQUEST_QUEUE": "off"})
    assert done.stdout == "imported\n" and "can't be paced" in done.stderr


def test_trouble_with_the_queue_never_stops_a_request_and_says_so(lab, pace, monkeypatch, capsys):
    turn(pace)
    monkeypatch.setattr(pace._pacer.rules, "_program_and_limit", lambda *a: 1 / 0)
    assert turn(pace) == 0 and turn(pace) == 0
    assert capsys.readouterr().err.count("wasn't paced: ZeroDivisionError") == 1


def test_a_queue_that_cannot_start_says_so_once(lab, pace, monkeypatch, capsys):
    monkeypatch.setattr(pace, "Pacer", lambda: 1 / 0)
    assert turn(pace) == 0 and turn(pace) == 0
    assert capsys.readouterr().err.count("this script's requests aren't paced") == 1


def test_the_environments_startup_file_turns_it_on(lab):
    code = f"import runpy; runpy.run_path({str(ROOT / 'scripts/memory_limit.py')!r})['start'](); import http.client as c; print(c.HTTPConnection.putrequest.__qualname__)"
    done = subprocess.run([sys.executable, "-S", "-c", code], capture_output=True, text=True, env={**os.environ})
    assert "_hook_http_client" in done.stdout, done.stderr
    done = subprocess.run([sys.executable, "-S", "-c", code], capture_output=True, text=True, env={**os.environ, "BBH_REQUEST_QUEUE": "off"})
    assert "_hook" not in done.stdout


@pytest.mark.parametrize("args, sends, paced", [
    (["-sk", "https://www.pacelab.example/a"], ["-sk", "https://www.pacelab.example/a"], 1),
    (["-e", "https://ref.example/", "-d", "http://x.example", "https://www.pacelab.example/a"], None, 1),
    (["https://www.pacelab.example/a", "https://www.pacelab.example/b"], ["--rate", "18000/h", "https://www.pacelab.example/a", "https://www.pacelab.example/b"], 2),
    (["https://www.pacelab.example/[1-9]"], ["--rate", "18000/h", "https://www.pacelab.example/[1-9]"], 1),
])
def test_bbh_curl_waits_then_is_just_curl(lab, pace, monkeypatch, args, sends, paced):
    conf(lab, "default=5\n")
    asked, ran = [], []
    real = pace._ask
    monkeypatch.setattr(pace, "_ask", lambda method, host, *rest: (asked.append(host), real(method, host, *rest))[1])
    monkeypatch.setattr(os, "execvp", lambda name, argv: ran.append(argv))
    pace.curl(args)
    assert ran == [["curl", *(sends or args)]] and asked == [HOST] * paced


def test_bbh_curl_says_when_it_cannot_pace_or_start(lab, pace, monkeypatch, capsys):
    monkeypatch.setenv("PATH", str(lab))
    assert pace.curl(["www.pacelab.example"]) == 127
    err = capsys.readouterr().err
    assert "isn't paced" in err and "couldn't start curl" in err


def test_bbh_hands_curl_to_the_queue(lab):
    (lab / "curl").write_text("#!/bin/sh\necho ran \"$@\"\n")
    (lab / "curl").chmod(0o755)
    done = subprocess.run([sys.executable, str(ROOT / "scripts/bbh.py"), "curl", "-s", f"http://{HOST}/"], capture_output=True, text=True,
                          env={**os.environ, "PATH": f"{lab}:{os.environ['PATH']}", "BBH_SKIP_DEP_CHECK": "1"})
    assert done.stdout == f"ran -s http://{HOST}/\n", done.stderr
    assert list((lab / "queue/state").iterdir())


def test_which_limit_applies_to_a_url(lab):
    conf(lab, "default=5\nday=100\n")
    done = subprocess.run([sys.executable, str(SCRIPT), f"https://{HOST}/x"], capture_output=True, text=True, env={**os.environ})
    assert done.stdout == f"{HOST}: pacelab, 5 a second in total; at most 100 a day\n", done.stderr


def test_the_pace_command_keeps_the_programs_limit_too(lab, pace, monkeypatch):
    from agents import rate_limiter

    conf(lab, "default=2\n")
    monkeypatch.setitem(sys.modules, "bbh_pace_requests", pace)
    began = time.monotonic()
    for _ in range(2):
        assert rate_limiter.main(["pace", "--key", f"pacelab/{HOST}", "--rps", "1000", "--state-dir", str(lab / "pacer")]) == 0
    assert time.monotonic() - began > 0.45


def test_state_is_the_one_the_proxies_use(lab, pace):
    conf(lab, "default=5\nday=10\n")
    turn(pace)
    rules = pace._pacer.rq.RequestQueue()
    lane = lab / "lane.json"
    lane.write_text(json.dumps({"lane": "l", "program": "pacelab", "state_dir": str(lab / "queue"), "scopes_base": str(lab / "scopes"),
                                "repo": str(ROOT), "limit_files": [str(lab / "web_bounty/pacelab/web/rate_limit.conf")]}))
    rules.start(lane)
    key, limit = rules._line_for(HOST, True, False)
    assert rules.store.take(key, limit, [(HOST, "/")])[0] is None  # the script's turn was the last one given
    assert rules.store.spend_day("pacelab") == 2
