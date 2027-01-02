#!/usr/bin/env python3
"""Every script's requests take turns in the same queue as the task proxies, so nobody has to think about rate.

Runs in every Python of this environment (``memory_limit.py`` starts it), whether `bbh`
started it or not. It catches requests, urllib, urllib3 and httpx at the point where they
send. The limit is the one in the program's ``rate_limit.conf``, shared with every proxy and
every other script; which program it is comes from the host. See
``skills/chromium-test/scripts/request_queue.py``, which owns the limits and the queue.

- A request that goes through a task proxy already waits there, so it isn't counted twice.
- ``bbh curl ...`` is curl, after its turn.
- ``BBH_RACE="what you're racing" bbh ...`` sends without waiting, for two minutes at most,
  unless the program bars races. A script can set it in ``os.environ`` around its burst.
- ``BBH_REQUEST_QUEUE=off`` turns it off.

If this breaks, the request still goes out, and the script says on stderr that it isn't paced.

    bbh scripts/pace_requests.py https://app.example.com/    # which limit applies to this URL?
"""

from __future__ import annotations

import os
import re
import sys
import threading
import time

RACE_ENV = "BBH_RACE"
TELL_AFTER = 5.0  # seconds of waiting before the script says what it's waiting for
SAME_AT_ONCE = 5
HOOKED = ("http.client", "urllib3.connectionpool", "httpcore._sync.connection_pool", "httpcore._async.connection_pool")


class DayCapReached(OSError):
    """The program's requests for today are used up. Nothing was sent."""


class Pacer:
    def __init__(self):
        import importlib.util
        from collections import Counter

        self.race = ("", 0.0)  # what's being raced, and since when
        root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        name = "bbh_request_queue_for_scripts"
        spec = importlib.util.spec_from_file_location(name, f"{root}/skills/chromium-test/scripts/request_queue.py")
        self.rq = importlib.util.module_from_spec(spec)
        sys.modules[name] = self.rq
        spec.loader.exec_module(self.rq)
        self.rules = self.rq.rules_for_scripts()
        self.lock, self.waiting, self.told = threading.Lock(), Counter(), set()
        self.proxies: dict[int, tuple[float, bool]] = {}
        self.tidied = 0.0

    def say(self, topic: str, text: str) -> None:
        with self.lock:
            if topic in self.told:
                return
            self.told.add(topic)
        print(f"bbh pacing: {text}", file=sys.stderr, flush=True)

    def proxy_paces(self, host: str | None, port: int | None) -> bool:
        """Whether this proxy is one of ours that already queues."""
        if not host or not port or not self.rq.is_local(host):
            return False
        checked, answer = self.proxies.get(port, (0.0, False))
        if time.time() - checked > 10:
            answer = self.rq.proxy_note(port).startswith("on")
            self.proxies[port] = (time.time(), answer)
        return answer

    def racing(self, program: str | None, allowed: bool) -> bool:
        why = os.environ.get(RACE_ENV, "").strip()
        if why != self.race[0]:
            self.race = (why, time.monotonic())
        if not why:
            return False
        if not allowed:
            self.say("race-barred", f"{program} doesn't allow race bursts, so these requests take turns as usual")
            return False
        if time.monotonic() - self.race[1] > self.rq.RACE_MAX:
            self.say("race-ended", f"race mode ended after {self.rq.RACE_MAX}s; requests take turns again")
            return False
        return True

    def waits(self, method: str, host: str, path: str):
        """Yields how long to sleep before asking again; ends when the request may go."""
        rq, store = self.rq, self.rules.store
        host = host.lower().rstrip(".")
        if not host or rq.is_local(host):
            return
        with self.lock:  # threads share these
            if time.monotonic() - self.tidied > rq.IDLE_HOST:
                self.tidied = time.monotonic()
                store.forget_idle_hosts()
            self.rules._refresh_limit()
            program, whole = self.rules._program_and_limit(host, True)
            key, limit = self.rules._line_for(host, True, False)
        if whole.per_day:
            used = store.spend_day(program)
            if used > whole.per_day:
                over = (f"not sent: {program} allows {whole.per_day:,} requests a day and they're used up until 00:00 UTC. "
                        "What this run reports is incomplete")
                self.say("day-over", over)  # some scripts swallow the error below
                raise DayCapReached(over)
            if used > whole.per_day * rq.DAY_WARNING:
                self.say("day", f"{program} has used {used:,} of its {whole.per_day:,} requests for today")
        area = rq.area_of(path)
        if self.racing(program, whole.race) and not store.held(host, area):
            return
        copy, asked = (method, host, path), time.monotonic()
        with self.lock:
            self.waiting[copy] += 1
            copies = self.waiting[copy]
        try:
            if copies >= SAME_AT_ONCE:
                self.say("same", f"{copies} copies of the same request to {host} are taking turns, so they don't land together. "
                                 f"If this is a race test, it proved nothing: run it again with {RACE_ENV}=\"what you're racing\"")
            while True:
                sent, wait = store.take(key, limit, [(host, area)])
                if sent is not None:
                    return
                if time.monotonic() - asked > TELL_AFTER:
                    held = store.held(host, area)
                    self.say(f"wait:{host}", f"waiting on {host}: " + (f"it answered 429, so it's on hold for {held:.0f}s more"
                             if held else f"{program or 'this site'} gets {limit.rps:g} requests a second, shared by all agents"))
                yield min(max(wait, 0.002), 1.0)
        except GeneratorExit:
            if whole.per_day:
                store.spend_day(program, -1)
            self.say("gave-up", f"a request to {host} was dropped: the script stopped waiting before its turn, so it never reached the "
                                "site and proves nothing. Send fewer at once or raise the timeout, then run it again")
            raise
        finally:
            with self.lock:
                self.waiting[copy] -= 1

    def answered(self, host: str, path: str, status: int, retry_after: str | None) -> None:
        rq, store = self.rq, self.rules.store
        host = host.lower().rstrip(".")
        if not host or rq.is_local(host):
            return
        if status == 429:
            hold = store.hold(host, rq.area_of(path), rq.retry_after_seconds(retry_after, time.time()))
            if hold:
                self.say(f"429:{hold['where']}", f"{hold['where']} answered 429. It's on hold for {hold['seconds']:.0f}s for every "
                                                 "agent, then one request goes first")
        else:
            store.answered(host, rq.area_of(path))


_pacer: Pacer | None = None
_trouble: set[str] = set()
_starting = threading.Lock()
_broken = False


def _ask(method: str, host: str, path: str, proxy: tuple = (None, None)):
    """The waits for one request. Trouble in here never stops the request; a used-up day does."""
    global _pacer, _broken
    if _broken:
        return
    try:
        with _starting:
            if _pacer is None and not _broken:
                try:
                    _pacer = Pacer()
                except Exception:
                    _broken = True  # don't try again for every request
                    raise
        if _pacer is not None and not _pacer.proxy_paces(*proxy):
            yield from _pacer.waits(method, host, path)
    except DayCapReached:
        raise
    except Exception as exc:
        _gave_up(exc)


def take_turn(method: str, host: str, path: str = "/", proxy: tuple = (None, None)) -> None:
    """Wait for this request's turn. For a script that sends with something the hooks don't see."""
    for seconds in _ask(method, host, path, proxy):
        time.sleep(seconds)


def _note(host: str, path: str, status: int, retry_after: str | None, proxy: tuple = (None, None)) -> None:
    if _pacer is None or _broken:
        return
    try:
        if not _pacer.proxy_paces(*proxy):
            _pacer.answered(host, path, status, retry_after)
    except Exception as exc:
        _gave_up(exc)


def _gave_up(exc: Exception) -> None:
    what = f"{type(exc).__name__}: {exc}"
    if what not in _trouble:
        _trouble.add(what)
        how_many = "this script's requests aren't paced" if _broken else "at least one request wasn't paced"
        print(f"bbh pacing: {how_many}: {what}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------- where the libraries send


def _hook_http_client(module) -> None:
    connection = module.HTTPConnection
    send, receive = connection.putrequest, connection.getresponse

    def place(self, url: str) -> tuple[str, str, tuple]:
        if url.startswith(("http://", "https://")):  # plain http through a proxy names the whole URL
            rest = url.split("://", 1)[1]
            netloc, _, path = rest.partition("/")
            return netloc.rsplit("@", 1)[-1].rsplit(":", 1)[0], "/" + path, (self.host, self.port)
        if getattr(self, "_tunnel_host", None):
            tunnel = self._tunnel_host
            return tunnel.decode() if isinstance(tunnel, bytes) else tunnel, url, (self.host, self.port)
        return self.host or "", url, (None, None)

    def putrequest(self, method, url, *args, **kwargs):
        self._bbh_place = place(self, str(url))
        if getattr(_urllib3, "took_turn", False):
            _urllib3.took_turn = False
        else:
            take_turn(method, *self._bbh_place)
        return send(self, method, url, *args, **kwargs)

    def getresponse(self, *args, **kwargs):
        response = receive(self, *args, **kwargs)
        host, path, proxy = getattr(self, "_bbh_place", ("", "/", (None, None)))
        _note(host, path, response.status, response.getheader("retry-after"), proxy)
        return response

    connection.putrequest, connection.getresponse = putrequest, getresponse


_urllib3 = threading.local()


def _hook_urllib3(module) -> None:
    """urllib3 (so requests too) waits before it picks a connection: one it already holds can close meanwhile."""
    pool = module.HTTPConnectionPool
    send = pool.urlopen

    def urlopen(self, method, url, *args, **kwargs):
        proxy = (self.proxy.host, self.proxy.port) if self.proxy else (None, None)
        host, path = self.host, str(url)
        if path.startswith(("http://", "https://")):
            host, _, path = path.split("://", 1)[1].partition("/")
            host, path = host.rsplit("@", 1)[-1].rsplit(":", 1)[0], "/" + path
        take_turn(method, host or "", path, proxy)
        _urllib3.took_turn = True
        try:
            return send(self, method, url, *args, **kwargs)
        finally:
            _urllib3.took_turn = False

    pool.urlopen = urlopen


def _httpcore_place(pool, request) -> tuple[str, str, tuple]:
    proxy = getattr(pool, "_proxy_url", None)
    return (request.url.host.decode("ascii", "replace"), request.url.target.decode("ascii", "replace"),
            (proxy.host.decode("ascii", "replace"), proxy.port) if proxy is not None else (None, None))


def _retry_after(response) -> str | None:
    return next((v.decode("latin-1") for k, v in response.headers if k.lower() == b"retry-after"), None)


def _hook_httpcore(module) -> None:
    pool = module.ConnectionPool
    send = pool.handle_request

    def handle_request(self, request):
        host, path, proxy = _httpcore_place(self, request)
        take_turn(request.method.decode("ascii", "replace"), host, path, proxy)
        response = send(self, request)
        _note(host, path, response.status, _retry_after(response), proxy)
        return response

    pool.handle_request = handle_request


def _hook_async_httpcore(module) -> None:
    pool = module.AsyncConnectionPool
    send = pool.handle_async_request

    async def handle_async_request(self, request):
        import anyio  # httpx brings it, and it sleeps right under asyncio and trio

        host, path, proxy = _httpcore_place(self, request)
        for seconds in _ask(request.method.decode("ascii", "replace"), host, path, proxy):
            await anyio.sleep(seconds)
        response = await send(self, request)
        _note(host, path, response.status, _retry_after(response), proxy)
        return response

    pool.handle_async_request = handle_async_request


_HOOKS = dict(zip(HOOKED, (_hook_http_client, _hook_urllib3, _hook_httpcore, _hook_async_httpcore)))


class _WhenImported:
    """Hooks a library when a script imports it, so scripts that send nothing pay nothing."""

    def __init__(self):
        self.busy = set()

    def find_spec(self, name, path=None, target=None):
        if name not in _HOOKS or name in self.busy:
            return None
        import importlib.util

        self.busy.add(name)
        try:
            spec = importlib.util.find_spec(name)
        finally:
            self.busy.discard(name)
        if spec is None or spec.loader is None:
            return None
        run = spec.loader.exec_module

        def exec_module(module):
            run(module)
            try:
                _HOOKS[name](module)
            except AttributeError as exc:  # a library version that sends some other way
                _gave_up(RuntimeError(f"{name} can't be paced: {exc}"))

        spec.loader.exec_module = exec_module
        return spec


def install() -> None:
    if os.environ.get("BBH_REQUEST_QUEUE", "").lower() in {"0", "off", "no"}:
        return
    if any(type(finder).__name__ == "_WhenImported" for finder in sys.meta_path):
        return
    for name in HOOKED:
        if name in sys.modules:
            _HOOKS[name](sys.modules[name])
    sys.meta_path.insert(0, _WhenImported())


# ------------------------------------------------------------------------------------------ bbh curl

# A URL after one of these is a header, a body, a referrer or a proxy, not where curl goes.
_TAKES_A_VALUE = re.compile(r"-[a-zA-Z]*[AbdeFHouxw]|--(proxy|preproxy|referer|header|data.*|json|form.*|user-agent|cookie|output|write-out)")
_MANY = re.compile(r"\{[^}]*,[^}]*\}|\[\w+-\w+")


def curl(args: list[str]) -> int:
    from urllib.parse import urlsplit

    urls, proxy = [], next((os.environ[k] for k in ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY") if os.environ.get(k)), "")
    for before, arg in zip(["", *args], args):
        if re.fullmatch(r"-[a-zA-Z]*x|--proxy", before):
            proxy = arg
        elif arg.startswith(("http://", "https://")) and not _TAKES_A_VALUE.fullmatch(before):
            urls.append(arg)
    if not urls:
        print("bbh curl: no http(s):// URL found here, so this request isn't paced", file=sys.stderr)
    through = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    several = len(urls) > 1 or any(_MANY.search(url) for url in urls)
    try:
        for url in urls:
            parts = urlsplit(re.sub(r"[\[\]{}]", "", url))
            take_turn("curl", parts.hostname or "", parts.path or "/", (through.hostname, through.port))
        if several and _pacer is not None:  # curl sends the rest itself, so it gets the same limit
            rate = min(_pacer.rules._line_for(urlsplit(re.sub(r"[\[\]{}]", "", url)).hostname or "", True, False)[1].rps for url in urls)
            args = ["--rate", f"{max(1, int(rate * 3600))}/h", *args]
    except DayCapReached:
        return 75  # nothing was sent; the reason is on stderr
    try:
        os.execvp("curl", ["curl", *args])
    except OSError as exc:
        print(f"bbh curl: couldn't start curl: {exc}", file=sys.stderr)
        return 127


def main() -> int:
    from urllib.parse import urlsplit

    if sys.argv[1:2] == ["curl"]:
        return curl(sys.argv[2:])
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        print(__doc__)
        return 0 if sys.argv[1:] in (["-h"], ["--help"]) else 2
    url = sys.argv[1] if "://" in sys.argv[1] else f"https://{sys.argv[1]}"
    pacer = Pacer()
    host = (urlsplit(url).hostname or "").lower()
    program, limit = pacer.rules._program_and_limit(host, True)
    print(f"{host}: {program or ', '.join(pacer.rules.owners.of(host)) or 'not in any saved scope'}, {pacer.rq._describe(limit, None)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
