#!/usr/bin/env python3
"""One queue for every request the task proxies and our own Python scripts send.

The proxy launchers load this into mitmdump (through ``request_queue_addon.py``), so agents don't call it to send
anything: they send through their task proxy as usual and the request waits its turn. Python
scripts take turns in the same queue without a proxy (``scripts/pace_requests.py``).

- **Rate limit.** A program's limit is shared by every proxy on this machine. With no
  limit written down it's 15 requests a second per host.
- **429.** The part of the site that answered 429 is held for every agent, then one
  request goes first to see if it's clear.
- **Race mode.** One proxy skips the queue for a few seconds.
- **Off scope.** Nothing is blocked. The agent gets a short reminder with its next `bbh`
  command. Responses are never touched: they're evidence, and the capture would keep it.

    bbh skills/chromium-test/scripts/request_queue.py limit --program P            # what applies
    bbh skills/chromium-test/scripts/request_queue.py limit --program P --rps 5    # set it
    bbh skills/chromium-test/scripts/request_queue.py race --lane L --seconds 15 --reason "double redeem"
    bbh skills/chromium-test/scripts/request_queue.py status

The limit lives in the program's ``rate_limit.conf``: ``default=5`` (requests a second),
``per=host`` (each host gets that much, not all of them together), ``browser=5`` (browser
traffic gets its own budget), ``day=10000`` (requests a day, UTC; after that nothing is sent),
``race=no`` (the program doesn't allow race bursts). If there's
no such file but the program's saved rules state a rate, the launcher writes it down first. The
images, styles and scripts a browser loads with a page never wait: one page load can be 50
of them, and every visitor's browser does the same.

mitmdump runs this under its own Python (3.12 and 3.14 on Hoster), so the module uses
the standard library only. If the queue itself breaks, traffic still flows and the lane's
status says so.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
from collections import Counter, deque
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DIR_ENV = "BBH_QUEUE_DIR"
SWITCH_ENV = "BBH_REQUEST_QUEUE"
DEFAULT_RPS = 15.0  # same number as agents/rate_limiter.py DEFAULT_TARGET_RPS; a test keeps them equal
DEFAULT_BURST = 15
UNREADABLE_RPS = 2.0  # a limit is written down but can't be read: go slow, never fast
PACE_MARGIN = 1.1  # evenly spaced requests bunch up on the way out, more so when a connection is new
HOLD_SECONDS = 30.0
HOLD_MAX = 240.0
RETRY_AFTER_MAX = 900.0
PROBE_SECONDS = 15.0
REMIND_AGAIN = 1800.0
KEEP_DAYS = 14  # queue files older than this belong to runs that are long over
IDLE_HOST = 600  # a host nobody sent to for this long needs no state; a sweep would leave one file each
DAY_WARNING = 0.8  # say so when this much of a daily cap is used
SAME_REQUEST_WAITING = 5  # this many copies in line looks like a race test without race mode
NOTICE_SHOWS = 2  # agents cut and redirect output, so one printing is easy to miss
RACE_SECONDS = 15
RACE_MAX = 120
ASSETS = frozenset({"image", "font", "style", "script", "audio", "video", "track", "manifest"})


def state_dir() -> Path:
    """Where the proxies share their state: in memory when the machine has a user runtime dir."""
    if os.environ.get(DIR_ENV):
        return Path(os.environ[DIR_ENV])
    runtime = Path(f"/run/user/{os.getuid()}")
    if os.access(runtime, os.W_OK):
        return runtime / "bbh-queue"
    return Path.home() / ".local" / "state" / "ghost" / "request-queue"


def _file_name(key: str) -> str:
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", key)[:80]
    return f"{text}.{hashlib.sha256(key.encode()).hexdigest()[:10]}"


# --------------------------------------------------------------------------- limits


@dataclass(frozen=True)
class Limit:
    rps: float = DEFAULT_RPS
    burst: int = DEFAULT_BURST
    written: bool = False
    per_host: bool = True
    browser_rps: float | None = None
    race: bool = True
    per_day: int | None = None
    problem: str | None = None

    @property
    def interval(self) -> float:
        return (PACE_MARGIN if self.written else 1.0) / self.rps


def parse_limit(text: str) -> Limit:
    values = {}
    for line in text.splitlines():
        key, equals, value = line.split("#", 1)[0].partition("=")
        if equals and value.strip():
            values[key.strip().lower()] = value.strip().lower()

    def number(name: str) -> float | None:
        if name not in values:
            return None
        rate = float(values[name])
        if not 0 < rate < float("inf"):
            raise ValueError(f"{name}={values[name]} must be above zero")
        return rate

    rate = number("default")
    return Limit(
        rps=rate or DEFAULT_RPS,
        burst=1 if rate else DEFAULT_BURST,
        written=rate is not None,
        per_host=values.get("per") == "host" if rate else True,
        browser_rps=number("browser"),
        per_day=int(number("day") or 0) or None,
        race=values.get("race", "yes") not in {"no", "off", "false", "0"},
    )


def limit_paths(program: str, shared_root: Path) -> list[Path]:
    base = Path(shared_root) / "web_bounty" / program
    return [base / "web" / "rate_limit.conf", base / "rate_limit.conf"]


def read_limit(paths: list) -> tuple[Limit, Path | None]:
    """The program's limit and the file it came from; the first file with one wins."""
    found = None
    for path in map(Path, paths):
        try:
            limit = parse_limit(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as exc:
            reason = f"{path} can't be read ({exc}); going at {UNREADABLE_RPS:g} a second until it's fixed"
            return Limit(UNREADABLE_RPS, 1, True, False, problem=reason), path
        if limit.written:
            return limit, path
        found = found or (limit, path)
    return found or (Limit(), None)


def strictest(limits: list[tuple[str, Limit]]) -> tuple[str, Limit] | None:
    """Of the programs that could own a host, the one with the lowest limit."""
    written = [pair for pair in limits if pair[1].written or pair[1].per_day]
    return min(written, key=lambda pair: pair[1].rps, default=None)


# --------------------------------------------------------------------------- shared state


class Store:
    """Queue state shared by every proxy, one small locked file per key."""

    def __init__(self, root: Path | str, clock=time.time):
        self.root = Path(root)
        self.clock = clock
        self.memory: dict[str, dict] = {}
        self.degraded: str | None = None

    def path(self, key: str) -> Path:
        return self.root / "state" / _file_name(key)

    @contextmanager
    def edit(self, key: str):
        fd = None
        try:
            path = self.path(key)
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            raw = os.read(fd, 1 << 20)
        except OSError as exc:
            # Keep pacing, for this proxy alone, rather than not at all.
            self.degraded = f"shared state unavailable ({exc}); this proxy only paces itself"
            if fd is not None:
                os.close(fd)
            yield self.memory.setdefault(key, {})
            return
        try:
            try:
                state = json.loads(raw) if raw else {}
                if not isinstance(state, dict):
                    raise ValueError
            except ValueError:
                state = {"next": self.clock()}  # garbled means "just now", never "long ago"
            before = json.dumps(state, sort_keys=True)
            yield state
            after = json.dumps(state, sort_keys=True)
            if after != before:
                os.ftruncate(fd, 0)
                os.pwrite(fd, after.encode(), 0)
        finally:
            os.close(fd)

    # -- pace -----------------------------------------------------------------

    def take(self, key: str, limit: Limit, places: list[tuple[str, str]]) -> tuple[int | None, float]:
        """Let one waiting request go. ``places`` is (host, area), first in line first.

        Returns (its position, 0), or (None, seconds until it's worth asking again).
        """
        soonest = None
        for index, (host, area) in enumerate(places):
            wait = self.held(host, area)
            if wait <= 0:
                break
            soonest = wait if soonest is None else min(soonest, wait)
        else:
            return None, soonest or 0.0
        with self.edit(key) as state:
            now = self.clock()
            allowance = (limit.burst - 1) * limit.interval
            # A stamp further out than one full burst can't be ours: the clock or limit changed.
            upcoming = min(float(state.get("next") or 0.0), now + limit.burst * limit.interval)
            wait = upcoming - allowance - now
            if wait > 0.0005:
                return None, wait
            state["next"] = max(upcoming, now) + limit.interval
        self._claim_probe(host, area)
        return index, 0.0

    def spend_day(self, program: str, requests: int = 1) -> int:
        """Count requests against today's cap. Returns how many that makes."""
        today = time.strftime("%Y-%m-%d", time.gmtime(self.clock()))
        with self.edit(f"day:{program}") as state:
            state["used"] = max(0, (state.get("used", 0) if state.get("day") == today else 0) + requests)
            state["day"] = today
            return state["used"]

    def forget_idle_hosts(self) -> None:
        folder = self.path("any").parent
        for entry in os.scandir(folder) if folder.is_dir() else ():
            try:
                if entry.name.startswith("host_") and time.time() - entry.stat().st_mtime > IDLE_HOST:
                    os.unlink(entry.path)
            except FileNotFoundError:
                continue  # another script got to it first

    # -- 429 holds ------------------------------------------------------------

    def _has_hold(self, host: str) -> bool:
        key = f"hold:{host}"
        return bool(self.memory.get(key)) or self.path(key).exists()

    def held(self, host: str, area: str) -> float:
        """Seconds until this place may be asked again; 0 when it isn't held."""
        if not self._has_hold(host):
            return 0.0
        with self.edit(f"hold:{host}") as state:
            now, longest = self.clock(), 0.0
            for name in ("*", area):
                entry = state.get(name)
                if not isinstance(entry, dict):
                    continue
                if entry["until"] > now:
                    longest = max(longest, entry["until"] - now)
                elif entry.get("probe", 0) > now:
                    longest = max(longest, min(entry["probe"] - now, 1.0))
            return longest

    def _claim_probe(self, host: str, area: str) -> None:
        if not self._has_hold(host):
            return
        with self.edit(f"hold:{host}") as state:
            for name in ("*", area):
                if isinstance(state.get(name), dict):
                    state[name]["probe"] = self.clock() + PROBE_SECONDS

    def hold(self, host: str, area: str, retry_after: float | None = None, whole_host: bool = False) -> dict | None:
        """Hold a place after a 429. Returns the hold when it's new, None if one was already on."""
        with self.edit(f"hold:{host}") as state:
            now = self.clock()
            others = [n for n, e in state.items() if isinstance(e, dict) and n != area and e["until"] > now]
            name = "*" if whole_host or others else area
            entry = state.get(name) if isinstance(state.get(name), dict) else None
            if entry and entry["until"] > now:
                # Requests already on their way when the hold began; not a second strike.
                if retry_after:
                    entry["until"] = max(entry["until"], now + min(retry_after, RETRY_AFTER_MAX))
                return None
            step = entry["step"] + 1 if entry else 0
            seconds = min(retry_after, RETRY_AFTER_MAX) if retry_after else min(HOLD_SECONDS * 2**step, HOLD_MAX)
            state[name] = {"until": now + seconds, "step": min(step, 10), "probe": 0}
            state.pop("next", None)
            return {"seconds": seconds, "where": host if name == "*" else host + area, "step": step}

    def answered(self, host: str, area: str) -> None:
        """A normal answer after the wait: lift the hold."""
        if not self._has_hold(host):
            return
        with self.edit(f"hold:{host}") as state:
            now = self.clock()
            for name in ("*", area):
                entry = state.get(name)
                if isinstance(entry, dict) and entry["until"] <= now:
                    del state[name]

    # -- race mode ------------------------------------------------------------

    def race_path(self, lane: str) -> Path:
        return self.root / "race" / _file_name(lane)

    def race_until(self, lane: str) -> float:
        try:
            until = float(json.loads(self.race_path(lane).read_text())["until"])
        except (OSError, ValueError, KeyError, TypeError):
            return 0.0
        return until if until > self.clock() else 0.0

    # -- notices and history --------------------------------------------------

    def append(self, path: Path, row: dict) -> None:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            os.write(fd, (json.dumps(row) + "\n").encode())
        finally:
            os.close(fd)


def lane_file(root: Path, lane: str, suffix: str = "json") -> Path:
    return Path(root) / "lanes" / f"{_file_name(lane)}.{suffix}"


# --------------------------------------------------------------------------- scope


class Scope:
    """The program's saved scope. Unknown is an answer: no reminder is sent on it."""

    def __init__(self, program: str | None, scopes_base: str | None, repo: Path = REPO_ROOT):
        self.checker = None
        self.cache: dict[str, tuple[str, str]] = {}
        self.status = "no program on this lane, so no off-scope reminders"
        if not program or not scopes_base:
            return
        if not (Path(scopes_base) / program / "in-scope.txt").is_file():
            self.status = f"no saved scope for {program}, so no off-scope reminders"
            return
        try:
            self.checker = self._validator(repo)(program, scopes_base=Path(scopes_base))
            self.checker.load_scope()
            if self.checker.is_empty():
                raise ValueError("the saved scope is empty")
            self.status = "ok"
        except Exception as exc:  # scope trouble must not stop traffic; the lane status carries it
            self.checker = None
            self.status = f"off-scope reminders are off: {type(exc).__name__}: {exc}"

    @staticmethod
    def _validator(repo: Path):
        # mitmproxy's own Python can lack idna, the one package the validator needs.
        extra = [str(repo / "agents"), *map(str, sorted((repo / ".venv" / "lib").glob("python3*/site-packages")))]
        if not extra[1:]:
            extra += map(str, sorted((main_checkout(repo) / ".venv" / "lib").glob("python3*/site-packages")))
        sys.path.extend(extra)
        try:
            from scope_validator import ScopeValidator
        finally:
            for entry in extra:
                sys.path.remove(entry)
        return ScopeValidator

    def check(self, url: str) -> tuple[str, str]:
        """("in" | "out" | "unknown", reason)"""
        if self.checker is None:
            return "unknown", self.status
        key = url.split("?", 1)[0].split("#", 1)[0]
        if key not in self.cache:
            if len(self.cache) > 5000:
                self.cache.clear()
            try:
                state, _, reason = self.checker.classify_target(key)
            except Exception as exc:
                state, reason = "unknown", f"{type(exc).__name__}: {exc}"
            self.cache[key] = ("in" if state == "partial" else state, reason)
        return self.cache[key]


class Owners:
    """Which programs a host belongs to, for a proxy that doesn't know its program.

    A run name often doesn't say it (``bunny-d30esc-…`` was Sumsub), and the site's limit
    applies all the same. Only scopes that mention the site's name are read in full.
    """

    def __init__(self, scopes_base: str | None, repo: Path = REPO_ROOT):
        self.base, self.repo = scopes_base, repo
        self.texts: dict[str, str] | None = None
        self.scopes: dict[str, Scope] = {}
        self.cache: dict[str, list[str]] = {}

    def of(self, host: str) -> list[str]:
        if not self.base:
            return []
        if self.texts is None:
            self.texts = {p.parent.name: p.read_text(encoding="utf-8", errors="replace").lower()
                          for p in Path(self.base).glob("*/in-scope.txt")}
        if host not in self.cache:
            labels = host.split(".")
            site = "" if len(labels) < 2 or labels[-1].isdigit() else labels[-2]
            self.cache[host] = [name for name, text in self.texts.items() if site in text and self._has(name, host)]
        return self.cache[host]

    def _has(self, name: str, host: str) -> bool:
        if name not in self.scopes:
            self.scopes[name] = Scope(name, self.base, self.repo)
        return self.scopes[name].check(f"https://{host}/")[0] == "in"


def main_checkout(repo: Path) -> Path:
    """A linked worktree has no environment of its own; its main checkout does."""
    try:
        gitdir = (repo / ".git").read_text().partition("gitdir:")[2].strip()
        return Path(gitdir).parents[2]
    except (OSError, IndexError):
        return repo


# --------------------------------------------------------------------------- the queue


class Line:
    """Requests in this proxy waiting on one limit: what the agent asked for first, then what pages do by themselves."""

    def __init__(self, key: str, store: Store):
        self.key, self.store = key, store
        self.limit = Limit()
        self.waiting: deque = deque()
        self.worker = None

    async def wait(self, limit: Limit, host: str, area: str, alive, chosen: bool = True) -> None:
        import asyncio

        self.limit = limit
        turn = asyncio.get_running_loop().create_future()
        self.waiting.append((turn, host, area, alive, chosen))
        if self.worker is None or self.worker.done():
            self.worker = asyncio.ensure_future(self._serve())
        await turn

    def _finish(self, entry: tuple) -> None:
        self.waiting.remove(entry)
        if not entry[0].done():
            entry[0].set_result(None)

    async def _serve(self) -> None:
        import asyncio

        while True:
            first: dict[tuple[str, str], tuple] = {}  # the first in line for each place, so a held one doesn't block the rest
            for entry in sorted(self.waiting, key=lambda e: not e[4]):
                if entry[0].cancelled() or not entry[3]():
                    self._finish(entry)  # whoever asked is gone, so this costs no turn
                else:
                    first.setdefault(entry[1:3], entry)
            if not first:
                return
            try:
                index, wait = self.store.take(self.key, self.limit, list(first))
            except Exception as exc:
                while self.waiting:  # let them through; the lane reports the queue as off
                    turn = self.waiting.popleft()[0]
                    if not turn.done():
                        turn.set_exception(exc)
                return
            if index is None:
                await asyncio.sleep(min(max(wait, 0.002), 1.0))
                continue
            self._finish(list(first.values())[index])
            await asyncio.sleep(0)


def area_of(path: str) -> str:
    first = path.split("?", 1)[0].lstrip("/").split("/", 1)[0]
    return "/" + first[:60]


def is_local(host: str) -> bool:
    if host == "localhost" or host.endswith((".localhost", ".local", ".ts.net")):
        return True
    try:
        return not ipaddress.ip_address(host.strip("[]")).is_global
    except ValueError:
        return False


def agent_chose_this(headers) -> bool:
    """A page the agent opened or a request its tool sent, not what a page pulled in by itself."""
    destination = headers.get("sec-fetch-dest")
    if destination:
        return destination == "document"
    if "mozilla/" in (headers.get("user-agent") or "").lower():
        return "text/html" in (headers.get("accept") or "")
    return True


def from_a_browser(headers, kind: str | None) -> bool:
    """Judged per request: browsers get plugged into tool proxies, and scripts send through a browser's."""
    if any(headers.get(name) for name in ("sec-fetch-mode", "sec-fetch-dest", "sec-fetch-site")):
        return True
    return kind == "browser" and "mozilla/" in (headers.get("user-agent") or "").lower()  # plain http, websockets


def proxy_stream(flow):
    """mitmproxy's own object for this request, or None if this version keeps it somewhere else.

    An HTTP/2 browser cancels one request and keeps the connection, and mitmproxy doesn't
    tell addons until we let the request go. Only this object knows earlier.
    """
    from mitmproxy import ctx

    server = ctx.master.addons.get("proxyserver")
    handlers = getattr(server, "connections", None) or getattr(server, "_connections", None) or {}
    todo = [handler.layer for handler in list(handlers.values()) if getattr(handler, "client", None) is flow.client_conn]
    seen: set[int] = set()
    while todo:
        layer = todo.pop()
        if layer is None or id(layer) in seen:
            continue
        seen.add(id(layer))
        if getattr(layer, "flow", None) is flow:
            return layer
        todo += [*(getattr(layer, "streams", None) or {}).values(), getattr(layer, "layer", None),
                 getattr(layer, "child_layer", None), *getattr(getattr(layer, "context", None), "layers", ())]
    return None


def was_cancelled(stream) -> bool:
    return any(type(event).__name__ == "RequestProtocolError" for event in getattr(stream, "_paused_event_queue", ()))


def retry_after_seconds(value: str | None, now: float) -> float | None:
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        from email.utils import parsedate_to_datetime

        try:
            seconds = parsedate_to_datetime(value).timestamp() - now
        except (TypeError, ValueError):
            return None
    return seconds if 0 < seconds < float("inf") else None


class RequestQueue:
    """The mitmproxy addon; ``request_queue_addon.py`` loads it."""

    def __init__(self, clock=time.time):
        self.clock = clock
        self.lane: dict = {}
        self.store: Store | None = None
        self.lines: dict[str, Line] = {}
        self.told: dict[str, float] = {}
        self.same: Counter = Counter()
        self.gave_up = 0
        self.limit, self.limit_from, self.limit_read = Limit(), None, 0.0
        self.scope = Scope(None, None)
        self.owners, self.owner_limits = Owners(None), {}
        self.failed: str | None = None

    # -- set up ---------------------------------------------------------------

    def load(self, loader) -> None:
        loader.add_option("bbh_queue_lane", str, "", "Lane file written by the BBH proxy launcher.")

    def configure(self, updated) -> None:
        if "bbh_queue_lane" not in updated:
            return
        from mitmproxy import ctx

        if ctx.options.bbh_queue_lane:
            self.start(Path(ctx.options.bbh_queue_lane))

    def start(self, path: Path) -> None:
        try:
            self.lane = json.loads(path.read_text(encoding="utf-8"))
            self.store = Store(self.lane["state_dir"], self.clock)
            self.scope = Scope(self.lane.get("program"), self.lane.get("scopes_base"), Path(self.lane["repo"]))
            self.owners = Owners(self.lane.get("scopes_base"), Path(self.lane["repo"]))
            self._refresh_limit()
        except Exception as exc:  # the proxy still has to work; `status` shows this
            self._broke(exc)
        self._report()

    def _refresh_limit(self) -> None:
        if self.clock() - self.limit_read < 5:
            return
        self.limit_read = self.clock()
        limit, self.limit_from = read_limit(self.lane.get("limit_files") or [])
        if limit.problem and limit.problem != self.limit.problem:
            self.notice("limit", limit.problem)
        self.limit = limit
        self.owner_limits = {}

    def _report(self) -> None:
        if not self.store or not self.lane:
            return
        try:
            path = lane_file(self.store.root, self.lane["lane"], "live")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_text(json.dumps({
                "queue": self.failed or self.store.degraded or "on", "scope": self.scope.status,
                "pid": os.getpid(), "at": self.clock(),
            }))
        except OSError:
            pass  # the launcher reports a missing status as "not confirmed"

    def _broke(self, exc: Exception) -> None:
        reason = f"off, requests are not paced: {type(exc).__name__}: {exc}"
        if self.failed != reason:
            self.failed = reason
            print(f"bbh request queue {reason}", file=sys.stderr, flush=True)
            self._report()
            self.notice("queue", f"The request queue on this proxy is {reason}. Pace your own requests.")

    # -- telling the agent ----------------------------------------------------

    def notice(self, kind: str, text: str, **extra) -> None:
        if not self.store or not self.lane:
            return
        row = {"at": self.clock(), "kind": kind, "text": text, **extra,
               **{k: self.lane.get(k) for k in ("lane", "agent_id", "run_id")}}
        owner = self.lane.get("owner") or f"lane-{_file_name(self.lane['lane'])}"
        try:
            self.store.append(self.store.root / "notices" / f"{owner}.jsonl", row)
            self.store.append(lane_file(self.store.root, self.lane["lane"], "history"), row)
        except OSError as exc:
            print(f"bbh request queue: notice not saved ({exc}): {text}", file=sys.stderr, flush=True)

    def _once(self, topic: str, kind: str, text: str, again: float = REMIND_AGAIN, **extra) -> bool:
        if self.clock() - self.told.get(topic, 0) < again:
            return False
        self.told[topic] = self.clock()
        self.notice(kind, text, **extra)
        return True

    def _remind(self, host: str, reason: str) -> None:
        self._once(f"scope:{host}", "off-scope",
                   f"You're off scope: {host} isn't in scope for {self.lane['program']} ({reason}). "
                   "If it's a step toward an in-scope bug (a bypass, a redirect, a CSP host), carry on. "
                   f"If you're hunting on {host} itself, stop and go back in scope.", host=host)

    def _sender_left(self, host: str) -> None:
        """A request that never went out must not read as "no answer from the site"."""
        self.gave_up += 1
        if self._once("gave-up", "gave-up", f"{self.gave_up} of your requests to {host} were dropped: your tool stopped "
                      "waiting before their turn, so they never reached the site and prove nothing. Send fewer at once "
                      "or raise the timeout, then run those again.", again=120, count=self.gave_up):
            self.gave_up = 0

    # -- requests -------------------------------------------------------------

    def _program_and_limit(self, host: str, in_scope: bool) -> tuple[str | None, Limit]:
        """Whose limit this host falls under. (None, default) when it's nobody's."""
        if self.scope.checker is not None or self.limit.written or self.limit.per_day:
            return (self.lane.get("program"), self.limit) if in_scope else (None, Limit())
        if host not in self.owner_limits:
            root = self.lane.get("shared_root")
            names = self.owners.of(host) if root else []
            for name in names:
                _save_published(name, Path(root), Path(self.owners.base))
            limits = [(name, read_limit(limit_paths(name, Path(root)))[0]) for name in names]
            self.owner_limits[host] = strictest(limits) or (None, Limit())
        return self.owner_limits[host]

    def _day_is_used_up(self, host: str, in_scope: bool) -> bool:
        program, limit = self._program_and_limit(host, in_scope)
        if not (program and limit.per_day):
            return False
        used = self.store.spend_day(program)
        if used > limit.per_day:
            self._once("day", "day", f"{program} allows {limit.per_day:,} requests a day and they're used up, so nothing more is sent "
                       "to it until 00:00 UTC. Requests that failed since then never reached the site and prove nothing.")
            return True
        if used > limit.per_day * DAY_WARNING:
            self._once("day-soon", "day", f"{program} has used {used:,} of its {limit.per_day:,} requests for today. "
                       "Spend the rest on what matters most.", again=86400)
        return False

    def _line_for(self, host: str, in_scope: bool, browser: bool) -> tuple[str, Limit]:
        program, limit = self._program_and_limit(host, in_scope)
        browser = bool(browser and limit.browser_rps)
        if not (program and (limit.written or browser)):
            return f"host:{host}", Limit()
        if browser:
            limit = Limit(limit.browser_rps, 1, True, limit.per_host)
        return f"program:{program}" + ("#browser" if browser else "") + (f"@{host}" if limit.per_host else ""), limit

    async def request(self, flow) -> None:
        if self.store is None or flow.response is not None:
            return
        try:
            await self._admit(flow)
        except Exception as exc:
            self._broke(exc)

    async def _admit(self, flow) -> None:
        host = (flow.request.pretty_host or "").lower().rstrip(".")
        if not host or is_local(host):
            return
        headers = flow.request.headers
        scope, reason = self.scope.check(flow.request.pretty_url)
        if scope == "out" and agent_chose_this(headers):
            self._remind(host, reason)
        self._refresh_limit()
        if self._day_is_used_up(host, scope != "out"):
            if flow.killable:
                flow.kill()
            return
        if headers.get("sec-fetch-dest") in ASSETS:
            return
        area = area_of(flow.request.path)
        if self.store.race_until(self.lane["lane"]) and not self.store.held(host, area):
            flow.metadata["bbh_race"] = True
            return
        key, limit = self._line_for(host, scope != "out", from_a_browser(headers, self.lane.get("kind")))
        chosen, stream = agent_chose_this(headers), proxy_stream(flow)
        asked = time.monotonic()
        copy = (flow.request.method, flow.request.pretty_url, hash(flow.request.raw_content))

        def alive() -> bool:
            return bool(getattr(flow.client_conn, "connected", True)) and not was_cancelled(stream)

        # A page's own checks and beacons repeat by themselves; those are never a race test.
        by_itself = flow.request.method == "OPTIONS" or headers.get("sec-fetch-mode") == "no-cors"
        self.same[copy] += 1
        if self.same[copy] >= SAME_REQUEST_WAITING and not by_itself:
            self._once("race", "spread", f"{self.same[copy]} copies of the same request to {host} are in line, so they're "
                       "going out one at a time. If that's a race test, it proved nothing: turn on race mode "
                       f"(`request_queue.py race --lane {self.lane['lane']} --reason ...`) and send the burst again.")
        try:
            line = self.lines.setdefault(key, Line(key, self.store))
            await line.wait(limit, host, area, alive, chosen)
        finally:
            self.same[copy] -= 1
            if self.same[copy] <= 0:
                del self.same[copy]
        if not alive():
            program, whole = self._program_and_limit(host, scope != "out")
            if program and whole.per_day:
                self.store.spend_day(program, -1)  # it never went out
            if chosen:  # a page dropping its own requests (map tiles, autocomplete) is normal
                self._sender_left(host)
            if flow.killable:
                flow.kill()  # the script or tab that asked is gone: don't send it for nobody
            return
        waited = time.monotonic() - asked
        if waited > 0.05:
            # The capture should show when it really went out.
            flow.metadata["bbh_queue_wait"] = round(waited, 3)
            flow.request.timestamp_start = flow.request.timestamp_end = time.time()

    def response(self, flow) -> None:
        if self.store is None:
            return
        try:
            self._answered(flow)
        except Exception as exc:
            self._broke(exc)

    def _answered(self, flow) -> None:
        host = (flow.request.pretty_host or "").lower().rstrip(".")
        if not host or is_local(host):
            return
        headers, area = flow.response.headers, area_of(flow.request.path)
        # Google answers "unusual traffic" with a redirect to /sorry/, and a 429 there.
        bot_page = area == "/sorry" or "/sorry/index" in (headers.get("location") or "")
        if flow.response.status_code == 429 or bot_page:
            wait = retry_after_seconds(headers.get("retry-after"), self.clock())
            hold = self.store.hold(host, area, wait, whole_host=bot_page)
            # A tracker on the page answering 429 is held too, but it's nothing the agent has to act on.
            if hold and (self.scope.check(flow.request.pretty_url)[0] != "out" or agent_chose_this(flow.request.headers)):
                what = "sent us to its bot check" if bot_page else "answered 429"
                self.notice("hold", f"{hold['where']} {what}. The queue is holding it for {hold['seconds']:.0f}s for "
                            "every agent, then one request goes first. Don't get around it with a new worker, "
                            "account or IP. If you're on a headless browser, try a normal one.", host=host)
        else:
            self.store.answered(host, area)


# --------------------------------------------------------------------------- launchers and bbh


def guess_program(text: str, programs: list[str]) -> str | None:
    """The one program a run name points at: ``bunny-xss-flourish-…`` is flourish."""
    words = set(re.split(r"[^a-z0-9]+", text.lower()))
    padded = "-" + "-".join(re.split(r"[^a-z0-9]+", text.lower())) + "-"
    whole = [p for p in programs if f"-{p.lower().replace('_', '-')}-" in padded]
    found = whole or [p for p in programs if len(first := re.split(r"[-_]", p.lower())[0]) >= 4 and first in words]
    longest = max(found, key=len, default=None)
    return longest if longest and all(p in longest for p in found) else None


def _save_published(program: str, shared: Path, scopes: Path) -> None:
    """Write down a limit the program publishes, the first time anyone sends to it."""
    _find_repo_modules()
    from program_config import save_published_limit

    try:
        save_published_limit(program, shared, scopes)
    except OSError as exc:
        print(f"bbh request queue: couldn't save the limit {program} publishes: {exc}", file=sys.stderr, flush=True)


def rules_for_scripts() -> RequestQueue:
    """The same limits and shared state for a plain script, which has no proxy and no lane."""
    _find_repo_modules()
    from agents.scope_seed_files import scopes_base, shared_root

    rules = RequestQueue()
    rules.store = Store(state_dir())
    rules.lane = {"program": None, "kind": "tools", "shared_root": str(shared_root())}
    rules.owners = Owners(str(scopes_base()))
    return rules


def _find_repo_modules() -> None:
    """Only ``bbh`` puts the repository on the path; run any other way, this file has to."""
    if str(REPO_ROOT) not in sys.path:
        sys.path.append(str(REPO_ROOT))


def _tidy(root: Path) -> None:
    for path in root.glob("*/*"):
        try:
            if time.time() - path.stat().st_mtime > KEEP_DAYS * 86400:
                path.unlink()
        except FileNotFoundError:
            continue  # another launcher got to it first


def register_lane(lane: str, *, program: str | None, kind: str, agent_id: str | None = None,
                  run_id: str | None = None, purpose: str | None = None) -> tuple[list[str], str]:
    """Called by the proxy launchers: the mitmdump arguments that switch the queue on, and a note."""
    if os.environ.get(SWITCH_ENV, "").lower() in {"0", "off", "no"}:
        return [], f"off: {SWITCH_ENV} is set to off"
    try:
        _find_repo_modules()
        from agents.scope_seed_files import scopes_base, shared_root

        base, scopes, root = shared_root(), scopes_base(), state_dir()
        names = [p.name for p in scopes.iterdir() if p.is_dir()] if scopes.is_dir() else []
        if not program or program == "task-owned":
            program = guess_program(f"{run_id or ''} {purpose or ''} {agent_id or ''}", names)
        elif program not in names:  # "SoundCloud", "epic-games": the limit is saved under the folder's spelling
            plain = {re.sub(r"[^a-z0-9]", "", name.lower()): name for name in names}
            program = plain.get(re.sub(r"[^a-z0-9]", "", program.lower()), program)
        if program:
            from program_config import save_published_limit

            save_published_limit(program, base, scopes)
        scripts = str(Path(__file__).resolve().parent)
        if scripts not in sys.path:
            sys.path.insert(0, scripts)
        from browser_lifecycle import agent_supervisor_identity

        owner = agent_supervisor_identity()
        record = {
            "lane": lane, "program": program, "kind": kind, "agent_id": agent_id, "run_id": run_id,
            "owner": f"{owner['pid']}-{owner['start']}" if owner else None, "repo": str(REPO_ROOT),
            "state_dir": str(root), "scopes_base": str(scopes), "shared_root": str(base), "started": time.time(),
            "limit_files": [str(p) for p in limit_paths(program, base)] if program else [],
        }
        path = lane_file(root, lane)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _tidy(root)
        for suffix in ("live", "history"):
            lane_file(root, lane, suffix).unlink(missing_ok=True)
        path.write_text(json.dumps(record, indent=1), encoding="utf-8")
        path.chmod(0o600)
    except Exception as exc:  # a proxy without the queue beats no proxy, as long as it says so
        note = f"off, requests on this proxy are not paced: {type(exc).__name__}: {exc}"
        print(f"request queue {note}", file=sys.stderr)
        return [], note
    args = ["-s", str(Path(__file__).resolve().with_name("request_queue_addon.py")), "--set", f"bbh_queue_lane={path}"]
    if not program:
        return args, ("on. No program known, so each site goes by its own program's limit, or 15 a second per host, "
                      "and there are no off-scope reminders")
    return args, f"on for {program}: {_describe(*read_limit(record['limit_files']))}"


def proxy_note(port: int) -> str:
    """For an agent that got a browser: whether the proxy it's on is paced, and how fast."""
    for lane, live in _live_lanes(state_dir()):
        words = Path(f"/proc/{live['pid']}/cmdline").read_bytes().split(b"\0")
        if b"--listen-port" in words and words[words.index(b"--listen-port") + 1] == str(port).encode():
            if live["queue"] != "on":
                return live["queue"]
            limit = _describe(*read_limit(lane.get("limit_files") or []))
            return f"on for {lane['program']}: {limit}" if lane.get("program") else "on, no program known"
    return ("off: this proxy isn't on the request queue, so nothing paces it and there are no off-scope reminders. "
            "Start one with `mitm_lane.py start --program P`, or pace your own requests")


def lane_summary(lane: str) -> dict:
    """What the queue saw on one lane: for the agent that's finishing with it."""
    rows = _rows(lane_file(state_dir(), lane, "history"))
    return {"off_scope_hosts": sorted({r["host"] for r in rows if r.get("kind") == "off-scope"}),
            "holds_after_429": sum(r.get("kind") == "hold" for r in rows),
            "never_sent": sum(r.get("count", 0) for r in rows if r.get("kind") == "gave-up")}


def _rows(path: Path) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return []
    rows = []
    for line in lines:
        try:
            rows.append(json.loads(line))
        except ValueError:
            continue  # a line cut off by a crash; the ones around it are whole
    return rows


def _my_ancestors() -> set[str]:
    found, pid = set(), os.getpid()
    while pid > 1 and len(found) < 40:
        stat = Path(f"/proc/{pid}/stat").read_text()
        fields = stat[stat.rindex(")") + 2:].split()
        found.add(f"{pid}-{fields[19]}")
        pid = int(fields[1])
    return found


def pending_notices(argv: list[str]) -> list[str]:
    """Notices for the agent running this command. Each one is handed out twice, then dropped."""
    folder = state_dir() / "notices"
    mine, words = _my_ancestors(), set(argv)
    texts = []
    for path in sorted(folder.glob("*.jsonl")):
        owned = path.name.removesuffix(".jsonl") in mine
        if not owned and not path.name.startswith("lane-"):
            if not Path("/proc", path.name.partition("-")[0]).exists():
                path.unlink(missing_ok=True)  # that agent is gone, and its lane history keeps the text
            continue
        with open(path, "r+", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            keep = []
            for line in handle.read().splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if owned or words & {row.get("lane"), row.get("run_id"), row.get("agent_id")}:
                    texts.append(f"[{row.get('agent_id') or row.get('lane')}] {row['text']}")
                    row["shown"] = row.get("shown", 0) + 1
                if row.get("shown", 0) < NOTICE_SHOWS:
                    keep.append(json.dumps(row) + "\n")
            handle.seek(0)
            handle.truncate()
            handle.writelines(keep)
    return texts


# --------------------------------------------------------------------------- commands


def _set_limit(path: Path, changes: dict[str, str]) -> None:
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else [
        "# Requests a second for this program. Every task proxy on this machine shares it."]
    for key, value in changes.items():
        fresh = f"{key}={value}"
        for number, line in enumerate(lines):
            if line.split("#", 1)[0].partition("=")[0].strip().lower() == key:
                lines[number] = fresh
                break
        else:
            lines.append(fresh)
    text = "\n".join(lines) + "\n"
    parse_limit(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}")
    temporary.write_text(text, encoding="utf-8")
    os.replace(temporary, path)


def _describe(limit: Limit, path: Path | None) -> str:
    if limit.problem:
        return limit.problem
    if not limit.written:
        text = f"no limit written down, so {DEFAULT_RPS:g} a second per host"
    else:
        text = f"{limit.rps:g} a second " + ("per host" if limit.per_host else "in total") + (f" ({path})" if path else "")
    if limit.browser_rps:
        text += f"; browser traffic gets its own {limit.browser_rps:g} a second"
    if limit.per_day:
        text += f"; at most {limit.per_day:,} a day"
    return text + ("" if limit.race else "; race mode not allowed")


def _command_limit(args) -> int:
    _find_repo_modules()
    from agents.scope_seed_files import shared_root

    if not re.fullmatch(r"[A-Za-z0-9][\w.-]*", args.program):
        print(f"{args.program!r} isn't a program name", file=sys.stderr)
        return 2
    paths = limit_paths(args.program, shared_root())
    changes = {"default": args.rps, "per": args.per, "browser": args.browser, "day": args.day, "race": args.race}
    changes = {k: f"{v:g}" if isinstance(v, float) else str(v) for k, v in changes.items() if v is not None}
    if changes:
        if not paths[1].parent.is_dir():
            print(f"no program folder at {paths[1].parent}; check the name", file=sys.stderr)
            return 2
        target = read_limit(paths)[1] or paths[0]
        try:
            _set_limit(target, changes)
        except (OSError, ValueError) as exc:
            print(f"limit not changed: {exc}", file=sys.stderr)
            return 1
    else:
        from agents.scope_seed_files import scopes_base
        from program_config import save_published_limit

        save_published_limit(args.program, shared_root(), scopes_base())
    limit, path = read_limit(paths)
    print(f"{args.program}: {_describe(limit, path)}")
    return 1 if limit.problem else 0


def _live_lanes(root: Path) -> list[tuple[dict, dict]]:
    lanes = []
    for path in sorted((root / "lanes").glob("*.json")):
        try:
            lane = json.loads(path.read_text(encoding="utf-8"))
            live = json.loads(lane_file(root, lane["lane"], "live").read_text(encoding="utf-8"))
            command = Path(f"/proc/{live['pid']}/cmdline").read_bytes()
        except (OSError, ValueError, KeyError):
            continue
        if str(path).encode() in command:
            lanes.append((lane, live))
    return lanes


def _command_race(args) -> int:
    root = state_dir()
    lanes = {lane["lane"]: lane for lane, _ in _live_lanes(root)}
    if args.lane is None:
        mine = [n for n, lane in lanes.items() if lane.get("owner") in _my_ancestors()]
        if len(mine) != 1:
            print(f"say which proxy with --lane; yours: {', '.join(mine) or 'none found'}", file=sys.stderr)
            return 2
        args.lane = mine[0]
    lane = lanes.get(args.lane)
    if lane is None:
        print(f"no running proxy called {args.lane} uses the queue; `status` lists them", file=sys.stderr)
        return 2
    store = Store(root)
    path = store.race_path(args.lane)
    if args.off:
        path.unlink(missing_ok=True)
        print(f"race mode off on {args.lane}")
        return 0
    limit, source = read_limit(lane.get("limit_files") or [])
    if not limit.race:
        print(f"{lane['program']} doesn't allow race bursts (race=no in {source}); not turned on", file=sys.stderr)
        return 1
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.getpid()}")
    temporary.write_text(json.dumps({"until": time.time() + args.seconds, "reason": args.reason}))
    os.replace(temporary, path)
    store.append(lane_file(root, args.lane, "history"),
                 {"at": time.time(), "kind": "race", "seconds": args.seconds, "text": args.reason})
    print(f"race mode on for {args.seconds}s on {args.lane}: its requests skip the queue. Everyone else stays paced. "
          "`race-live-policy` still sets how big the burst may be.")
    return 0


def _command_status(args) -> int:
    root = state_dir()
    lanes = [x for x in _live_lanes(root) if args.program in (None, x[0].get("program"))]
    store = Store(root)
    for lane, live in lanes:
        limit, path = read_limit(lane.get("limit_files") or [])
        summary = lane_summary(lane["lane"])
        race = store.race_until(lane["lane"])
        print(f"{lane['lane']}  {lane.get('program') or 'no program'}  {lane.get('agent_id') or ''}\n"
              f"  queue: {live['queue']}; {_describe(limit, path)}" + (f"; RACE {race - time.time():.0f}s left" if race else "")
              + f"\n  scope: {live['scope']}; off-scope hosts visited: {', '.join(summary['off_scope_hosts']) or 'none'}; "
              f"holds after a 429: {summary['holds_after_429']}; "
              f"requests dropped before their turn: {summary['never_sent']}")
    print(f"{len(lanes)} running proxies use the queue. One started before the queue existed, or by hand, isn't listed.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Rate limit, race mode and off-scope reminders for the task proxies.")
    commands = parser.add_subparsers(dest="command", required=True)
    limit = commands.add_parser("limit", help="Show or set a program's rate limit.")
    limit.add_argument("--program", required=True)
    limit.add_argument("--rps", type=float, help="Requests a second.")
    limit.add_argument("--per", choices=("total", "host"), help="All hosts together (default), or each host.")
    limit.add_argument("--browser", type=float, help="Give browser traffic its own requests a second.")
    limit.add_argument("--day", type=int, help="Most requests a day (UTC).")
    limit.add_argument("--race", choices=("yes", "no"), help="Whether the program allows race bursts.")
    race = commands.add_parser("race", help="Let one proxy skip the queue for a few seconds.")
    race.add_argument("--lane", help="Your proxy lane. Found by itself when you only run one.")
    race.add_argument("--seconds", type=int, default=RACE_SECONDS, help=f"Default {RACE_SECONDS}, at most {RACE_MAX}.")
    race.add_argument("--reason", help="What you're racing.")
    race.add_argument("--off", action="store_true", help="Turn it off early.")
    status = commands.add_parser("status", help="Running proxies, their limits, and what the queue saw.")
    status.add_argument("--program")
    args = parser.parse_args(argv)
    if args.command == "race" and not args.off:
        if not args.reason:
            parser.error("race needs --reason")
        if not 1 <= args.seconds <= RACE_MAX:
            parser.error(f"--seconds must be 1 to {RACE_MAX}")
    return {"limit": _command_limit, "race": _command_race, "status": _command_status}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
