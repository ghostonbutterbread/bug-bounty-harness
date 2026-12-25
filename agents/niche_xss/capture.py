"""Get a page into a Recording: from one live load, a HAR, or a mitmproxy flow file."""
from __future__ import annotations

import asyncio
import base64
import binascii
import gzip
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

# Kept out of recordings: the replay never talks to a server, so it never needs them.
SECRET_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization", "x-csrf-token",
                  "x-xsrf-token", "x-api-key", "api-key"}


class CaptureError(Exception):
    """The page could not be recorded or read, so there is nothing to test."""


@dataclass
class Entry:
    method: str
    url: str
    status: int
    headers: dict[str, str]
    body: bytes
    post: str = ""

    @property
    def mime(self) -> str:
        return self.headers.get("content-type", "").split(";")[0].strip().lower()

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def json(self):
        """Parsed body, or None when this isn't JSON (an XSSI prefix is allowed for)."""
        raw = self.text.lstrip("\ufeff \r\n\t")
        if raw.startswith(")]}'"):
            raw = raw.partition("\n")[2]
        if raw[:1] not in ("{", "["):
            return None
        try:
            return json.loads(raw)
        except ValueError:
            return None


@dataclass
class Recording:
    url: str
    entries: list[Entry]
    storage: dict[str, dict[str, str]] = field(default_factory=lambda: {"local": {}, "session": {}})
    taken: float = 0.0
    live_nodes: int | None = None
    missing_bodies: int = 0
    gaps: list[str] = field(default_factory=list)    # what we could not record, in words

    @property
    def document(self) -> Entry:
        wanted = self.url.split("#")[0]
        pages = [e for e in self.entries if e.method == "GET" and e.status < 400 and is_html(e)]
        for match in (lambda e: e.url.split("#")[0] == wanted,
                      lambda e: e.url.split("?")[0].split("#")[0] == wanted.split("?")[0]):
            hit = next((e for e in reversed(pages) if match(e)), None)
            if hit:
                return hit
        raise CaptureError(f"the capture has no HTML page for {wanted} (it has {len(pages)} other pages: "
                           + ", ".join(sorted({p.url.split('?')[0] for p in pages})[:5]) + ")")

    def scripts(self) -> dict[str, str]:
        """Every script body we hold, keyed by URL. Inline scripts are in the document itself."""
        return {e.url: e.text for e in self.entries
                if "javascript" in e.mime or urlsplit(e.url).path.endswith((".js", ".mjs"))}


PUSHED = ("WS", "SSE")      # stand-in methods for what a WebSocket or an event stream sent the page
FRAME = re.compile(r"\A([^\[{]{0,40}?)([\[{].*[\]}])([^\]}]{0,8})\Z", re.S)


def pushed(kind: str, url: str, messages: list[tuple[str, str]]) -> Entry:
    """All the text one socket or stream sent, as one JSON entry: [{event, pre, data, post}].

    ``pre`` and ``post`` are the wrapping some libraries put around the JSON (42[...] in socket.io).
    """
    out = []
    for event, text in messages:
        found = FRAME.match(text)
        try:
            pre, data, post = (found.group(1), json.loads(found.group(2)), found.group(3)) if found else ("", text, "")
        except ValueError:
            pre, data, post = "", text, ""
        out.append({"event": event, "pre": pre, "data": data, "post": post})
    return Entry(kind, url, 101, {"content-type": "application/json"}, json.dumps(out).encode())


MOST_LOADS = 8

# A bot check answers 200 with a real page, so a hunt on it would look like a clean result.
CHALLENGES = (("Fastly", r"/_fs-ch-[\w-]+/|<title>Client Challenge</title>"), ("Cloudflare", r"<title>Just a moment\.\.\.|/cdn-cgi/challenge-platform/[^\"']*/orchestrate/"),
              ("DataDome", r"geo\.captcha-delivery\.com|ct\.captcha-delivery\.com"), ("PerimeterX", r"px-captcha|_pxAppId[^<]{0,400}captcha"),
              ("Akamai", r"sec-if-cpt-container|/_sec/cp_challenge/"), ("Imperva", r"_Incapsula_Resource[^<]{0,200}(?:incident|SWCGHOEL)"),
              ("AWS WAF", r"awswaf\.com[^<]{0,200}challenge\.js[^<]{0,2000}(?:AwsWafIntegration\.(?:checkForceRefresh|getToken))"))


def challenge(document: "Entry") -> str | None:
    """Whose bot check this page is, if it is one instead of the app."""
    if "cf-mitigated" in document.headers:
        return "Cloudflare"
    head = document.text[:200_000]
    return next((name for name, sign in CHALLENGES if re.search(sign, head, re.I)), None)


def usable(rec: "Recording") -> "Recording":
    """The recording, or a clear refusal when it holds no app to test."""
    who = challenge(rec.document)
    if who:
        raise CaptureError(f"{rec.url} answered with {who}'s bot check, not the app, so there is nothing to test. Record it from a "
                           "browser that gets through (--cdp), or pass a --har saved from one")
    return rec


def is_html(e: Entry) -> bool:
    return e.mime in ("text/html", "application/xhtml+xml") or (not e.mime and e.body.lstrip()[:1] == b"<")


def _clean(headers) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in headers:
        name = str(name).lower()
        if name in SECRET_HEADERS or name.startswith(":"):
            continue
        # Two CSP headers are two policies, and both apply.
        out[name] = f"{out[name]}, {value}" if name in out else str(value)
    return out


def stream(text: str) -> list[tuple[str, str]]:
    """(event name, data) for each message in a text/event-stream body."""
    out = []
    for block in re.split(r"\r?\n\r?\n", text):
        rows = [line.partition(":") for line in block.splitlines()]
        data = [value.removeprefix(" ") for name, _, value in rows if name == "data"]
        if data:
            out.append((next((v.strip() for n, _, v in rows if n == "event"), "message"), "\n".join(data)))
    return out


def from_har(path: Path, url: str | None) -> Recording:
    opener = gzip.open if path.suffix == ".gz" else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            log = json.load(fh)["log"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CaptureError(f"{path} is not a readable HAR: {type(exc).__name__}: {exc}") from exc
    entries, lost = [], 0
    for item in log.get("entries", []):
        heard = [("message", m.get("data") or "") for m in item.get("_webSocketMessages") or [] if m.get("type") == "receive" and m.get("opcode", 1) == 1]
        if heard:
            entries.append(pushed("WS", (item.get("request") or {}).get("url", ""), heard))
            continue
        request, response = item.get("request") or {}, item.get("response") or {}
        content = response.get("content") or {}
        body = content.get("text") or ""
        try:
            data = base64.b64decode(body) if content.get("encoding") == "base64" else body.encode("utf-8", "replace")
        except (binascii.Error, ValueError):
            data = b""
        if not response.get("status"):
            continue
        if not data and (content.get("size") or 0) > 0:
            lost += 1
        headers = _clean((h.get("name"), h.get("value")) for h in response.get("headers") or [])
        if "content-type" not in headers and content.get("mimeType") and not log.get("_niche"):
            headers["content-type"] = content["mimeType"]
        entry = Entry(request.get("method", "GET"), request.get("url", ""), int(response["status"]),
                      headers, data, (request.get("postData") or {}).get("text") or "")
        entries.append(pushed("SSE", entry.url, stream(entry.text)) if entry.mime == "text/event-stream" else entry)
    if not entries:
        raise CaptureError(f"{path} holds no answered requests")
    ours = log.get("_niche") or {}
    page = url or ours.get("url") or next((e.url for e in entries if e.status < 400 and is_html(e)), None)
    if not page:
        raise CaptureError(f"{path} holds no HTML page; name one with --url")
    taken = ours.get("taken") or 0.0
    if not taken:
        try:
            taken = datetime.fromisoformat(str(log["entries"][0]["startedDateTime"]).replace("Z", "+00:00")).timestamp()
        except (KeyError, ValueError):
            taken = time.time()
    rec = Recording(page, entries, ours.get("storage") or {"local": {}, "session": {}}, taken, ours.get("nodes"), lost)
    return usable(rec)


def from_flows(path: Path, url: str | None) -> Recording:
    """Read a mitmproxy flow file through mitmdump's own HAR export."""
    tool = shutil.which("mitmdump")
    if not tool:
        raise CaptureError("mitmdump is not installed, so a .mitm file can't be read; export it as HAR instead")
    with tempfile.TemporaryDirectory(prefix="niche-xss-") as tmp:
        har = Path(tmp) / "flows.har"
        done = subprocess.run([tool, "-q", "-n", "-r", str(path), "--set", f"hardump={har}"],
                              capture_output=True, text=True)
        if done.returncode or not har.exists():
            raise CaptureError(f"mitmdump could not export {path}: {(done.stderr or done.stdout).strip()[:300]}")
        return from_har(har, url)


def save(rec: Recording, path: Path) -> None:
    """Write our HAR. It can hold account data, so only this user can read it."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    log = {"version": "1.2", "creator": {"name": "niche_xss", "version": "1"},
           "_niche": {"url": rec.url, "taken": rec.taken, "storage": rec.storage, "nodes": rec.live_nodes},
           "entries": [{"request": {"method": e.method, "url": e.url, "postData": {"text": e.post}},
                        "response": {"status": e.status,
                                     "headers": [{"name": k, "value": v} for k, v in e.headers.items()],
                                     "content": {"size": len(e.body), "mimeType": e.mime, "encoding": "base64",
                                                 "text": base64.b64encode(e.body).decode()}}} for e in rec.entries]}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump({"log": log}, fh)


async def live(url: str, *, limiter=None, in_scope=lambda u: True, cdp: str | None = None,
               proxy: str | None = None, settle: float = 4.0, headers: dict[str, str] | None = None,
               agent_suffix: str = "") -> Recording:
    """Load the page once, the way a visitor would. Nothing is injected into it.

    ``headers`` and ``agent_suffix`` identify us to the program; they go to in-scope hosts only.
    """
    from playwright.async_api import Error, async_playwright

    entries: list[Entry] = []
    lost, gaps = 0, []
    async with async_playwright() as p:
        if cdp:
            browser = await p.chromium.connect_over_cdp(cdp)
            ctx = browser.contexts[0] if browser.contexts else await browser.new_context()
        else:
            browser = await p.chromium.launch(headless=True, args=["--no-sandbox"],
                                              proxy={"server": proxy} if proxy else None)
            ctx = await browser.new_context(ignore_https_errors=bool(proxy))
        page = await ctx.new_page()
        # A service worker's own requests skip page routes, so they would go out without our tag.
        watch = await ctx.new_cdp_session(page)
        await watch.send("Network.enable")
        await watch.send("Network.setBypassServiceWorker", {"bypass": True})
        # What the server pushes: chat, presence, notifications. Only read, never sent.
        lines: dict[str, tuple[str, str]] = {}
        heard: dict[tuple[str, str], list[tuple[str, str]]] = {}
        watch.on("Network.webSocketCreated", lambda e: lines.update({e["requestId"]: ("WS", e["url"])}))
        watch.on("Network.requestWillBeSent", lambda e: lines.update({e["requestId"]: ("SSE", e["request"]["url"])}) if e.get("type") == "EventSource" else None)
        watch.on("Network.webSocketFrameReceived", lambda e: heard.setdefault(lines[e["requestId"]], []).append(("message", e["response"]["payloadData"]))
                 if e["requestId"] in lines and e["response"]["opcode"] == 1 else None)
        watch.on("Network.eventSourceMessageReceived", lambda e: heard.setdefault(lines[e["requestId"]], []).append((e.get("eventName") or "message", e["data"]))
                 if e["requestId"] in lines else None)
        loads, enough = 0, asyncio.Event()

        async def pass_on(route):
            nonlocal loads
            request = route.request
            if request.is_navigation_request() and request.resource_type == "document" and request.frame == page.main_frame:
                loads += 1
                if loads > MOST_LOADS:
                    enough.set()            # it reloads itself forever; don't let that hammer the site
                    await route.fulfill(status=204)      # "nothing new": the browser stays on the page it has
                    return
            if headers or agent_suffix:
                sent = await request.all_headers()
                if in_scope(request.url):
                    sent.update(headers or {})
                    if agent_suffix and agent_suffix not in sent.get("user-agent", ""):
                        sent["user-agent"] = f"{sent.get('user-agent', '')} {agent_suffix}".strip()
                await route.continue_(headers=sent)
            else:
                await route.continue_()
        await page.route("**/*", pass_on)
        done = []
        page.on("requestfinished", lambda request: done.append(request))
        try:
            if limiter:
                limiter.wait_for_host(urlsplit(url).hostname or "")
            first = []
            page.on("response", lambda r: first.append(r) if r.request.is_navigation_request() and not 300 <= r.status < 400 and r.request.frame == page.main_frame else None)
            going = asyncio.ensure_future(page.goto(url, wait_until="domcontentloaded", timeout=25000))
            going.add_done_callback(lambda f: f.cancelled() or f.exception())     # read it, so nobody warns about it later
            stop = asyncio.ensure_future(enough.wait())
            await asyncio.wait({going, stop}, return_when=asyncio.FIRST_COMPLETED)
            stop.cancel()
            try:
                response = await going if going.done() else first[0]
            except Error as exc:
                if not first:
                    raise CaptureError(f"{url} did not load: {str(exc).splitlines()[0]}") from exc
                response = first[0]     # it answered but never settles, like a page that keeps reloading itself
            if response is None or response.status >= 400 or "cf-mitigated" in response.headers:
                raise CaptureError(f"{url} answered {response.status if response else 'nothing'}, a block or error page, "
                                   "not the app. Record it from a browser that gets through (--cdp) or pass a --har")
            if not in_scope(page.url):
                raise CaptureError(f"{url} sent the browser to {page.url}, which is out of scope")
            try:
                await page.wait_for_load_state("networkidle", timeout=1000 if enough.is_set() else 15000)
            except Error:
                pass  # pages that poll never go idle; the settle below is enough
            await page.wait_for_timeout(settle * 1000)
            final = page.url
            look = """() => { const all = (s) => { try { return Object.fromEntries(
                Object.keys(s()).map((k) => [k, s().getItem(k)])) } catch (e) { return {} } };
                return { local: all(() => localStorage), session: all(() => sessionStorage),
                         nodes: document.querySelectorAll('*').length } }"""
            for tries in range(5):
                try:
                    state = await asyncio.wait_for(page.evaluate(look), 5)
                    break
                except (Error, asyncio.TimeoutError) as exc:
                    if tries == 4:
                        state = {"local": {}, "session": {}, "nodes": None}
                        gaps.append(f"the page keeps replacing itself, so its saved browser storage was not read ({(str(exc) or 'no answer').splitlines()[0][:80]})")
                        break
                    await page.wait_for_timeout(150)
            if loads > MOST_LOADS:
                gaps.append(f"the page kept reloading itself, so loading was stopped after {MOST_LOADS} times")
            kept: dict[tuple, list] = {}
            for request in done:        # the first and the last answer to the same call are enough
                kept.setdefault((request.method, request.url, request.post_data_buffer), []).append(request)
            for request in [r for same in kept.values() for r in (same[:1] + same[1:][-1:])]:
                try:
                    answer = await request.response()
                    if answer is None or 300 <= answer.status < 400:
                        continue
                    got = _clean((h["name"], h["value"]) for h in await answer.headers_array())
                    entries.append(Entry(request.method, request.url, answer.status, got,
                                         await answer.body(), request.post_data or ""))
                except (Error, UnicodeDecodeError):
                    lost += 1
            entries += [pushed(kind, where, messages) for (kind, where), messages in heard.items()]
        finally:
            await page.close()
            if not cdp:
                await browser.close()
    rec = Recording(final, entries, {"local": state["local"], "session": state["session"]}, time.time(),
                    state["nodes"], lost, gaps)
    return usable(rec)
